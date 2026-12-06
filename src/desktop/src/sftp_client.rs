//! Process-backed SFTP v3 client over verified `ssh.exe -s sftp` stdio (`FUT-03` / `ADR-010`).
//! Enforces `Decision 2A` host-key verification & `@revoked` checks and strict
//! `sftpSubsystemUnavailable` classification with zero silent downgrade to Legacy SCP.

use crate::error::{AppError, AppResult};
pub use crate::sftp_session::SftpSession;
pub use crate::sftp_stream::SFTP_CHUNK_SIZE;
use crate::ssh::{
    ssh_executable, verified_fingerprint_from_stderr, PinnedKnownHostsLease, SshAliasBinding,
    REQUIRED_OPTIONS,
};
use crate::ssh_auth::SshAuthMode;
use crate::ssh_error_classify::classify_ssh_stderr;
use crate::ssh_hostkey::{client_debug_before_auth, collect_revoked_fingerprints};
use crate::ssh_trust_store::all_known_hosts_for_binding;
use std::collections::HashSet;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

pub struct SftpClient {
    pub session: SftpSession<ChildStdin, ChildStdout>,
    child: Child,
    stderr_buf: Arc<Mutex<Vec<u8>>>,
    stderr_task: tokio::task::JoinHandle<()>,
    expected_hk: String,
    revoked_fps: HashSet<String>,
    _lease: PinnedKnownHostsLease,
}

pub(crate) fn build_sftp_ssh_args(
    binding: &SshAliasBinding,
    lease_path: &Path,
    auth_mode: SshAuthMode,
) -> AppResult<Vec<String>> {
    let mut args = Vec::new();
    for opt in REQUIRED_OPTIONS {
        // OpenSSH rejects `-o SessionType=default` combined with `-s <subsystem>` (`exit 255`).
        if *opt == "SessionType=default" {
            continue;
        }
        let effective = if *opt == "StdinNull=yes" { "StdinNull=no" } else { *opt };
        args.push("-o".into());
        args.push(effective.into());
    }
    let kh = lease_path.to_string_lossy().replace('\\', "/");
    args.extend([
        "-o".into(), "GlobalKnownHostsFile=none".into(),
        "-o".into(), format!("UserKnownHostsFile=\"{kh}\""),
        "-o".into(), "ServerAliveInterval=15".into(),
        "-o".into(), "ServerAliveCountMax=2".into(),
        "-v".into(), "-o".into(), "LogLevel=DEBUG1".into(),
    ]);
    if auth_mode == SshAuthMode::Agent {
        args.extend(["-o".into(), "IdentityFile=none".into(), "-o".into(), "IdentitiesOnly=no".into()]);
    }
    args.push("-s".into());
    binding.push_target_args_with_lease(&mut args, Some(lease_path))?;
    args.push("sftp".into());
    Ok(args)
}

impl SftpClient {
    pub async fn connect(
        data_dir: &Path,
        binding: &SshAliasBinding,
        expected_hk: &str,
        lease: PinnedKnownHostsLease,
        auth_mode: SshAuthMode,
    ) -> AppResult<Self> {
        let ssh = ssh_executable()?;
        let args = build_sftp_ssh_args(binding, &lease.path, auth_mode)?;

        let mut cmd = Command::new(ssh);
        cmd.args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .env_remove("SSH_ASKPASS")
            .env_remove("SSH_SK_PROVIDER")
            .env_remove("OPENSSH_STDIO_MODE")
            .env("SSH_ASKPASS_REQUIRE", "never");
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd
            .spawn()
            .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not start native OpenSSH SFTP process."))?;
        crate::job_object::assign_child_to_job(child.id());

        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let buf_clone = stderr_buf.clone();
        let stderr_task = tokio::spawn(async move {
            let mut tmp = [0u8; 2048];
            loop {
                match stderr.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut g = buf_clone.lock().unwrap_or_else(|e| e.into_inner());
                        if g.len() < 64 * 1024 {
                            let take = (64 * 1024 - g.len()).min(n);
                            g.extend_from_slice(&tmp[..take]);
                        }
                    }
                }
            }
        });

        let all_kh = all_known_hosts_for_binding(data_dir, binding);
        let revoked_fps = collect_revoked_fingerprints(&all_kh);
        let mut session = SftpSession::new(stdin, stdout);
        if let Err(hs_err) = session.handshake().await {
            let _ = child.kill().await;
            let status = tokio::time::timeout(Duration::from_secs(3), child.wait()).await.ok().and_then(|r| r.ok());
            let _ = tokio::time::timeout(Duration::from_secs(2), stderr_task).await;
            let stderr_text = String::from_utf8_lossy(&stderr_buf.lock().unwrap_or_else(|e| e.into_inner())).into_owned();
            return Err(classify_sftp_handshake_failure(
                hs_err,
                &stderr_text,
                status.and_then(|s| s.code()).unwrap_or(255),
                auth_mode,
                binding.proxy_jump.is_some(),
                expected_hk,
                &revoked_fps,
            ));
        }

        let client = Self {
            session,
            child,
            stderr_buf,
            stderr_task,
            expected_hk: expected_hk.to_string(),
            revoked_fps,
            _lease: lease,
        };
        client.verify_live_host_key().await?;
        Ok(client)
    }

    /// Verifies the server host key from captured `ssh -v` stderr (polling briefly up to 500ms
    /// in case `stderr_task` lags 1ms behind `stdout` `SSH_FXP_VERSION`).
    pub async fn verify_live_host_key(&self) -> AppResult<()> {
        for _ in 0..50 {
            let fp = {
                let g = self.stderr_buf.lock().unwrap_or_else(|e| e.into_inner());
                let text = String::from_utf8_lossy(&g);
                verified_fingerprint_from_stderr(&text)
            };
            if let Some(fp) = fp {
                if self.revoked_fps.contains(&fp) {
                    return Err(AppError::forbidden("hostKeyRevoked", "The remote SSH host key is marked @revoked."));
                }
                if fp != self.expected_hk {
                    return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch during SFTP session."));
                }
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err(AppError::conflict(
            "remoteIdentityChanged",
            "Could not verify remote SSH host key fingerprint during SFTP session.",
        ))
    }

    pub async fn verify_and_close(mut self) -> AppResult<()> {
        let _ = self.session.writer.shutdown().await;
        if tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await.is_err() {
            let _ = self.child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(1), self.child.wait()).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.stderr_task).await;
        let stderr_text = String::from_utf8_lossy(&self.stderr_buf.lock().unwrap_or_else(|e| e.into_inner())).into_owned();
        let Some(fp) = verified_fingerprint_from_stderr(&stderr_text) else {
            return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification missing on SFTP close."));
        };
        if self.revoked_fps.contains(&fp) {
            return Err(AppError::forbidden("hostKeyRevoked", "The remote SSH host key is marked @revoked."));
        }
        if fp != self.expected_hk {
            return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
        }
        Ok(())
    }
}

impl Drop for SftpClient {
    fn drop(&mut self) {
        self.stderr_task.abort();
    }
}

pub fn classify_sftp_handshake_failure(
    hs_err: AppError,
    stderr_text: &str,
    exit_code: i32,
    auth_mode: SshAuthMode,
    has_jump: bool,
    expected_hk: &str,
    revoked_fps: &HashSet<String>,
) -> AppError {
    if let Some(fp) = verified_fingerprint_from_stderr(stderr_text) {
        if revoked_fps.contains(&fp) {
            return AppError::forbidden("hostKeyRevoked", "The remote SSH host key is marked @revoked.");
        }
        if fp != expected_hk {
            return AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch.");
        }
    }
    if hs_err.code == "sftpBannerPollution" || hs_err.code == "timeout" {
        return hs_err;
    }
    let (pre_auth, authenticated) = client_debug_before_auth(stderr_text);
    let post_auth = if authenticated { &stderr_text[pre_auth.len()..] } else { "" };
    let post_low = post_auth.to_ascii_lowercase();
    if authenticated && (hs_err.code == "sftpStreamClosed" || post_low.contains("subsystem request failed")) {
        return AppError::unavailable(
            "sftpSubsystemUnavailable",
            "SSH authentication succeeded, but the remote SFTP subsystem is disabled or unavailable. Enable SFTP on the server or explicitly choose Legacy SCP (-O compatibility).",
        );
    }
    let classified = classify_ssh_stderr(stderr_text, exit_code, auth_mode, has_jump, None);
    AppError::unavailable(classified.code, classified.detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_discovery::DirectSshConfig;

    #[test]
    fn sftp_ssh_args_omit_session_type_default_and_enable_stdin() {
        let binding = SshAliasBinding {
            alias: "demo".into(),
            host: "203.0.113.10".into(),
            account: "ops".into(),
            port: 22,
            known_hosts: vec![],
            direct: Some(DirectSshConfig {
                host: "203.0.113.10".into(),
                user: "ops".into(),
                port: 22,
                identity_file: None,
                proxy_jump: None,
            }),
            proxy_jump: None,
            jump_hops: vec![],
            identity_override: None,
            user_override: None,
            host_key_alias: None,
        };
        let args = build_sftp_ssh_args(&binding, Path::new("/tmp/kh"), SshAuthMode::PublicKey).unwrap();
        assert!(!args.iter().any(|a| a == "SessionType=default"), "OpenSSH rejects SessionType=default with -s");
        assert!(args.iter().any(|a| a == "StdinNull=no"));
        assert!(args.iter().any(|a| a == "-s"));
        assert_eq!(args.last().map(String::as_str), Some("sftp"));
    }
}
