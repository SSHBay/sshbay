//! Hardened native OpenSSH alias resolution, known_hosts pinning, and bounded command execution.

use crate::error::{AppError, AppResult};
use crate::job_object::assign_child_to_job;
pub use crate::ssh_discovery::list_ssh_config_aliases;
use crate::ssh_discovery::{expand_ssh_path, split_ssh_tokens, validate_direct_config, DirectSshConfig};
pub use crate::ssh_hostkey::{
    acquire_pinned_known_hosts, known_host_line_fingerprint, stderr_contains_verified_fingerprint,
    verified_fingerprint_from_stderr, PinnedKnownHostsLease,
};
use crate::ssh_proxyjump::{build_hardened_proxy_command, resolve_jump_chain, ResolvedJumpHop};
use crate::storage::ServerProfile;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

pub const REQUIRED_OPTIONS: &[&str] = &[
    "BatchMode=yes",
    "StrictHostKeyChecking=yes",
    "UpdateHostKeys=no",
    "CanonicalizeHostname=no",
    "VerifyHostKeyDNS=no",
    "AddKeysToAgent=no",
    "ForwardAgent=no",
    "ForwardX11=no",
    "ClearAllForwardings=yes",
    "PermitLocalCommand=no",
    "EscapeChar=none",
    "RequestTTY=no",
    "ControlMaster=no",
    "ControlPath=none",
    "ControlPersist=no",
    "PasswordAuthentication=no",
    "KbdInteractiveAuthentication=no",
    "PreferredAuthentications=publickey",
    "HostbasedAuthentication=no",
    "ConnectionAttempts=1",
    "ConnectTimeout=10",
    "FingerprintHash=sha256",
    "ForwardX11Trusted=no",
    "Tunnel=no",
    "SessionType=default",
    "StdinNull=yes",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAliasBinding {
    pub alias: String,
    pub host: String,
    pub account: String,
    pub port: u16,
    pub known_hosts: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<DirectSshConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jump_hops: Vec<ResolvedJumpHop>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_override: Option<String>,
}

impl SshAliasBinding {
    pub fn endpoint(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn push_target_args(&self, args: &mut Vec<String>) {
        if let Some(ref d) = self.direct {
            args.extend(["-F".into(), "none".into(), "-p".into(), d.port.to_string(), "-l".into(), d.user.clone()]);
            if let Some(key) = d.identity_file.as_deref().or(self.identity_override.as_deref()) {
                args.extend(["-o".into(), "IdentitiesOnly=yes".into(), "-i".into(), expand_ssh_path(key).to_string_lossy().into_owned()]);
            }
            args.extend(["--".into(), d.host.clone()]);
        } else {
            if let Some(ref u) = self.user_override {
                args.extend(["-l".into(), u.clone()]);
            }
            if let Some(ref key) = self.identity_override {
                args.extend(["-o".into(), "IdentitiesOnly=yes".into(), "-i".into(), expand_ssh_path(key).to_string_lossy().into_owned()]);
            }
            args.extend(["--".into(), self.alias.clone()]);
        }
    }

    pub fn push_target_args_with_lease(&self, args: &mut Vec<String>, pinned_kh: Option<&Path>) -> AppResult<()> {
        if !self.jump_hops.is_empty() {
            let ssh = ssh_executable()?;
            if let Some(pc) = build_hardened_proxy_command(&ssh, &self.jump_hops, pinned_kh)? {
                args.push("-o".into());
                args.push("ProxyJump=none".into());
                args.push("-o".into());
                args.push(format!("ProxyCommand={pc}"));
            }
        }
        self.push_target_args(args);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SshExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub host_key: Option<String>,
}

pub use crate::ssh_win32_verify::{
    scp_executable, sftp_executable, ssh_add_executable, ssh_executable, ssh_keygen_executable,
};

pub fn is_valid_alias(alias: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$").unwrap())
        .is_match(alias)
}

pub fn is_valid_account(account: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]{1,64}$").unwrap())
        .is_match(account)
}

pub fn is_valid_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.starts_with('-') {
        return false;
    }
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if inner.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]{1,253}$").unwrap())
        .is_match(trimmed)
}

pub async fn resolve_alias(alias: &str) -> AppResult<SshAliasBinding> {
    resolve_target(alias, None, None, None).await
}

pub async fn resolve_profile(profile: &ServerProfile) -> AppResult<SshAliasBinding> {
    resolve_target(&profile.alias, profile.direct.as_ref(), None, None).await
}

pub async fn resolve_profile_with_identity(profile: &ServerProfile, db_path: &Path) -> AppResult<SshAliasBinding> {
    let (direct_eff, id_override, user_override) = crate::identity_store::apply_ssh_identity(db_path, profile)?;
    resolve_target(&profile.alias, direct_eff.as_ref(), id_override.as_deref(), user_override.as_deref()).await
}

pub async fn resolve_binding(binding: &SshAliasBinding) -> AppResult<SshAliasBinding> {
    resolve_target(
        &binding.alias,
        binding.direct.as_ref(),
        binding.identity_override.as_deref(),
        binding.user_override.as_deref(),
    )
    .await
}

async fn resolve_target(
    alias: &str,
    direct: Option<&DirectSshConfig>,
    identity_override: Option<&str>,
    user_override: Option<&str>,
) -> AppResult<SshAliasBinding> {
    if !is_valid_alias(alias) {
        return Err(AppError::bad_request("invalidAlias", "Enter a single literal OpenSSH alias."));
    }
    let validated_direct = direct.map(validate_direct_config).transpose()?;
    let ssh = ssh_executable()?;
    let mut args: Vec<String> = vec!["-G".into()];
    for opt in REQUIRED_OPTIONS {
        args.push("-o".into());
        args.push((*opt).into());
    }
    let probe_binding = SshAliasBinding {
        alias: alias.into(),
        host: String::new(),
        account: String::new(),
        port: 22,
        known_hosts: vec![],
        direct: validated_direct.clone(),
        proxy_jump: None,
        jump_hops: vec![],
        identity_override: identity_override.map(str::to_string),
        user_override: user_override.map(str::to_string),
    };
    probe_binding.push_target_args(&mut args);

    let out = spawn_ssh(&ssh, &args, None, Duration::from_secs(10), 128 * 1024, false).await?;
    if out.exit_code != 0 {
        return Err(AppError::unavailable(
            "nativeResolutionFailed",
            "OpenSSH could not resolve this alias. Check ~/.ssh/config.",
        ));
    }

    let mut host = None;
    let mut account = None;
    let mut port: Option<u16> = None;
    let mut known_hosts = Vec::new();
    let mut config_proxy_jump: Option<String> = None;
    let home = dirs::home_dir().unwrap_or_default();
    let prog_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());

    for line in out.stdout.lines() {
        let Some((k, v)) = line.split_once(' ') else { continue };
        let val = v.trim();
        match k {
            "hostname" => host = Some(val.to_string()),
            "user" => account = Some(val.to_string()),
            "port" => port = val.parse::<u16>().ok().filter(|p| *p > 0),
            "proxyjump" if !val.eq_ignore_ascii_case("none") && !val.is_empty() => {
                config_proxy_jump = Some(val.to_string());
            }
            "userknownhostsfile" | "globalknownhostsfile" => {
                for tok in split_ssh_tokens(val) {
                    if tok.eq_ignore_ascii_case("none") || known_hosts.len() >= 16 {
                        continue;
                    }
                    let expanded = if let Some(rest) = tok.strip_prefix("~/").or_else(|| tok.strip_prefix("~\\")) {
                        home.join(rest)
                    } else if let Some(rest) = tok.strip_prefix("__PROGRAMDATA__") {
                        PathBuf::from(&prog_data).join(rest.trim_start_matches(['/', '\\']))
                    } else {
                        PathBuf::from(&tok)
                    };
                    if expanded.is_absolute() && !known_hosts.contains(&expanded) {
                        known_hosts.push(expanded);
                    }
                }
            }
            _ => {}
        }
    }

    let host = host.filter(|h| is_valid_host(h)).ok_or_else(|| {
        AppError::unavailable("invalidNativeResolution", "OpenSSH alias resolved an invalid hostname.")
    })?;
    let account = account.filter(|a| is_valid_account(a)).ok_or_else(|| {
        AppError::unavailable("invalidNativeResolution", "OpenSSH alias resolved an invalid user account.")
    })?;
    let port = port.ok_or_else(|| {
        AppError::unavailable("invalidNativeResolution", "OpenSSH alias resolved an invalid port.")
    })?;

    let proxy_jump = validated_direct
        .as_ref()
        .and_then(|d| d.proxy_jump.clone())
        .or(config_proxy_jump);
    let fallback_id = validated_direct
        .as_ref()
        .and_then(|d| d.identity_file.as_deref())
        .or(identity_override);
    let jump_hops = match proxy_jump.as_deref() {
        Some(raw) => resolve_jump_chain(raw, fallback_id).await?,
        None => Vec::new(),
    };

    Ok(SshAliasBinding {
        alias: alias.to_string(),
        host,
        account,
        port,
        known_hosts,
        direct: validated_direct,
        proxy_jump,
        jump_hops,
        identity_override: identity_override.map(str::to_string),
        user_override: user_override.map(str::to_string),
    })
}

pub async fn run_ssh(
    binding: &SshAliasBinding,
    pinned_known_hosts: Option<&Path>,
    remote_command: &str,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> AppResult<SshExecOutput> {
    run_ssh_inner(binding, pinned_known_hosts, remote_command, stdin_bytes, timeout, max_bytes, false).await
}

pub async fn run_ssh_lossy(
    binding: &SshAliasBinding,
    pinned_known_hosts: Option<&Path>,
    remote_command: &str,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> AppResult<SshExecOutput> {
    run_ssh_inner(binding, pinned_known_hosts, remote_command, stdin_bytes, timeout, max_bytes, true).await
}

async fn run_ssh_inner(
    binding: &SshAliasBinding,
    pinned_known_hosts: Option<&Path>,
    remote_command: &str,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
    lossy_stdout: bool,
) -> AppResult<SshExecOutput> {
    let ssh = ssh_executable()?;
    let mut args: Vec<String> = Vec::new();
    for opt in REQUIRED_OPTIONS {
        let effective = if stdin_bytes.is_some() && *opt == "StdinNull=yes" {
            "StdinNull=no"
        } else {
            *opt
        };
        args.push("-o".into());
        args.push(effective.into());
    }
    if let Some(kh) = pinned_known_hosts {
        let formatted = kh.to_string_lossy().replace('\\', "/");
        args.push("-o".into());
        args.push("GlobalKnownHostsFile=none".into());
        args.push("-o".into());
        args.push(format!("UserKnownHostsFile=\"{formatted}\""));
    }
    args.push("-v".into());
    args.push("-o".into());
    args.push("LogLevel=DEBUG1".into());
    binding.push_target_args_with_lease(&mut args, pinned_known_hosts)?;
    args.push(remote_command.into());

    spawn_ssh(&ssh, &args, stdin_bytes, timeout, max_bytes, lossy_stdout).await
}

async fn spawn_ssh(
    ssh: &Path,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
    lossy_stdout: bool,
) -> AppResult<SshExecOutput> {
    let mut cmd = Command::new(ssh);
    cmd.args(args)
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
        .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not start native OpenSSH process."))?;
    assign_child_to_job(child.id());

    let mut child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take().unwrap();
    let child_stderr = child.stderr.take().unwrap();

    let stdin_data = stdin_bytes.map(|b| b.to_vec());
    let write_task = tokio::spawn(async move {
        if let Some(mut sin) = child_stdin.take() {
            if let Some(bytes) = stdin_data {
                let _ = sin.write_all(&bytes).await;
                let _ = sin.flush().await;
            }
            let _ = sin.shutdown().await;
        }
    });
    let write_abort = write_task.abort_handle();

    let run = async {
        let (stdout, stderr, status) = tokio::try_join!(
            async {
                if lossy_stdout {
                    read_bounded_lossy(child_stdout, max_bytes).await
                } else {
                    read_bounded(child_stdout, max_bytes).await
                }
            },
            read_bounded_lossy(child_stderr, max_bytes),
            async {
                child
                    .wait()
                    .await
                    .map_err(|_| AppError::unavailable("nativeReadFailed", "OpenSSH process failed."))
            }
        )?;
        let _ = write_task.await;
        let host_key = verified_fingerprint_from_stderr(&stderr);
        Ok::<SshExecOutput, AppError>(SshExecOutput {
            stdout,
            stderr,
            exit_code: status.code().unwrap_or(-1),
            host_key,
        })
    };

    tokio::time::timeout(timeout, run).await.unwrap_or_else(|_| {
        write_abort.abort();
        Err(AppError::unavailable("nativeReadTimeout", "OpenSSH command exceeded its time limit."))
    })
}

async fn read_bounded_bytes<R: AsyncRead + Unpin>(mut reader: R, limit: usize) -> AppResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = reader.read(&mut chunk).await.map_err(|_| {
            AppError::unavailable("nativeReadFailed", "Failed reading OpenSSH output.")
        })?;
        if n == 0 {
            break;
        }
        if out.len() + n > limit {
            return Err(AppError::unavailable("nativeOutputLimit", "OpenSSH response exceeded output limit."));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

pub(crate) async fn read_bounded<R: AsyncRead + Unpin>(reader: R, limit: usize) -> AppResult<String> {
    let out = read_bounded_bytes(reader, limit).await?;
    String::from_utf8(out)
        .map_err(|_| AppError::unavailable("nativeInvalidEncoding", "OpenSSH output contained invalid UTF-8."))
}

pub(crate) async fn read_bounded_lossy<R: AsyncRead + Unpin>(reader: R, limit: usize) -> AppResult<String> {
    let out = read_bounded_bytes(reader, limit).await?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_extraction_and_validation_work() {
        assert!(is_valid_alias("prod-web-01"));
        assert!(!is_valid_alias("../evil"));
        assert!(!is_valid_alias("a b"));
        assert!(is_valid_account("ops"));
        assert!(!is_valid_account("bad;user"));
        let stderr = "debug1: Server host key: ssh-ed25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\ndebug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n";
        assert_eq!(
            verified_fingerprint_from_stderr(stderr).as_deref(),
            Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        );
        let jump_stderr = "\
debug1: Server host key: ssh-ed25519 SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n\
debug1: Host 'bastion' is known and matches the ED25519 host key.\n\
debug1: Server host key: ssh-ed25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n";
        assert_eq!(
            verified_fingerprint_from_stderr(jump_stderr).as_deref(),
            Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        );
        assert!(verified_fingerprint_from_stderr("debug1: Server host key: ssh-ed25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n").is_none());
        assert!(is_valid_host("::1") && is_valid_host("[::1]") && !is_valid_host("127.0.0.1:22:evil") && !is_valid_host("-bad"));
        let direct_binding = SshAliasBinding {
            alias: "quick-node".into(), host: "203.0.113.10".into(), account: "ops".into(), port: 2222, known_hosts: vec![],
            direct: Some(DirectSshConfig { host: "203.0.113.10".into(), user: "ops".into(), port: 2222, identity_file: Some("/keys/id_ed25519".into()), proxy_jump: None }),
            proxy_jump: None,
            jump_hops: vec![],
            identity_override: None,
            user_override: None,
        };
        let mut args = Vec::new();
        direct_binding.push_target_args(&mut args);
        assert_eq!(args, ["-F", "none", "-p", "2222", "-l", "ops", "-o", "IdentitiesOnly=yes", "-i", "/keys/id_ed25519", "--", "203.0.113.10"]);
    }
}
