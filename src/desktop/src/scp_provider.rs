//! Hardened native OpenSSH `scp.exe` provider (`ModernScp` and explicit opt-in `LegacyScp -O`)
//! plus `FT-2A` desktop-only interactive Local OpenSSH Console launcher (`ADR-010`).
//!
//! Security defenses:
//! - `CVE-2019-6111`: downloads strictly into an empty `.sshbay-scp-stage-<uuid>` quarantine dir
//!   (never `-T`); Rust recursively audits entry count, basename, and symlinks/reparse points.
//! - `CVE-2020-15778`: strict ASCII allowlist (`[A-Za-z0-9._/+-]`, optional `~/`) on `LegacyScp` remote paths.
//! - `Decision 2A`: `REQUIRED_OPTIONS`, hardened `ProxyCommand` (`build_hardened_proxy_command`),
//!   `PinnedKnownHostsLease`, and post-exit fingerprint + `@revoked` verification.

use crate::commander_local::validate_local_entry_name;
use crate::commander_local_guard::is_local_link_or_reparse;
use crate::commander_remote::validate_remote_segment;
use crate::error::{AppError, AppResult};
pub use crate::scp_console::{launch_console_scp_transfer, ConsoleScpLaunchResult};
pub use crate::scp_quarantine::{audit_and_promote_quarantine, ScpQuarantineGuard};
use crate::scp_quarantine::{prewalk_local_scp_upload_dir, sha256_file};
use crate::sftp_path::{ensure_safe_sftp_mutate, join_sftp_path, normalize_sftp_input_path};
use crate::sftp_stream::cancel_reason_to_err;
use crate::sftp_transfer::TransferOutcome;
use crate::ssh::{
    run_ssh, scp_executable, ssh_executable, verified_fingerprint_from_stderr, PinnedKnownHostsLease,
    SshAliasBinding, REQUIRED_OPTIONS,
};
use crate::ssh_auth::SshAuthMode;
use crate::ssh_discovery::expand_ssh_path;
use crate::ssh_error_classify::classify_ssh_stderr;
use crate::ssh_hostkey::collect_revoked_fingerprints;
use crate::ssh_proxyjump::build_hardened_proxy_command;
use crate::ssh_trust_store::all_known_hosts_for_binding;
use crate::transfer_types::{
    numbered_rename_candidate, CancelReason, ConflictPolicy, TransferOptions,
};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::oneshot;

/// `CVE-2020-15778` defense: strict ASCII allowlist for `LegacyScp (-O)` remote paths because
/// legacy `scp` hands the remote operand unquoted to the remote login shell (`sh -c`).
pub fn validate_legacy_scp_remote_path(raw: &str) -> AppResult<String> {
    if raw.chars().any(|c| c.is_control() || c == '\0') {
        return Err(AppError::bad_request(
            "unsafeLegacyScpPath",
            "Remote path contains control characters blocked in Legacy SCP (-O). Use SFTP for special-character filenames.",
        ));
    }
    let norm = normalize_sftp_input_path(raw)?;
    if norm.starts_with('-') {
        return Err(AppError::bad_request("unsafeLegacyScpPath", "Remote path cannot start with '-'."));
    }
    let check_part = norm.strip_prefix("~/").unwrap_or(&norm);
    let valid_chars = if norm == "~" {
        true
    } else {
        check_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'+' | b'-'))
    };
    if !valid_chars {
        return Err(AppError::bad_request(
            "unsafeLegacyScpPath",
            "Remote path contains whitespace or shell metacharacters blocked in Legacy SCP (-O). Use SFTP instead.",
        ));
    }
    Ok(norm)
}

pub fn validate_scp_operand_not_flag(operand: &str) -> AppResult<()> {
    if operand.starts_with('-') {
        return Err(AppError::bad_request("invalidPath", "Transfer operand cannot start with '-'."));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_scp_common_args(
    binding: &SshAliasBinding,
    lease_path: &Path,
    auth_mode: SshAuthMode,
    legacy: bool,
    recursive: bool,
    preserve_ts: bool,
    bandwidth_kbps: u64,
    batch_mode: bool,
) -> AppResult<Vec<String>> {
    let ssh = ssh_executable()?;
    let kh = lease_path.to_string_lossy().replace('\\', "/");
    let mut args = vec!["-S".into(), ssh.to_string_lossy().into_owned()];
    for opt in REQUIRED_OPTIONS {
        if matches!(*opt, "RequestTTY=no" | "SessionType=default" | "StdinNull=yes") {
            continue;
        }
        if !batch_mode
            && matches!(
                *opt,
                "BatchMode=yes"
                    | "PasswordAuthentication=no"
                    | "KbdInteractiveAuthentication=no"
                    | "PreferredAuthentications=publickey"
            )
        {
            continue;
        }
        args.push("-o".into());
        args.push((*opt).into());
    }
    args.extend([
        "-o".into(), "GlobalKnownHostsFile=none".into(),
        "-o".into(), format!("UserKnownHostsFile=\"{kh}\""),
    ]);
    if batch_mode {
        args.push("-B".into());
        args.extend(["-v".into(), "-o".into(), "LogLevel=DEBUG1".into()]);
    }
    if auth_mode == SshAuthMode::Agent {
        args.extend(["-o".into(), "IdentityFile=none".into(), "-o".into(), "IdentitiesOnly=no".into()]);
    }
    if legacy {
        args.push("-O".into());
    }
    if recursive {
        args.push("-r".into());
    }
    if preserve_ts {
        args.push("-p".into());
    }
    if bandwidth_kbps > 0 {
        let kbits = bandwidth_kbps.saturating_mul(8).clamp(8, 80_000_000);
        args.push("-l".into());
        args.push(kbits.to_string());
    }
    if binding.direct.is_some() {
        args.extend(["-F".into(), "none".into()]);
    }
    if binding.port != 22 {
        args.push("-P".into());
        args.push(binding.port.to_string());
    }
    let raw_id = binding
        .identity_override
        .as_deref()
        .or_else(|| binding.direct.as_ref().and_then(|d| d.identity_file.as_deref()));
    if let Some(id_file) = raw_id {
        let expanded = expand_ssh_path(id_file).to_string_lossy().into_owned();
        args.extend(["-i".into(), expanded, "-o".into(), "IdentitiesOnly=yes".into()]);
    }
    if !binding.jump_hops.is_empty() {
        if let Some(pc) = build_hardened_proxy_command(&ssh, &binding.jump_hops, Some(lease_path))? {
            args.extend(["-o".into(), "ProxyJump=none".into(), "-o".into(), format!("ProxyCommand={pc}")]);
        }
    }
    Ok(args)
}

pub(crate) fn format_scp_remote_target(binding: &SshAliasBinding, remote_path: &str) -> AppResult<String> {
    let host_part = if let Some(ref d) = binding.direct {
        let user = binding.user_override.as_deref().unwrap_or(&d.user);
        validate_scp_operand_not_flag(user)?;
        validate_scp_operand_not_flag(&d.host)?;
        let h = if d.host.contains(':') && !d.host.starts_with('[') {
            format!("[{}]", d.host)
        } else {
            d.host.clone()
        };
        format!("{user}@{h}")
    } else {
        validate_scp_operand_not_flag(&binding.alias)?;
        if let Some(ref u) = binding.user_override {
            validate_scp_operand_not_flag(u)?;
            format!("{u}@{}", binding.alias)
        } else {
            binding.alias.clone()
        }
    };
    Ok(format!("{host_part}:{remote_path}"))
}

async fn run_scp_process(
    args: &[String],
    direction: &str,
    mut cancel_rx: oneshot::Receiver<CancelReason>,
) -> AppResult<(i32, String)> {
    let scp = scp_executable()?;
    let mut cmd = Command::new(scp);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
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
        .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not start native OpenSSH scp.exe."))?;
    crate::job_object::assign_child_to_job(child.id());

    let mut stderr = child.stderr.take().unwrap();
    let stderr_task = tokio::spawn(async move {
        let mut acc = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            match stderr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if acc.len() < 64 * 1024 {
                        acc.extend_from_slice(&buf[..(64 * 1024 - acc.len()).min(n)]);
                    }
                }
            }
        }
        String::from_utf8_lossy(&acc).into_owned()
    });

    let status = tokio::select! {
        reason = &mut cancel_rx => {
            let _ = child.kill().await;
            return Err(cancel_reason_to_err(reason, direction));
        }
        w = child.wait() => w?,
    };
    let stderr_str = tokio::time::timeout(Duration::from_secs(3), stderr_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    Ok((status.code().unwrap_or(1), stderr_str))
}

fn verify_scp_exit_and_host_key(
    data_dir: &Path,
    binding: &SshAliasBinding,
    expected_hk: &str,
    auth_mode: SshAuthMode,
    exit_code: i32,
    stderr_str: &str,
) -> AppResult<()> {
    let revoked = collect_revoked_fingerprints(&all_known_hosts_for_binding(data_dir, binding));
    if let Some(fp) = verified_fingerprint_from_stderr(stderr_str) {
        if revoked.contains(&fp) {
            return Err(AppError::forbidden("hostKeyRevoked", "The remote SSH host key is marked @revoked."));
        }
        if fp != expected_hk {
            return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch during SCP transfer."));
        }
    } else if exit_code == 0 {
        return Err(AppError::conflict("remoteIdentityChanged", "Missing SSH host key verification from scp.exe stderr."));
    }
    if exit_code != 0 {
        let classified = classify_ssh_stderr(stderr_str, exit_code, auth_mode, binding.proxy_jump.is_some(), None);
        return Err(AppError::unavailable(classified.code, classified.detail));
    }
    Ok(())
}

/// POSIX-quotes a remote path while safely expanding a leading `~` or `~/` via `"$HOME"`.
pub(crate) fn shell_quote_remote_path_allowing_tilde(remote_path: &str) -> String {
    if remote_path == "~" {
        "\"$HOME\"".into()
    } else if let Some(rest) = remote_path.strip_prefix("~/") {
        format!("\"$HOME\"/'{}'", rest.replace('\'', "'\\''"))
    } else {
        format!("'{}'", remote_path.replace('\'', "'\\''"))
    }
}

/// Checks whether a remote target exists before `scp` upload (which has no `--no-clobber` flag)
/// using a read-only POSIX check on strictly quoted paths; fails closed if indeterminate.
async fn check_remote_exists_for_scp(
    binding: &SshAliasBinding,
    lease_path: &Path,
    expected_hk: &str,
    remote_path: &str,
) -> AppResult<Option<bool>> {
    let quoted = shell_quote_remote_path_allowing_tilde(remote_path);
    let cmd = format!("if [ -e {quoted} ]; then printf EXISTS; else printf ABSENT; fi");
    let out = run_ssh(binding, Some(lease_path), &cmd, None, Duration::from_secs(10), 256).await?;
    if out.host_key.as_deref() != Some(expected_hk) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    match out.stdout.trim() {
        "EXISTS" => Ok(Some(true)),
        "ABSENT" => Ok(Some(false)),
        _ => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_scp_upload(
    data_dir: &Path,
    binding: &SshAliasBinding,
    expected_hk: &str,
    lease: &PinnedKnownHostsLease,
    auth_mode: SshAuthMode,
    src: &Path,
    remote_dir_raw: &str,
    legacy: bool,
    opts: &TransferOptions,
    bandwidth_kbps: u64,
    cancel_rx: oneshot::Receiver<CancelReason>,
) -> AppResult<TransferOutcome> {
    let remote_dir = if legacy {
        validate_legacy_scp_remote_path(remote_dir_raw)?
    } else {
        normalize_sftp_input_path(remote_dir_raw)?
    };
    let meta = std::fs::symlink_metadata(src)?;
    if is_local_link_or_reparse(&meta) {
        return Err(AppError::forbidden("symlinkBlocked", "Refusing to upload symlinks or NTFS reparse points."));
    }
    let raw_name = src
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| AppError::bad_request("invalidPath", "Local source must have a valid UTF-8 name."))?;
    let safe_name = validate_remote_segment(raw_name)?;
    let mut remote_dest = join_sftp_path(&remote_dir, &safe_name);
    if legacy {
        remote_dest = validate_legacy_scp_remote_path(&remote_dest)?;
    }
    ensure_safe_sftp_mutate(&remote_dest, None)?;

    let is_dir = meta.is_dir();
    let (bytes, files_total) = if is_dir {
        prewalk_local_scp_upload_dir(src)?
    } else {
        (meta.len(), 1)
    };

    // Enforce ConflictPolicy because `scp.exe` overwrites unconditionally by default.
    if opts.conflict_policy != ConflictPolicy::Overwrite {
        match check_remote_exists_for_scp(binding, &lease.path, expected_hk, &remote_dest).await? {
            Some(true) => match opts.conflict_policy {
                ConflictPolicy::Ask => {
                    return Err(AppError::conflict("fileExists", "Remote destination already exists."));
                }
                ConflictPolicy::Skip => {
                    return Ok(TransferOutcome {
                        bytes: 0,
                        total: bytes,
                        sha256: None,
                        dest_path: remote_dest,
                        files_completed: 0,
                        files_total,
                        symlinks_skipped: 0,
                        files_skipped: files_total,
                    });
                }
                ConflictPolicy::Rename => {
                    let mut chosen = None;
                    for idx in 1..=999u32 {
                        let cand_name = numbered_rename_candidate(&safe_name, idx);
                        let cand = join_sftp_path(&remote_dir, &cand_name);
                        if legacy && validate_legacy_scp_remote_path(&cand).is_err() {
                            return Err(AppError::bad_request("unsafeLegacyScpPath", "Rename conflict policy requires SFTP."));
                        }
                        if check_remote_exists_for_scp(binding, &lease.path, expected_hk, &cand).await? == Some(false) {
                            chosen = Some(cand);
                            break;
                        }
                    }
                    remote_dest = chosen.ok_or_else(|| {
                        AppError::conflict("fileExists", "Could not allocate a unique remote filename.")
                    })?;
                }
                ConflictPolicy::Overwrite => {}
            },
            Some(false) => {}
            None => {
                return Err(AppError::conflict(
                    "fileExists",
                    "Could not verify whether remote target exists before SCP upload; enable Overwrite or use SFTP.",
                ));
            }
        }
    }

    let src_str = src.to_string_lossy().into_owned();
    validate_scp_operand_not_flag(&src_str)?;
    let remote_spec = format_scp_remote_target(binding, &remote_dest)?;
    let mut args = build_scp_common_args(
        binding, &lease.path, auth_mode, legacy, is_dir, opts.preserve_timestamps, bandwidth_kbps, true,
    )?;
    args.push("--".into());
    args.push(src_str);
    args.push(remote_spec);

    let (code, stderr_str) = run_scp_process(&args, "upload", cancel_rx).await?;
    verify_scp_exit_and_host_key(data_dir, binding, expected_hk, auth_mode, code, &stderr_str)?;
    let sha = if is_dir { None } else { sha256_file(src).ok() };
    Ok(TransferOutcome {
        bytes,
        total: bytes,
        sha256: sha,
        dest_path: remote_dest,
        files_completed: files_total,
        files_total,
        symlinks_skipped: 0,
        files_skipped: 0,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_scp_download(
    data_dir: &Path,
    binding: &SshAliasBinding,
    expected_hk: &str,
    lease: &PinnedKnownHostsLease,
    auth_mode: SshAuthMode,
    remote_raw: &str,
    local_dir: &Path,
    legacy: bool,
    recursive: bool,
    opts: &TransferOptions,
    bandwidth_kbps: u64,
    cancel_rx: oneshot::Receiver<CancelReason>,
) -> AppResult<TransferOutcome> {
    let remote_path = if legacy {
        validate_legacy_scp_remote_path(remote_raw)?
    } else {
        normalize_sftp_input_path(remote_raw)?
    };
    let expected_name = remote_path.rsplit('/').next().unwrap_or("");
    let safe_expected = validate_local_entry_name(expected_name)?;

    let quarantine = ScpQuarantineGuard::create(local_dir)?;
    let stage_str = quarantine.dir.to_string_lossy().into_owned();
    let remote_spec = format_scp_remote_target(binding, &remote_path)?;
    let mut args = build_scp_common_args(
        binding, &lease.path, auth_mode, legacy, recursive, opts.preserve_timestamps, bandwidth_kbps, true,
    )?;
    args.push("--".into());
    args.push(remote_spec);
    args.push(stage_str);

    let (code, stderr_str) = run_scp_process(&args, "download", cancel_rx).await?;
    verify_scp_exit_and_host_key(data_dir, binding, expected_hk, auth_mode, code, &stderr_str)?;

    let (final_path, bytes, sha, count) =
        audit_and_promote_quarantine(&quarantine.dir, &safe_expected, local_dir, opts.conflict_policy)?;
    let skipped = count == 0 && bytes == 0 && matches!(opts.conflict_policy, ConflictPolicy::Skip);
    Ok(TransferOutcome {
        bytes,
        total: bytes,
        sha256: sha,
        dest_path: final_path.to_string_lossy().into_owned(),
        files_completed: count,
        files_total: if skipped { 1 } else { count },
        symlinks_skipped: 0,
        files_skipped: if skipped { 1 } else { 0 },
    })
}
