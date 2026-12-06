//! Candidate SSH host-key probing (`accept-new` against a disposable temp file with
//! `PreferredAuthentications=none`, `HashKnownHosts=no`, `CheckHostIP=no`), strict canonical
//! single-endpoint `known_hosts` validation (`C-1`), and multi-key probe verification (`L-3`).

use crate::acl::{ensure_private_dir, write_atomic};
use crate::error::{AppError, AppResult};
use crate::job_object::assign_child_to_job;
use crate::ssh::{
    resolve_alias, resolve_binding, resolve_profile_with_identity, ssh_executable, SshAliasBinding,
};
use crate::ssh_auth::SshAuthMode;
use crate::ssh_discovery::{validate_direct_config, DirectSshConfig};
use crate::ssh_error_classify::classify_ssh_stderr;
use crate::ssh_hostkey::{
    collect_revoked_fingerprints, collect_revoked_lines, known_host_line_fingerprint,
    verified_fingerprint_from_stderr, write_known_hosts_lease,
};
use crate::ssh_proxyjump::find_known_host_lines_for_target;
use crate::ssh_trust_store::{
    all_known_hosts_for_binding, inspect_endpoint_trust, pinned_known_hosts_path,
};
use crate::ssh_trust_store_io::trust_lookup_key;
use crate::storage::Store;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyProbeResult {
    pub status: String,
    pub endpoint: String,
    pub host_key_alias: Option<String>,
    pub lookup_host: String,
    pub lookup_port: u16,
    pub key_type: String,
    pub fingerprint: String,
    pub known_host_line: String,
    pub existing_fingerprints: Vec<String>,
    pub verification_method: Option<String>,
}

struct TempProbeFile(PathBuf);
impl Drop for TempProbeFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) async fn resolve_probe_binding(
    db_path: &Path,
    server_id: Option<&str>,
    alias: Option<&str>,
    direct: Option<DirectSshConfig>,
) -> AppResult<SshAliasBinding> {
    if let Some(sid) = server_id.map(str::trim).filter(|s| !s.is_empty()) {
        let store = Store::open(db_path)?;
        let prof = store.get_server(sid)?;
        return resolve_profile_with_identity(&prof, db_path).await;
    }
    if let Some(d) = direct {
        let valid = validate_direct_config(&d)?;
        let handle = alias
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("direct-probe");
        return resolve_binding(&SshAliasBinding {
            alias: handle.into(),
            host: valid.host.clone(),
            account: valid.user.clone(),
            port: valid.port,
            known_hosts: vec![],
            direct: Some(valid),
            proxy_jump: None,
            jump_hops: vec![],
            identity_override: None,
            user_override: None,
            host_key_alias: None,
        })
        .await;
    }
    let a = alias
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::bad_request("invalidArguments", "Provide serverId, alias, or direct target."))?;
    resolve_alias(a).await
}

/// Strictly parses a single unhashed, non-wildcard `known_hosts` line (`<host> <key-type> <base64>`),
/// verifying exact 3-token syntax and SSH wire key-type match inside the decoded base64 blob (`C-1`).
pub fn parse_single_known_host_key(line: &str) -> AppResult<(String, String, String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.chars().any(|c| c.is_control())
        || trimmed.len() > 4096
    {
        return Err(AppError::bad_request("invalidHostKeyLine", "Invalid known_hosts entry format."));
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() != 3 || parts[0].starts_with('@') || parts[0].starts_with('#') {
        return Err(AppError::bad_request("invalidHostKeyLine", "Expected '<host> <key-type> <base64-key>'."));
    }
    let host_tok = parts[0];
    if host_tok.starts_with("|1|")
        || host_tok.contains('*')
        || host_tok.contains('?')
        || host_tok.contains('!')
        || host_tok.contains(',')
    {
        return Err(AppError::bad_request(
            "invalidHostKeyLine",
            "Wildcard, negated, multi-host, or hashed known_hosts entries cannot be pinned directly.",
        ));
    }
    let key_type = parts[1];
    let b64 = parts[2];
    if !matches!(
        key_type,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
    ) {
        return Err(AppError::bad_request("invalidHostKeyLine", format!("Unsupported host key type: {key_type}")));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| AppError::bad_request("invalidHostKeyLine", "Host key base64 data is invalid."))?;
    if decoded.len() < 4 {
        return Err(AppError::bad_request("invalidHostKeyLine", "Host key payload is truncated."));
    }
    let klen = u32::from_be_bytes([decoded[0], decoded[1], decoded[2], decoded[3]]) as usize;
    if decoded.len() < 4 + klen || &decoded[4..4 + klen] != key_type.as_bytes() {
        return Err(AppError::bad_request(
            "invalidHostKeyLine",
            "Host key algorithm header does not match its base64 key payload.",
        ));
    }
    let fp = known_host_line_fingerprint(trimmed)
        .ok_or_else(|| AppError::bad_request("invalidHostKeyLine", "Could not compute SHA-256 fingerprint."))?;
    Ok((host_tok.to_string(), key_type.to_string(), b64.to_string(), fp))
}

/// Validates a single-endpoint `known_hosts` line against `binding` with literal host equality
/// (never wildcard expansion) and returns a canonically reconstructed `<lookup_key> <type> <b64>` line (`C-1`).
pub fn validate_known_host_line_for_binding(
    line: &str,
    expected_fp: &str,
    binding: &SshAliasBinding,
) -> AppResult<(String, String, String)> {
    let (host_tok, key_type, b64, fp) = parse_single_known_host_key(line)?;
    if fp != expected_fp.trim() {
        return Err(AppError::conflict(
            "hostKeyMismatch",
            "Host key line fingerprint does not match the verified fingerprint.",
        ));
    }
    let (eff_host, eff_port, allow_bare) = binding.effective_host_key_target();
    let lookup_key = trust_lookup_key(eff_host, eff_port, allow_bare);
    let clean_eff = eff_host.trim_matches(['[', ']']).to_ascii_lowercase();
    let eff_bracket = format!("[{clean_eff}]:{eff_port}");
    let clean_bind = binding.host.trim_matches(['[', ']']).to_ascii_lowercase();
    let bind_bracket = format!("[{clean_bind}]:{}", binding.port);

    let host_matches = if binding.host_key_alias.is_some() {
        host_tok.eq_ignore_ascii_case(&lookup_key)
            || host_tok.eq_ignore_ascii_case(&eff_bracket)
            || host_tok.eq_ignore_ascii_case(&clean_eff)
    } else if binding.port == 22 {
        host_tok.eq_ignore_ascii_case(&clean_bind) || host_tok.eq_ignore_ascii_case(&bind_bracket)
    } else {
        host_tok.eq_ignore_ascii_case(&bind_bracket)
    };
    if !host_matches {
        return Err(AppError::bad_request(
            "invalidHostKeyLine",
            "Host key entry does not match the target host/port.",
        ));
    }
    let canonical_line = format!("{lookup_key} {key_type} {b64}");
    Ok((canonical_line, key_type, fp))
}

async fn spawn_hostkey_probe(
    ssh: &Path,
    binding: &SshAliasBinding,
    strict_mode: &str,
    kh_file: &Path,
    jump_lease_path: Option<&Path>,
) -> AppResult<std::process::Output> {
    let kh_str = kh_file.to_string_lossy().replace('\\', "/");
    let mut args: Vec<String> = vec![
        "-v".into(),
        "-o".into(), "BatchMode=yes".into(),
        "-o".into(), format!("StrictHostKeyChecking={strict_mode}"),
        "-o".into(), "HashKnownHosts=no".into(),
        "-o".into(), "CheckHostIP=no".into(),
        "-o".into(), "UpdateHostKeys=no".into(),
        "-o".into(), "CanonicalizeHostname=no".into(),
        "-o".into(), "VerifyHostKeyDNS=no".into(),
        "-o".into(), "ForwardAgent=no".into(),
        "-o".into(), "ForwardX11=no".into(),
        "-o".into(), "ClearAllForwardings=yes".into(),
        "-o".into(), "PermitLocalCommand=no".into(),
        "-o".into(), "RequestTTY=no".into(),
        "-o".into(), "StdinNull=yes".into(),
        "-o".into(), "ControlMaster=no".into(),
        "-o".into(), "ControlPath=none".into(),
        "-o".into(), "PreferredAuthentications=none".into(),
        "-o".into(), "HostbasedAuthentication=no".into(),
        "-o".into(), "PasswordAuthentication=no".into(),
        "-o".into(), "KbdInteractiveAuthentication=no".into(),
        "-o".into(), "ConnectTimeout=8".into(),
        "-o".into(), "ConnectionAttempts=1".into(),
        "-o".into(), "FingerprintHash=sha256".into(),
        "-o".into(), "GlobalKnownHostsFile=none".into(),
        "-o".into(), format!("UserKnownHostsFile=\"{kh_str}\""),
    ];
    binding.push_target_args_with_lease(&mut args, jump_lease_path)?;
    args.push("true".into());

    let mut cmd = Command::new(ssh);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_SK_PROVIDER")
        .env_remove("OPENSSH_STDIO_MODE")
        .env("SSH_ASKPASS_REQUIRE", "never");
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }
    let child = cmd
        .spawn()
        .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not start native OpenSSH process."))?;
    assign_child_to_job(child.id());
    tokio::time::timeout(Duration::from_secs(12), child.wait_with_output())
        .await
        .map_err(|_| AppError::unavailable("connectionTimedOut", "Timed out probing the server's SSH host key."))?
        .map_err(|_| AppError::unavailable("nativeReadFailed", "Failed reading OpenSSH host-key probe output."))
}

/// Probes a target SSH server's candidate host key into a disposable temp file (`accept-new`,
/// `PreferredAuthentications=none`, `HashKnownHosts=no`) and immediately deletes it on drop.
pub async fn probe_candidate_host_key(
    data_dir: &Path,
    db_path: &Path,
    server_id: Option<&str>,
    alias: Option<&str>,
    direct: Option<DirectSshConfig>,
) -> AppResult<HostKeyProbeResult> {
    let binding = resolve_probe_binding(db_path, server_id, alias, direct).await?;
    let existing = inspect_endpoint_trust(data_dir, Some(db_path), &binding)?;
    let (eff_host, eff_port, allow_bare) = binding.effective_host_key_target();
    let all_paths = all_known_hosts_for_binding(data_dir, &binding);

    let tmp_dir = data_dir.join("tmp");
    ensure_private_dir(&tmp_dir)?;
    let probe_file = TempProbeFile(tmp_dir.join(format!("kh-probe-{}.tmp", uuid::Uuid::new_v4().simple())));
    write_atomic(&probe_file.0, b"")?;

    let jump_lease = if !binding.jump_hops.is_empty() {
        let mut hop_lines = Vec::new();
        let mut seen = HashSet::new();
        let mut all_hop_paths = all_paths.clone();
        let private_store = pinned_known_hosts_path(data_dir);
        for hop in &binding.jump_hops {
            let mut hp = vec![private_store.clone()];
            for p in &hop.known_hosts {
                if !hp.contains(p) { hp.push(p.clone()); }
                if !all_hop_paths.contains(p) { all_hop_paths.push(p.clone()); }
            }
            let (hh, hport, hbare) = hop.effective_host_key_target();
            let (lines, _) = find_known_host_lines_for_target(&hp, hh, hport, hbare)?;
            if lines.is_empty() {
                return Err(AppError::forbidden(
                    "hostKeyMissing",
                    format!("ProxyJump hop '{}' must be verified and pinned before probing the target.", hop.spec),
                ));
            }
            for l in lines {
                if seen.insert(l.clone()) { hop_lines.push(l); }
            }
        }
        for rev in collect_revoked_lines(&all_hop_paths) {
            if seen.insert(rev.clone()) { hop_lines.push(rev); }
        }
        Some(write_known_hosts_lease(data_dir, &hop_lines)?)
    } else {
        None
    };

    let ssh = ssh_executable()?;
    let output = spawn_hostkey_probe(
        &ssh,
        &binding,
        "accept-new",
        &probe_file.0,
        jump_lease.as_ref().map(|l| l.path.as_path()),
    )
    .await?;

    let captured = std::fs::read_to_string(&probe_file.0).unwrap_or_default();
    let candidate_line = captured
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#') && known_host_line_fingerprint(l).is_some())
        .map(str::to_string);

    let Some(raw_line) = candidate_line else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let classified = classify_ssh_stderr(
            &stderr,
            output.status.code().unwrap_or(-1),
            SshAuthMode::Auto,
            binding.proxy_jump.is_some(),
            None,
        );
        return Err(AppError::unavailable(classified.code, classified.detail));
    };

    let (_, mut key_type, b64, mut fingerprint) = parse_single_known_host_key(&raw_line)?;
    let lookup_key = trust_lookup_key(eff_host, eff_port, allow_bare);
    let mut canonical_line = format!("{lookup_key} {key_type} {b64}");
    let revoked = collect_revoked_fingerprints(&all_paths);

    // Multi-key check (`L-3`): if a different key algorithm is already pinned (e.g. RSA pinned while
    // default probe negotiated Ed25519), check whether the server still proves a pinned key first.
    let mut verified_existing = existing.fingerprints.iter().any(|fp| fp == &fingerprint);
    if !verified_existing && !existing.lines.is_empty() && existing.status != "revoked" && !revoked.contains(&fingerprint) {
        let mut verify_lines = existing.lines.clone();
        for rev_l in collect_revoked_lines(&all_paths) {
            if !verify_lines.contains(&rev_l) {
                verify_lines.push(rev_l);
            }
        }
        if let Ok(verify_lease) = write_known_hosts_lease(data_dir, &verify_lines) {
            if let Ok(verify_out) = spawn_hostkey_probe(
                &ssh,
                &binding,
                "yes",
                &verify_lease.path,
                jump_lease.as_ref().map(|l| l.path.as_path()),
            )
            .await
            {
                let vstderr = String::from_utf8_lossy(&verify_out.stderr);
                if let Some(vfp) = verified_fingerprint_from_stderr(&vstderr) {
                    if !revoked.contains(&vfp) && existing.fingerprints.iter().any(|fp| fp == &vfp) {
                        verified_existing = true;
                        fingerprint = vfp.clone();
                        if let Some(matched_line) = existing.lines.iter().find(|l| known_host_line_fingerprint(l).as_deref() == Some(vfp.as_str())) {
                            if let Ok((_, kt, kb64, _)) = parse_single_known_host_key(matched_line) {
                                key_type = kt;
                                canonical_line = format!("{lookup_key} {key_type} {kb64}");
                            }
                        }
                    }
                }
            }
        }
    }

    let status = if revoked.contains(&fingerprint) || existing.status == "revoked" {
        "revoked"
    } else if verified_existing {
        "pinned"
    } else if !existing.fingerprints.is_empty() {
        "mismatch"
    } else {
        "unknown"
    };

    Ok(HostKeyProbeResult {
        status: status.into(),
        endpoint: binding.endpoint(),
        host_key_alias: binding.host_key_alias.clone(),
        lookup_host: eff_host.to_string(),
        lookup_port: eff_port,
        key_type,
        fingerprint,
        known_host_line: canonical_line,
        existing_fingerprints: existing.fingerprints,
        verification_method: existing.verification_method,
    })
}
