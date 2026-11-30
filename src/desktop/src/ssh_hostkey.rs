//! OpenSSH known_hosts pinning lease and ProxyJump-safe host key verification.

use crate::acl::{ensure_private_dir, write_atomic};
use crate::error::{AppError, AppResult};
use crate::ssh::SshAliasBinding;
use crate::ssh_proxyjump::find_known_host_lines_for_endpoint;
use base64::Engine;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Ephemeral pinned known_hosts file containing ONLY lines matching the verified SHA256 fingerprint.
pub struct PinnedKnownHostsLease {
    pub path: PathBuf,
}

impl Drop for PinnedKnownHostsLease {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn acquire_pinned_known_hosts(
    data_dir: &Path,
    binding: &SshAliasBinding,
    expected_host_key: &str,
) -> AppResult<PinnedKnownHostsLease> {
    if !expected_host_key.starts_with("SHA256:") || expected_host_key.len() != 50 {
        return Err(AppError::forbidden("hostTrustRequired", "Invalid pinned SSH host key fingerprint."));
    }
    let mut matched = Vec::new();
    for path in &binding.known_hosts {
        let Ok(meta) = std::fs::metadata(path) else { continue };
        if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(path) else { continue };
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(first) = line.split_whitespace().next() {
                if first.eq_ignore_ascii_case("@revoked") {
                    if known_host_line_fingerprint(line).as_deref() == Some(expected_host_key) {
                        return Err(AppError::forbidden(
                            "hostTrustRequired",
                            "Verified SSH host key is marked @revoked in known_hosts.",
                        ));
                    }
                    continue;
                }
                if first.starts_with('@') {
                    continue;
                }
            }
            if known_host_line_fingerprint(line).as_deref() == Some(expected_host_key) {
                matched.push(line.to_string());
            }
        }
    }
    if matched.is_empty() {
        return Err(AppError::forbidden(
            "hostTrustRequired",
            "Verified SSH host key was not found in known_hosts. Re-verify via native OpenSSH.",
        ));
    }
    let mut seen: HashSet<String> = matched.iter().cloned().collect();
    for hop in &binding.jump_hops {
        let (hop_lines, _) = find_known_host_lines_for_endpoint(&hop.known_hosts, &hop.host, hop.port)?;
        if hop_lines.is_empty() {
            return Err(AppError::forbidden(
                "hostKeyMissing",
                format!(
                    "ProxyJump hop '{}' is not pinned in known_hosts yet. Verify and pin the jump host first.",
                    hop.spec
                ),
            ));
        }
        for line in hop_lines {
            if seen.insert(line.clone()) {
                matched.push(line);
            }
        }
    }
    let tmp_dir = data_dir.join("tmp");
    ensure_private_dir(&tmp_dir)?;
    let path = tmp_dir.join(format!("kh-{}.hosts", uuid::Uuid::new_v4().simple()));
    let body = format!("{}\n", matched.join("\n"));
    write_atomic(&path, body.as_bytes())?;
    Ok(PinnedKnownHostsLease { path })
}

pub fn known_host_line_fingerprint(line: &str) -> Option<String> {
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let (key_type, b64) = if first.starts_with('@') {
        let _hosts = parts.next()?;
        (parts.next()?, parts.next()?)
    } else {
        (parts.next()?, parts.next()?)
    };
    if !key_type.starts_with("ssh-") && !key_type.starts_with("ecdsa-") && !key_type.starts_with("sk-") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let digest = Sha256::digest(&decoded);
    let fp = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    Some(format!("SHA256:{fp}"))
}

pub fn verified_fingerprints_from_stderr(stderr: &str) -> Option<Vec<String>> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^debug1: Server host key: [A-Za-z0-9@._+-]+ (SHA256:[A-Za-z0-9+/]{43})$").unwrap()
    });
    let mut pending: Option<String> = None;
    let mut verified: Vec<String> = Vec::new();
    for raw in stderr.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(cap) = re.captures(line) {
            pending = Some(cap[1].to_string());
        } else if line.contains("is known and matches") {
            let fp = pending.take()?;
            verified.push(fp);
        }
    }
    if pending.is_some() {
        return None;
    }
    Some(verified)
}

pub fn verified_fingerprint_from_stderr(stderr: &str) -> Option<String> {
    verified_fingerprints_from_stderr(stderr).and_then(|mut v| v.pop())
}

pub fn stderr_contains_verified_fingerprint(stderr: &str, expected: &str) -> bool {
    verified_fingerprints_from_stderr(stderr)
        .map(|list| list.iter().any(|fp| fp == expected))
        .unwrap_or(false)
}
