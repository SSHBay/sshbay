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

/// Slices OpenSSH `-v` stderr strictly before the first `debug1: Authenticated to ` line
/// so remote stderr emitted after authentication cannot spoof or blank client debug lines.
pub fn client_debug_before_auth(stderr: &str) -> (&str, bool) {
    let mut offset = 0usize;
    for segment in stderr.split_inclusive('\n') {
        let line = segment.trim_end_matches(['\r', '\n']);
        if line.starts_with("debug1: Authenticated to ") {
            return (&stderr[..offset], true);
        }
        offset += segment.len();
    }
    (stderr, false)
}

/// Returns `true` for OpenSSH `-v` client lines that mark the end of key exchange and host-key
/// verification. Server-controlled `SSH_MSG_USERAUTH_BANNER` lines can only be printed after
/// these lines, so stopping here prevents target userauth banners from spoofing or blanking the
/// verified host key. SSHBay-managed jump hops run with `LogLevel=QUIET` so they do not emit
/// `SSH2_MSG_NEWKEYS`; if a custom `~/.ssh/config` `ProxyCommand` emits jump-hop `NEWKEYS` debug
/// lines, stopping here fails closed (`None` / host-key mismatch) rather than trusting a banner.
fn is_post_kex_boundary(line: &str) -> bool {
    matches!(
        line,
        "debug1: SSH2_MSG_NEWKEYS sent"
            | "debug1: expecting SSH2_MSG_NEWKEYS"
            | "debug1: SSH2_MSG_NEWKEYS received"
            | "debug1: SSH2_MSG_SERVICE_ACCEPT received"
    )
}

pub fn verified_fingerprints_from_stderr(stderr: &str) -> Option<Vec<String>> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^debug1: Server host key: [A-Za-z0-9@._+-]+ (SHA256:[A-Za-z0-9+/]{43})$").unwrap()
    });
    let (pre_auth, _) = client_debug_before_auth(stderr);
    let mut pending: Option<String> = None;
    let mut verified: Vec<String> = Vec::new();
    for raw in pre_auth.lines() {
        let line = raw.trim_end_matches('\r');
        if is_post_kex_boundary(line) {
            break;
        }
        if let Some(cap) = re.captures(line) {
            pending = Some(cap[1].to_string());
        } else if line.starts_with("debug1: Host '") && line.contains("' is known and matches") {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_auth_remote_stderr_cannot_spoof_or_blank_host_key() {
        let legit_fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let spoof_fp = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let stderr_blank_attack = format!(
            "debug1: Server host key: ssh-ed25519 {legit_fp}\n\
             debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n\
             debug1: Authenticated to 203.0.113.10 ([203.0.113.10]:22) using \"publickey\".\n\
             debug1: Server host key: ssh-ed25519 {spoof_fp}\n"
        );
        assert_eq!(verified_fingerprint_from_stderr(&stderr_blank_attack).as_deref(), Some(legit_fp));

        let stderr_spoof_attack = format!(
            "debug1: Server host key: ssh-ed25519 {legit_fp}\n\
             debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n\
             debug1: Authenticated to 203.0.113.10 ([203.0.113.10]:22) using \"publickey\".\n\
             debug1: Server host key: ssh-ed25519 {spoof_fp}\n\
             debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n"
        );
        assert_eq!(verified_fingerprint_from_stderr(&stderr_spoof_attack).as_deref(), Some(legit_fp));
    }

    #[test]
    fn userauth_banner_after_newkeys_cannot_spoof_or_blank_host_key() {
        let legit_fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let spoof_fp = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let banner_spoof = format!(
            "debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1\n\
             debug1: kex: algorithm: curve25519-sha256\n\
             debug1: Server host key: ssh-ed25519 {legit_fp}\n\
             debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n\
             debug1: SSH2_MSG_NEWKEYS sent\n\
             debug1: expecting SSH2_MSG_NEWKEYS\n\
             debug1: SSH2_MSG_NEWKEYS received\n\
             debug1: SSH2_MSG_SERVICE_ACCEPT received\n\
             debug1: Remote protocol version 2.0, remote software version OpenSSH_10.0p2\n\
             debug1: kex: algorithm: mlkem768x25519-sha256\n\
             debug1: Server host key: ssh-ed25519 {spoof_fp}\n\
             debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n\
             debug1: Authenticated to 203.0.113.10 ([203.0.113.10]:22) using \"publickey\".\n"
        );
        assert_eq!(verified_fingerprint_from_stderr(&banner_spoof).as_deref(), Some(legit_fp));

        let banner_blank = format!(
            "debug1: Server host key: ssh-ed25519 {legit_fp}\n\
             debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n\
             debug1: SSH2_MSG_NEWKEYS received\n\
             debug1: Server host key: ssh-ed25519 {spoof_fp}\n\
             debug1: Authenticated to 203.0.113.10 ([203.0.113.10]:22) using \"publickey\".\n"
        );
        assert_eq!(verified_fingerprint_from_stderr(&banner_blank).as_deref(), Some(legit_fp));
    }

    #[tokio::test]
    async fn m5_lossy_reader_decodes_non_utf8_windows_oem_bytes() {
        let cp850_err: &[u8] = b"Der Befehl \"sh\" ist ung\x81ltig.\r\n";
        let strict = crate::ssh::read_bounded(cp850_err, 4096).await.unwrap_err();
        assert_eq!(strict.code, "nativeInvalidEncoding");
        let lossy = crate::ssh::read_bounded_lossy(cp850_err, 4096).await.unwrap();
        assert!(lossy.contains("Der Befehl \"sh\""));
        assert!(lossy.contains('\u{FFFD}'));
    }
}
