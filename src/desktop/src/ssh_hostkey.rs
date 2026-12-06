//! OpenSSH known_hosts pinning lease, HostKeyAlias / `@cert-authority` / `@revoked` matching,
//! and ProxyJump-safe host-key verification (`ADR-009` / `Decision 2A`).

use crate::acl::{ensure_private_dir, write_atomic};
use crate::error::{AppError, AppResult};
use crate::ssh::SshAliasBinding;
use crate::ssh_discovery::split_ssh_tokens;
use crate::ssh_proxyjump::find_known_host_lines_for_target;
use crate::ssh_trust_store::pinned_known_hosts_path;
use base64::Engine;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Ephemeral pinned known_hosts file containing ONLY verified matching lines / CA lines.
pub struct PinnedKnownHostsLease {
    pub path: PathBuf,
}

impl Drop for PinnedKnownHostsLease {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Shared `ssh -G` `userknownhostsfile` / `globalknownhostsfile` token expander.
pub(crate) fn append_known_hosts_tokens(val: &str, home: &Path, prog_data: &str, out: &mut Vec<PathBuf>) {
    for tok in split_ssh_tokens(val) {
        if tok.eq_ignore_ascii_case("none") || out.len() >= 16 {
            continue;
        }
        let expanded = if let Some(rest) = tok.strip_prefix("~/").or_else(|| tok.strip_prefix("~\\")) {
            home.join(rest)
        } else if let Some(rest) = tok.strip_prefix("__PROGRAMDATA__") {
            PathBuf::from(prog_data).join(rest.trim_start_matches(['/', '\\']))
        } else {
            PathBuf::from(&tok)
        };
        if expanded.is_absolute() && !out.contains(&expanded) {
            out.push(expanded);
        }
    }
}

/// Wildcard matching (`*` and `?`, case-insensitive) for OpenSSH `known_hosts` patterns.
fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Evaluates an OpenSSH comma-separated host pattern list (including `!negation` and `*`/`?`).
pub fn host_pattern_matches_list(
    pattern_list: &str,
    host: &str,
    port: u16,
    allow_bare_host_on_non22: bool,
) -> bool {
    let clean_host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let bracket = format!("[{clean_host}]:{port}");
    let match_one = |pat: &str| -> bool {
        if port == 22 || allow_bare_host_on_non22 {
            wildcard_match_ci(pat, &clean_host) || wildcard_match_ci(pat, &bracket)
        } else {
            wildcard_match_ci(pat, &bracket)
        }
    };
    let mut matched = false;
    for raw in pattern_list.split(',') {
        let pat = raw.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(neg) = pat.strip_prefix('!') {
            if !neg.is_empty() && match_one(neg) {
                return false;
            }
        } else if match_one(pat) {
            matched = true;
        }
    }
    matched
}

pub fn collect_revoked_lines(paths: &[PathBuf]) -> Vec<String> {
    let mut lines = Vec::new();
    let mut seen = HashSet::new();
    for path in paths {
        let Ok(meta) = std::fs::metadata(path) else { continue };
        if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else { continue };
        let content = String::from_utf8_lossy(&bytes);
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.split_whitespace().next().is_some_and(|t| t.eq_ignore_ascii_case("@revoked"))
                && known_host_line_fingerprint(line).is_some()
                && seen.insert(line.to_string())
            {
                lines.push(line.to_string());
            }
        }
    }
    lines
}

pub fn collect_revoked_fingerprints(paths: &[PathBuf]) -> HashSet<String> {
    collect_revoked_lines(paths)
        .iter()
        .filter_map(|line| known_host_line_fingerprint(line))
        .collect()
}

pub fn acquire_pinned_known_hosts(
    data_dir: &Path,
    binding: &SshAliasBinding,
    expected_host_key: &str,
) -> AppResult<PinnedKnownHostsLease> {
    if !expected_host_key.starts_with("SHA256:") || expected_host_key.len() != 50 {
        return Err(AppError::forbidden("hostTrustRequired", "Invalid pinned SSH host key fingerprint."));
    }
    let mut all_paths = Vec::with_capacity(binding.known_hosts.len() + 1);
    let pinned_store = pinned_known_hosts_path(data_dir);
    all_paths.push(pinned_store.clone());
    for p in &binding.known_hosts {
        if !all_paths.contains(p) {
            all_paths.push(p.clone());
        }
    }
    let revoked_fps = collect_revoked_fingerprints(&all_paths);
    if revoked_fps.contains(expected_host_key) {
        return Err(AppError::forbidden(
            "hostKeyRevoked",
            "Verified SSH host key is marked @revoked in known_hosts.",
        ));
    }

    let (eff_host, eff_port, allow_bare) = binding.effective_host_key_target();
    let mut matched = Vec::new();
    let mut seen = HashSet::new();
    for path in &all_paths {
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
            let mut parts = line.split_whitespace();
            let Some(first) = parts.next() else { continue };
            if first.eq_ignore_ascii_case("@revoked") {
                continue;
            }
            if first.eq_ignore_ascii_case("@cert-authority") {
                let Some(host_pats) = parts.next() else { continue };
                if host_pattern_matches_list(host_pats, eff_host, eff_port, allow_bare) {
                    if let Some(ca_fp) = known_host_line_fingerprint(line) {
                        if !revoked_fps.contains(&ca_fp) && seen.insert(line.to_string()) {
                            matched.push(line.to_string());
                        }
                    }
                }
                continue;
            }
            if first.starts_with('@') {
                continue;
            }
            let host_matches = if binding.host_key_alias.is_some() {
                first.starts_with("|1|") || host_pattern_matches_list(first, eff_host, eff_port, allow_bare)
            } else {
                first.starts_with("|1|")
                    || host_pattern_matches_list(first, eff_host, eff_port, allow_bare)
                    || host_pattern_matches_list(first, &binding.host, binding.port, false)
                    || host_pattern_matches_list(first, &binding.alias, binding.port, true)
            };
            if host_matches
                && known_host_line_fingerprint(line).as_deref() == Some(expected_host_key)
                && seen.insert(line.to_string())
            {
                matched.push(line.to_string());
            }
        }
    }
    if matched.is_empty() {
        return Err(AppError::forbidden(
            "hostTrustRequired",
            "Verified SSH host key was not found in known_hosts or SSHBay's trust store. Verify and pin it first.",
        ));
    }
    for hop in &binding.jump_hops {
        let mut hop_paths = vec![pinned_store.clone()];
        for p in &hop.known_hosts {
            if !hop_paths.contains(p) {
                hop_paths.push(p.clone());
            }
            if !all_paths.contains(p) {
                all_paths.push(p.clone());
            }
        }
        let (h_host, h_port, h_bare) = hop.effective_host_key_target();
        let (hop_lines, _) = find_known_host_lines_for_target(&hop_paths, h_host, h_port, h_bare)?;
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
    for rev_line in collect_revoked_lines(&all_paths) {
        if seen.insert(rev_line.clone()) {
            matched.push(rev_line);
        }
    }
    write_known_hosts_lease(data_dir, &matched)
}

pub(crate) fn write_known_hosts_lease(data_dir: &Path, lines: &[String]) -> AppResult<PinnedKnownHostsLease> {
    let tmp_dir = data_dir.join("tmp");
    ensure_private_dir(&tmp_dir)?;
    let path = tmp_dir.join(format!("kh-{}.hosts", uuid::Uuid::new_v4().simple()));
    let body = format!("{}\n", lines.join("\n"));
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
        Regex::new(r"^debug1: Server host (?:key|certificate): [A-Za-z0-9@._+-]+ (SHA256:[A-Za-z0-9+/]{43})(?:[ ,].*)?$").unwrap()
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
    fn host_pattern_supports_wildcards_negation_and_host_key_alias() {
        assert!(host_pattern_matches_list("*.example.com", "web.example.com", 22, false));
        assert!(!host_pattern_matches_list("*.example.com,!bad.example.com", "bad.example.com", 22, false));
        assert!(host_pattern_matches_list("[10.0.0.5]:2222", "10.0.0.5", 2222, false));
        assert!(!host_pattern_matches_list("10.0.0.5", "10.0.0.5", 2222, false));
        assert!(host_pattern_matches_list("my-alias", "my-alias", 2222, true));
    }

    #[test]
    fn extracts_host_certificate_fingerprints_and_blocks_post_auth_spoof() {
        let cert_fp = "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
        let cert_stderr = format!(
            "debug1: Server host certificate: ssh-ed25519-cert-v01@openssh.com {cert_fp}, serial 42 ID \"prod\" CA ssh-ed25519 SHA256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD\n\
             debug1: Host 'prod.example.com' is known and matches the ED25519-CERT host certificate.\n\
             debug1: SSH2_MSG_NEWKEYS sent\n"
        );
        assert_eq!(verified_fingerprint_from_stderr(&cert_stderr).as_deref(), Some(cert_fp));

        let legit_fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let spoof_fp = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let banner_spoof = format!(
            "debug1: Server host key: ssh-ed25519 {legit_fp}\n\
             debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n\
             debug1: SSH2_MSG_NEWKEYS received\n\
             debug1: Server host key: ssh-ed25519 {spoof_fp}\n\
             debug1: Host '203.0.113.10' is known and matches the ED25519 host key.\n"
        );
        assert_eq!(verified_fingerprint_from_stderr(&banner_spoof).as_deref(), Some(legit_fp));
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
