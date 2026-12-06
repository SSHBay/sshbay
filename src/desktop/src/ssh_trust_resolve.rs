//! Authoritative SSH host-key trust resolution shared across Core and Pro (`ADR-009` / `Decision 2A`).
//!
//! Enforces one precedence model across initial connect, background pollers, file transfers,
//! guided actions, terminals, host-key probes, `ProxyJump` hops, and Pro `CollectorFence` collectors:
//! 1. `@revoked` entries across ALL known_hosts files (private store + user/global + jump hops)
//!    always win fail-closed.
//! 2. When `%LOCALAPPDATA%\SSHBay\pinned_known_hosts` defines trust for an endpoint (or jump hop),
//!    it is strictly authoritative; superseded keys or CAs in `~/.ssh/known_hosts` are never consulted.
//! 3. Only when `pinned_known_hosts` has no entry for that endpoint does resolution fall back to
//!    user/global `known_hosts` files.

use crate::error::{AppError, AppResult};
use crate::ssh::is_valid_host;
use crate::ssh_hostkey::{host_pattern_matches_list, known_host_line_fingerprint};
use crate::ssh_proxyjump::{find_known_host_lines_for_target, ResolvedJumpHop};
use crate::ssh_trust_store::pinned_known_hosts_path;
use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

pub const MAX_KNOWN_HOSTS_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CANONICAL_B64_BYTES: usize = 3800;
const MAX_PRIVATE_STORE_LINE_BYTES: usize = 4096;

/// Splits raw `known_hosts` bytes on `\r\n`, `\n`, and bare `\r` after stripping an optional UTF-8 BOM,
/// so bare `\r` can never hide `@revoked` entries behind `#` comments or merge two directives.
pub fn split_lines_cr_lf(bytes: &[u8]) -> Vec<&[u8]> {
    let input = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'\r' {
            lines.push(&input[start..i]);
            if i + 1 < input.len() && input[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if input[i] == b'\n' {
            lines.push(&input[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < input.len() {
        lines.push(&input[start..]);
    }
    lines
}

pub(crate) fn trim_ascii_horiz(raw: &[u8]) -> &[u8] {
    let mut s = raw;
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

pub(crate) fn is_printable_ascii_token(tok: &[u8]) -> bool {
    !tok.is_empty() && tok.iter().all(|&b| (0x21..=0x7e).contains(&b))
}

fn split_ascii_ws_bytes(line: &[u8]) -> Vec<&[u8]> {
    line.split(|&b| b == b' ' || b == b'\t')
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn is_revoked_marker_prefix(first_tok: &[u8]) -> bool {
    first_tok.len() >= 8 && first_tok[..8].eq_ignore_ascii_case(b"@revoked")
}

/// Validates and canonicalizes a `@revoked` raw line to `@revoked * <key_type> <base64>` and its SHA-256 fingerprint.
/// Fails closed with `malformedRevokedEntry` whenever a `@revoked` directive is truncated, NUL-corrupted, or invalid.
pub(crate) fn parse_validated_revoked_raw_line(trimmed: &[u8]) -> AppResult<Option<(String, String)>> {
    if trimmed.is_empty() || trimmed.starts_with(b"#") {
        return Ok(None);
    }
    let tokens = split_ascii_ws_bytes(trimmed);
    let Some(&first) = tokens.first() else {
        return Ok(None);
    };
    let mentions_revoked_with_nul = trimmed.contains(&0)
        && trimmed
            .to_ascii_lowercase()
            .starts_with(b"@revoked");
    if !mentions_revoked_with_nul && !is_revoked_marker_prefix(first) {
        return Ok(None);
    }
    if !first.eq_ignore_ascii_case(b"@revoked") || tokens.len() < 4 {
        return Err(AppError::forbidden(
            "malformedRevokedEntry",
            "SSH known_hosts contains a malformed @revoked entry; refusing connection fail-closed.",
        ));
    }
    let key_type_b = tokens[2];
    let b64_b = tokens[3];
    if !is_printable_ascii_token(key_type_b)
        || !is_printable_ascii_token(b64_b)
        || b64_b.len() > MAX_CANONICAL_B64_BYTES
    {
        return Err(AppError::forbidden(
            "malformedRevokedEntry",
            "SSH known_hosts contains a malformed @revoked key entry; refusing connection fail-closed.",
        ));
    }
    let hosts = if is_printable_ascii_token(tokens[1]) && tokens[1].len() <= 256 {
        std::str::from_utf8(tokens[1]).unwrap_or("*")
    } else {
        "*"
    };
    let key_type = std::str::from_utf8(key_type_b).unwrap_or("");
    let b64 = std::str::from_utf8(b64_b).unwrap_or("");
    let canonical = format!("@revoked {hosts} {key_type} {b64}");
    let Some(fp) = known_host_line_fingerprint(&canonical) else {
        return Err(AppError::forbidden(
            "malformedRevokedEntry",
            "SSH known_hosts contains an undecodable @revoked key; refusing connection fail-closed.",
        ));
    };
    Ok(Some((canonical, fp)))
}

/// Validates SSHBay's private `pinned_known_hosts` store fail-closed so corrupted or non-UTF-8
/// key entries never degrade into silent fallback to `~/.ssh/known_hosts`.
pub fn validate_private_trust_store(private_store: &Path) -> AppResult<()> {
    let bytes = match std::fs::read(private_store) {
        Ok(b) => b,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(AppError::forbidden(
                "corruptTrustStore",
                format!("Could not read SSHBay private pinned_known_hosts store: {err}"),
            ))
        }
    };
    if bytes.len() as u64 > MAX_KNOWN_HOSTS_BYTES {
        return Err(AppError::forbidden(
            "knownHostsTooLarge",
            format!(
                "SSH known_hosts file '{}' exceeds the 2 MiB safety limit and cannot be verified safely.",
                private_store.display()
            ),
        ));
    }
    for raw in split_lines_cr_lf(&bytes) {
        let trimmed = trim_ascii_horiz(raw);
        if trimmed.is_empty() || trimmed.starts_with(b"#") {
            continue;
        }
        if trimmed.contains(&0) || trimmed.len() > MAX_PRIVATE_STORE_LINE_BYTES {
            return Err(AppError::forbidden(
                "corruptTrustStore",
                "SSHBay private pinned_known_hosts contains malformed or oversized key data.",
            ));
        }
        let Ok(line) = std::str::from_utf8(trimmed) else {
            return Err(AppError::forbidden(
                "corruptTrustStore",
                "SSHBay private pinned_known_hosts contains invalid UTF-8 key data.",
            ));
        };
        let tokens = split_ascii_ws_bytes(trimmed);
        let valid = match tokens.first().copied() {
            Some(first) if first.eq_ignore_ascii_case(b"@revoked") => {
                parse_validated_revoked_raw_line(trimmed)?.is_some()
            }
            Some(first) if first.eq_ignore_ascii_case(b"@cert-authority") => {
                tokens.len() >= 4
                    && is_printable_ascii_token(tokens[1])
                    && is_printable_ascii_token(tokens[2])
                    && is_printable_ascii_token(tokens[3])
                    && tokens[3].len() <= MAX_CANONICAL_B64_BYTES
                    && known_host_line_fingerprint(line).is_some()
            }
            Some(first) if !first.starts_with(b"@") => {
                tokens.len() >= 3
                    && is_printable_ascii_token(first)
                    && is_printable_ascii_token(tokens[1])
                    && is_printable_ascii_token(tokens[2])
                    && tokens[2].len() <= MAX_CANONICAL_B64_BYTES
                    && known_host_line_fingerprint(line).is_some()
            }
            _ => false,
        };
        if !valid {
            return Err(AppError::forbidden(
                "corruptTrustStore",
                "SSHBay private pinned_known_hosts contains a malformed host-key entry.",
            ));
        }
    }
    Ok(())
}

/// Collects canonical `@revoked * <key_type> <base64>` lines and fingerprints across all trust paths,
/// failing closed on oversized files, unreadable existing files, or malformed `@revoked` directives.
pub fn collect_validated_revoked(paths: &[PathBuf]) -> AppResult<(Vec<String>, HashSet<String>)> {
    ensure_known_hosts_size_bounds(paths)?;
    let mut lines = Vec::new();
    let mut seen = HashSet::new();
    let mut fps = HashSet::new();
    for path in paths {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(AppError::forbidden(
                    "knownHostsUnreadable",
                    format!("Could not inspect known_hosts file '{}': {err}", path.display()),
                ))
            }
        };
        if !meta.is_file() {
            continue;
        }
        let bytes = std::fs::read(path).map_err(|err| {
            AppError::forbidden(
                "knownHostsUnreadable",
                format!("Could not read known_hosts file '{}': {err}", path.display()),
            )
        })?;
        for raw in split_lines_cr_lf(&bytes) {
            let trimmed = trim_ascii_horiz(raw);
            if let Some((canonical, fp)) = parse_validated_revoked_raw_line(trimmed)? {
                fps.insert(fp);
                if seen.insert(canonical.clone()) {
                    lines.push(canonical);
                }
            }
        }
    }
    Ok((lines, fps))
}

/// Fails closed when any configured `known_hosts` file exceeds `MAX_KNOWN_HOSTS_BYTES`,
/// preventing oversized files from silently skipping `@revoked` entries.
pub fn ensure_known_hosts_size_bounds(paths: &[PathBuf]) -> AppResult<()> {
    for path in paths {
        let Ok(meta) = std::fs::metadata(path) else { continue };
        if meta.is_file() && meta.len() > MAX_KNOWN_HOSTS_BYTES {
            return Err(AppError::forbidden(
                "knownHostsTooLarge",
                format!(
                    "SSH known_hosts file '{}' exceeds the 2 MiB safety limit and cannot be verified safely.",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustSource {
    PrivateStore,
    FallbackKnownHosts,
}

#[derive(Debug, Clone)]
pub struct ResolvedTargetTrust {
    pub lines: Vec<String>,
    pub source: TrustSource,
}

/// Builds the deduplicated list of all `known_hosts` files (private trust store, target files,
/// and all `ProxyJump` hop files) so global `@revoked` enforcement is always complete.
pub fn collect_all_trust_paths(
    data_dir: &Path,
    base_known_hosts: &[PathBuf],
    hops: &[ResolvedJumpHop],
) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(base_known_hosts.len() + hops.len() + 1);
    paths.push(pinned_known_hosts_path(data_dir));
    for p in base_known_hosts {
        if !paths.contains(p) {
            paths.push(p.clone());
        }
    }
    for hop in hops {
        for p in &hop.known_hosts {
            if !paths.contains(p) {
                paths.push(p.clone());
            }
        }
    }
    paths
}

fn has_revoked_matching_ca(
    paths: &[PathBuf],
    global_revoked_fps: &HashSet<String>,
    host: &str,
    port: u16,
    allow_bare_on_non22: bool,
) -> AppResult<bool> {
    ensure_known_hosts_size_bounds(paths)?;
    if global_revoked_fps.is_empty() || !is_valid_host(host) {
        return Ok(false);
    }
    for path in paths {
        let Ok(meta) = std::fs::metadata(path) else { continue };
        if !meta.is_file() {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else { continue };
        for raw in split_lines_cr_lf(&bytes) {
            let trimmed = trim_ascii_horiz(raw);
            if trimmed.is_empty() || trimmed.starts_with(b"#") || trimmed.contains(&0) {
                continue;
            }
            let tokens = split_ascii_ws_bytes(trimmed);
            if tokens.len() < 4
                || !tokens[0].eq_ignore_ascii_case(b"@cert-authority")
                || !is_printable_ascii_token(tokens[1])
                || !is_printable_ascii_token(tokens[2])
                || !is_printable_ascii_token(tokens[3])
                || tokens[3].len() > MAX_CANONICAL_B64_BYTES
            {
                continue;
            }
            let host_pats = std::str::from_utf8(tokens[1]).unwrap_or("");
            let key_type = std::str::from_utf8(tokens[2]).unwrap_or("");
            let b64 = std::str::from_utf8(tokens[3]).unwrap_or("");
            let canonical = format!("@cert-authority {host_pats} {key_type} {b64}");
            if host_pattern_matches_list(host_pats, host, port, allow_bare_on_non22)
                && known_host_line_fingerprint(&canonical).is_some_and(|fp| global_revoked_fps.contains(&fp))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn query_known_host_tier(
    paths: &[PathBuf],
    global_revoked_fps: &HashSet<String>,
    host: &str,
    port: u16,
    allow_bare_on_non22: bool,
    fallback_alias: Option<(&str, u16)>,
) -> AppResult<Vec<String>> {
    if has_revoked_matching_ca(paths, global_revoked_fps, host, port, allow_bare_on_non22)? {
        return Err(AppError::forbidden(
            "hostKeyRevoked",
            "Matching SSH host certificate authority is marked @revoked in known_hosts.",
        ));
    }
    let (mut lines, _) = find_known_host_lines_for_target(paths, host, port, allow_bare_on_non22)?;
    if let Some((alias, alias_port)) = fallback_alias {
        if !alias.eq_ignore_ascii_case(host) && is_valid_host(alias) {
            if has_revoked_matching_ca(paths, global_revoked_fps, alias, alias_port, true)? {
                return Err(AppError::forbidden(
                    "hostKeyRevoked",
                    "Matching SSH host certificate authority is marked @revoked in known_hosts.",
                ));
            }
            let (alias_lines, _) = find_known_host_lines_for_target(paths, alias, alias_port, true)?;
            let mut seen: HashSet<String> = lines.iter().cloned().collect();
            for line in alias_lines {
                if seen.insert(line.clone()) {
                    lines.push(line);
                }
            }
        }
    }
    for line in &lines {
        if known_host_line_fingerprint(line).is_some_and(|fp| global_revoked_fps.contains(&fp)) {
            return Err(AppError::forbidden(
                "hostKeyRevoked",
                "Verified SSH host key is marked @revoked in known_hosts.",
            ));
        }
    }
    Ok(lines)
}

/// Resolves authoritative trust lines for one endpoint with private trust-store precedence
/// and global `@revoked` fail-closed checks.
pub fn resolve_authoritative_target_lines(
    private_store: &Path,
    fallback_known_hosts: &[PathBuf],
    global_revoked_fps: &HashSet<String>,
    host: &str,
    port: u16,
    allow_bare_on_non22: bool,
    fallback_alias: Option<(&str, u16)>,
) -> AppResult<ResolvedTargetTrust> {
    let private_slice = [private_store.to_path_buf()];
    validate_private_trust_store(private_store)?;
    ensure_known_hosts_size_bounds(fallback_known_hosts)?;
    let private_lines = query_known_host_tier(
        &private_slice,
        global_revoked_fps,
        host,
        port,
        allow_bare_on_non22,
        fallback_alias,
    )?;
    if !private_lines.is_empty() {
        return Ok(ResolvedTargetTrust {
            lines: private_lines,
            source: TrustSource::PrivateStore,
        });
    }

    let fallback_lines = query_known_host_tier(
        fallback_known_hosts,
        global_revoked_fps,
        host,
        port,
        allow_bare_on_non22,
        fallback_alias,
    )?;
    Ok(ResolvedTargetTrust {
        lines: fallback_lines,
        source: TrustSource::FallbackKnownHosts,
    })
}

/// Resolves authoritative trust lines for every `ProxyJump` hop using `pinned_known_hosts`
/// precedence per hop and global `@revoked` checking across all trust paths.
pub fn resolve_authoritative_jump_hops_lines(
    data_dir: &Path,
    hops: &[ResolvedJumpHop],
    base_known_hosts: &[PathBuf],
) -> AppResult<(Vec<String>, Vec<PathBuf>)> {
    let all_paths = collect_all_trust_paths(data_dir, base_known_hosts, hops);
    let private_store = pinned_known_hosts_path(data_dir);
    validate_private_trust_store(&private_store)?;
    let (_, global_revoked_fps) = collect_validated_revoked(&all_paths)?;

    let mut hop_lines = Vec::new();
    let mut seen = HashSet::new();
    for hop in hops {
        let (h_host, h_port, h_bare) = hop.effective_host_key_target();
        let resolved = resolve_authoritative_target_lines(
            &private_store,
            &hop.known_hosts,
            &global_revoked_fps,
            h_host,
            h_port,
            h_bare,
            None,
        )
        .map_err(|err| {
            if err.code == "hostKeyRevoked" {
                AppError::forbidden(
                    "hostKeyRevoked",
                    format!("ProxyJump hop '{}' host key is marked @revoked in known_hosts.", hop.spec),
                )
            } else {
                err
            }
        })?;
        if resolved.lines.is_empty() {
            return Err(AppError::forbidden(
                "hostKeyMissing",
                format!(
                    "ProxyJump hop '{}' is not pinned in known_hosts yet. Verify and pin the jump host first.",
                    hop.spec
                ),
            ));
        }
        for line in resolved.lines {
            if seen.insert(line.clone()) {
                hop_lines.push(line);
            }
        }
    }
    Ok((hop_lines, all_paths))
}
