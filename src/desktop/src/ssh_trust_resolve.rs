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
use crate::ssh_hostkey::{
    collect_revoked_fingerprints, host_pattern_matches_list, known_host_line_fingerprint,
};
use crate::ssh_proxyjump::{find_known_host_lines_for_target, ResolvedJumpHop};
use crate::ssh_trust_store::pinned_known_hosts_path;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub const MAX_KNOWN_HOSTS_BYTES: u64 = 2 * 1024 * 1024;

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
        let content = String::from_utf8_lossy(&bytes);
        for raw in content.lines() {
            let line = raw.trim();
            let mut parts = line.split_whitespace();
            let Some(first) = parts.next() else { continue };
            if !first.eq_ignore_ascii_case("@cert-authority") {
                continue;
            }
            let Some(host_pats) = parts.next() else { continue };
            if host_pattern_matches_list(host_pats, host, port, allow_bare_on_non22)
                && known_host_line_fingerprint(line).is_some_and(|fp| global_revoked_fps.contains(&fp))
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
    ensure_known_hosts_size_bounds(&private_slice)?;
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
    ensure_known_hosts_size_bounds(&all_paths)?;
    let global_revoked_fps = collect_revoked_fingerprints(&all_paths);
    let private_store = pinned_known_hosts_path(data_dir);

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
