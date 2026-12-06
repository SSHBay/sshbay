//! Parser, alias-conflict scanner, strict directive formatter, and diff generator
//! for opt-in managed OpenSSH drop-in config integration (`ADR-009` / `Decision 1A` / `WP-B9`).

use crate::error::{AppError, AppResult};
use crate::helper_ops::resolve_profile_identity_file;
use crate::ssh::{is_valid_account, is_valid_alias, is_valid_host};
use crate::ssh_discovery::split_ssh_tokens;
use crate::ssh_discovery_include::{expand_include_pattern, is_safe_local_ssh_path, is_unsafe_ssh_path_char};
use crate::storage::ServerProfile;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

pub const SSHBAY_DROP_IN_REL: &str = "config.d/sshbay.conf";
pub const SSHBAY_INCLUDE_MARKER: &str = "# Managed by SSHBay (ADR-009) - remove via SSHBay Settings";
pub const SSHBAY_INCLUDE_LINE: &str = "Include config.d/sshbay.conf";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSshAliasConflict {
    pub alias: String,
    pub source_file: String,
}

#[derive(Debug, Clone)]
pub struct ExportedHostSpec {
    pub alias: String,
    pub host_name: String,
    pub user: String,
    pub port: u16,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UserHostScan {
    pub literal_aliases: BTreeMap<String, String>,
    pub wildcard_patterns: Vec<(String, String)>,
}

/// Scans `~/.ssh/config` and nested `Include` files (excluding `config.d/sshbay.conf`)
/// for user-authored literal `Host` aliases and non-`*` wildcard patterns.
/// Fails closed if any referenced `Include` file is a symlink or reparse point.
pub fn scan_user_host_aliases(ssh_dir: &Path) -> AppResult<UserHostScan> {
    let mut scan = UserHostScan::default();
    let mut visited = HashSet::new();
    let config_path = ssh_dir.join("config");
    let drop_in_canon = std::fs::canonicalize(ssh_dir.join("config.d").join("sshbay.conf")).ok();
    scan_file_recursive(ssh_dir, &config_path, 0, &mut visited, drop_in_canon.as_deref(), &mut scan)?;
    Ok(scan)
}

pub fn find_alias_conflicts(specs: &[ExportedHostSpec], scan: &UserHostScan) -> Vec<OpenSshAliasConflict> {
    let mut conflicts = Vec::new();
    for s in specs {
        let lower = s.alias.to_ascii_lowercase();
        if let Some(src) = scan.literal_aliases.get(&lower) {
            conflicts.push(OpenSshAliasConflict {
                alias: s.alias.clone(),
                source_file: src.clone(),
            });
        } else if let Some((pat, src)) = scan
            .wildcard_patterns
            .iter()
            .find(|(pat, _)| ssh_host_glob_matches(pat, &lower))
        {
            conflicts.push(OpenSshAliasConflict {
                alias: s.alias.clone(),
                source_file: format!("{src} (matches pattern '{pat}')"),
            });
        }
    }
    conflicts
}

fn ssh_host_glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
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

fn scan_file_recursive(
    ssh_dir: &Path,
    file_path: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    drop_in_canon: Option<&Path>,
    scan: &mut UserHostScan,
) -> AppResult<()> {
    if depth > 4 || visited.len() >= 32 {
        return Ok(());
    }
    let rel = file_path
        .strip_prefix(ssh_dir)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "config".into());
    if rel.eq_ignore_ascii_case(SSHBAY_DROP_IN_REL) {
        return Ok(());
    }
    let meta = match std::fs::symlink_metadata(file_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || crate::acl::is_reparse_point_meta(&meta) {
        return Err(AppError::forbidden(
            "unsafeSshConfigPath",
            format!("Refusing symlink/junction or non-regular OpenSSH Include file at {}.", file_path.display()),
        ));
    }
    if meta.len() > 1_048_576 {
        return Ok(());
    }
    let canonical = std::fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    if drop_in_canon.is_some_and(|d| d == canonical.as_path()) {
        return Ok(());
    }
    if !visited.insert(canonical) {
        return Ok(());
    }
    let Ok(content) = std::fs::read_to_string(file_path) else { return Ok(()) };
    for raw_line in content.lines() {
        let stripped = strip_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }
        let Some((key, val)) = split_directive(stripped) else { continue };
        if key.eq_ignore_ascii_case("include") {
            for pat in split_ssh_tokens(val) {
                for inc in expand_include_pattern(ssh_dir, &pat) {
                    scan_file_recursive(ssh_dir, &inc, depth + 1, visited, drop_in_canon, scan)?;
                }
            }
        } else if key.eq_ignore_ascii_case("host") {
            for tok in split_ssh_tokens(val) {
                if tok.is_empty() || tok.starts_with('!') || tok == "*" {
                    continue;
                }
                if tok.contains('*') || tok.contains('?') {
                    scan.wildcard_patterns.push((tok.to_ascii_lowercase(), rel.clone()));
                } else {
                    scan.literal_aliases.entry(tok.to_ascii_lowercase()).or_insert_with(|| rel.clone());
                }
            }
        }
    }
    Ok(())
}

fn is_sshbay_include_token(tok: &str) -> bool {
    let norm = tok.replace('\\', "/");
    norm.eq_ignore_ascii_case(SSHBAY_DROP_IN_REL)
        || norm.eq_ignore_ascii_case("~/.ssh/config.d/sshbay.conf")
}

/// Checks whether `~/.ssh/config` already has an active top-level (pre-`Host`/pre-`Match`)
/// `Include` covering `config.d/sshbay.conf`.
pub fn has_sshbay_include(config_text: &str) -> bool {
    for raw_line in config_text.lines() {
        let stripped = strip_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }
        let Some((key, val)) = split_directive(stripped) else { continue };
        if key.eq_ignore_ascii_case("host") || key.eq_ignore_ascii_case("match") {
            break;
        }
        if key.eq_ignore_ascii_case("include") && split_ssh_tokens(val).iter().any(|t| is_sshbay_include_token(t)) {
            return true;
        }
    }
    false
}

/// Rewrites top-level SSHBay `Include` tokens to an absolute path for non-default temp-dir `ssh -G` verification.
pub fn rewrite_sshbay_include_for_verify(config_text: &str, abs_drop_in: &str) -> String {
    let eol = if config_text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut in_block = false;
    let mut out: Vec<String> = Vec::new();
    for line in config_text.lines() {
        let stripped = strip_comment(line).trim();
        if let Some((key, val)) = split_directive(stripped) {
            if key.eq_ignore_ascii_case("host") || key.eq_ignore_ascii_case("match") {
                in_block = true;
            } else if !in_block && key.eq_ignore_ascii_case("include") {
                let toks = split_ssh_tokens(val);
                if toks.iter().any(|t| is_sshbay_include_token(t)) {
                    let rebuilt: Vec<String> = toks
                        .into_iter()
                        .map(|t| {
                            if is_sshbay_include_token(&t) {
                                format!("\"{abs_drop_in}\"")
                            } else if t.contains(' ') {
                                format!("\"{t}\"")
                            } else {
                                t
                            }
                        })
                        .collect();
                    out.push(format!("Include {}", rebuilt.join(" ")));
                    continue;
                }
            }
        }
        out.push(line.to_string());
    }
    let mut joined = out.join(eol);
    if !joined.is_empty() {
        joined.push_str(eol);
    }
    joined
}

/// Prepends the one-time SSHBay `Include` directive at the top of `~/.ssh/config` (before any `Host *` or `Match`).
pub fn insert_top_include(existing_config: &str) -> String {
    if has_sshbay_include(existing_config) {
        return existing_config.to_string();
    }
    let eol = if existing_config.contains("\r\n") { "\r\n" } else { "\n" };
    let header = format!("{SSHBAY_INCLUDE_MARKER}{eol}{SSHBAY_INCLUDE_LINE}{eol}");
    if existing_config.trim().is_empty() {
        header
    } else {
        format!("{header}{eol}{existing_config}")
    }
}

/// Removes ONLY the SSHBay marker comment and SSHBay `Include` token(s), preserving all user entries.
pub fn remove_sshbay_include(existing_config: &str) -> (String, bool) {
    let eol = if existing_config.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out: Vec<String> = Vec::new();
    let mut removed = false;
    let mut skip_trailing_blank = false;
    for line in existing_config.lines() {
        let trimmed = line.trim();
        if trimmed == SSHBAY_INCLUDE_MARKER {
            removed = true;
            continue;
        }
        let stripped = strip_comment(line).trim();
        if let Some((key, val)) = split_directive(stripped) {
            if key.eq_ignore_ascii_case("include") {
                let toks = split_ssh_tokens(val);
                if toks.iter().any(|t| is_sshbay_include_token(t)) {
                    removed = true;
                    let remaining: Vec<String> = toks
                        .into_iter()
                        .filter(|t| !is_sshbay_include_token(t))
                        .map(|t| if t.contains(' ') { format!("\"{t}\"") } else { t })
                        .collect();
                    if remaining.is_empty() {
                        skip_trailing_blank = true;
                    } else {
                        out.push(format!("Include {}", remaining.join(" ")));
                    }
                    continue;
                }
            }
        }
        if skip_trailing_blank && trimmed.is_empty() && out.is_empty() {
            skip_trailing_blank = false;
            continue;
        }
        skip_trailing_blank = false;
        out.push(line.to_string());
    }
    if !removed {
        return (existing_config.to_string(), false);
    }
    let mut joined = out.join(eol);
    if !joined.is_empty() {
        joined.push_str(eol);
    }
    (joined, true)
}

/// Builds validated export specs from Direct SSHBay profiles (resolving attached SSH Identity Profiles).
pub fn build_export_specs(db_path: &Path, profiles: &[ServerProfile]) -> AppResult<Vec<ExportedHostSpec>> {
    let mut specs = Vec::new();
    let mut seen_aliases = HashSet::new();
    for p in profiles {
        let Some(ref direct) = p.direct else { continue };
        let alias = p.alias.trim();
        let raw_host = direct.host.trim();
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .filter(|inner| inner.contains(':'))
            .unwrap_or(raw_host);
        let user = direct.user.trim();
        if !is_valid_alias(alias) || alias.starts_with('-') || has_forbidden_token_chars(alias) {
            return Err(AppError::bad_request(
                "invalidSshConfigToken",
                format!("Server alias '{alias}' contains characters unsafe for OpenSSH config."),
            ));
        }
        if !is_valid_host(host) || host.starts_with('-') || has_forbidden_token_chars(host) {
            return Err(AppError::bad_request(
                "invalidSshConfigToken",
                format!("HostName '{host}' is unsafe for OpenSSH config."),
            ));
        }
        if !is_valid_account(user) || user.starts_with('-') || has_forbidden_token_chars(user) {
            return Err(AppError::bad_request(
                "invalidSshConfigToken",
                format!("User '{user}' is unsafe for OpenSSH config."),
            ));
        }
        if direct.port == 0 {
            return Err(AppError::bad_request("invalidSshConfigToken", "SSH port must be 1..65535."));
        }
        let identity_file = match resolve_profile_identity_file(db_path, p) {
            Some(raw) => {
                let clean = raw.trim().to_string();
                let bad_extra = clean.ends_with('\\')
                    || clean.chars().any(|c| {
                        matches!(c, '#' | '%' | '=') || (c.is_whitespace() && c != ' ')
                    });
                if !is_safe_local_ssh_path(&clean) || clean.chars().any(is_unsafe_ssh_path_char) || bad_extra {
                    return Err(AppError::bad_request(
                        "invalidIdentityFile",
                        format!("IdentityFile for '{alias}' failed OpenSSH path safety checks."),
                    ));
                }
                Some(clean)
            }
            None => None,
        };
        let proxy_jump = match direct.proxy_jump.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(crate::ssh_diagnostics::validate_proxy_jump(raw)?),
            None => None,
        };
        if !seen_aliases.insert(alias.to_ascii_lowercase()) {
            continue;
        }
        specs.push(ExportedHostSpec {
            alias: alias.to_string(),
            host_name: host.to_string(),
            user: user.to_string(),
            port: direct.port,
            identity_file,
            proxy_jump,
        });
    }
    specs.sort_by_key(|a| a.alias.to_ascii_lowercase());
    Ok(specs)
}

/// Renders the deterministic contents of `~/.ssh/config.d/sshbay.conf`.
pub fn render_drop_in_config(specs: &[ExportedHostSpec]) -> String {
    let mut out = String::from(
        "# Managed by SSHBay (ADR-009). Do not edit manually; changes are overwritten on sync.\n\
         # Remove cleanly via SSHBay Settings -> OpenSSH Config Integration.\n",
    );
    for s in specs {
        out.push('\n');
        out.push_str(&format!("Host {}\n", s.alias));
        out.push_str(&format!("    HostName {}\n", s.host_name));
        out.push_str(&format!("    User {}\n", s.user));
        out.push_str(&format!("    Port {}\n", s.port));
        if let Some(ref id_file) = s.identity_file {
            if id_file.contains(' ') {
                out.push_str(&format!("    IdentityFile \"{id_file}\"\n"));
            } else {
                out.push_str(&format!("    IdentityFile {id_file}\n"));
            }
            out.push_str("    IdentitiesOnly yes\n");
        }
        if let Some(ref jump) = s.proxy_jump {
            out.push_str(&format!("    ProxyJump {jump}\n"));
        }
    }
    out
}

/// Builds a concise unified preview diff for `~/.ssh/config` when adding or removing the Include line.
pub fn build_config_diff(before: &str, after: &str) -> String {
    if before == after {
        return "# No changes to ~/.ssh/config (Include config.d/sshbay.conf is already present).".into();
    }
    let mut lines = vec!["--- ~/.ssh/config (current)".to_string(), "+++ ~/.ssh/config (after sync)".to_string()];
    if !has_sshbay_include(before) && has_sshbay_include(after) {
        lines.push(format!("+{SSHBAY_INCLUDE_MARKER}"));
        lines.push(format!("+{SSHBAY_INCLUDE_LINE}"));
        for ctx in before.lines().take(5) {
            lines.push(format!(" {ctx}"));
        }
    } else {
        for l in before.lines().take(6) {
            lines.push(format!("-{l}"));
        }
        for l in after.lines().take(6) {
            lines.push(format!("+{l}"));
        }
    }
    lines.join("\n")
}

fn has_forbidden_token_chars(value: &str) -> bool {
    value.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '#' | '%' | ';' | '`' | '$')
    })
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = &line[..idx];
    let rest = line[idx..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
    if key.is_empty() || rest.is_empty() { None } else { Some((key, rest)) }
}
