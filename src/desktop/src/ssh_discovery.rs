//! Read-only OpenSSH config/known_hosts discovery and validated direct OpenSSH profile specs.

use crate::error::{AppError, AppResult};
use crate::ssh::{is_valid_account, is_valid_alias, is_valid_host};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectSshConfig {
    pub host: String,
    pub user: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredSshHost {
    pub alias: String,
    pub host_name: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump: Option<String>,
    pub source_file: String,
    pub host_key_status: String,
    pub already_registered: bool,
}

#[derive(Default)]
struct ParsedHostEntry {
    host_name: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_file: Option<String>,
    proxy_jump: Option<String>,
    source_file: String,
}

#[derive(Default)]
struct KnownHostsIndex {
    plain_hosts: HashSet<String>,
    has_hashed: bool,
}

pub fn validate_direct_config(cfg: &DirectSshConfig) -> AppResult<DirectSshConfig> {
    let host = cfg.host.trim();
    if host.is_empty() || host.starts_with('-') || !is_valid_host(host) {
        return Err(AppError::bad_request(
            "invalidDirectHost",
            "Enter a valid hostname or IP address for direct OpenSSH connection.",
        ));
    }
    let user = cfg.user.trim();
    if user.is_empty() || user.starts_with('-') || !is_valid_account(user) {
        return Err(AppError::bad_request(
            "invalidDirectUser",
            "Enter a valid Linux SSH username (1-64 safe characters).",
        ));
    }
    if cfg.port == 0 {
        return Err(AppError::bad_request("invalidDirectPort", "SSH port must be between 1 and 65535."));
    }
    let identity_file = match cfg.identity_file.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            if raw.len() > 260
                || raw.starts_with('-')
                || raw.chars().any(is_unsafe_path_char)
            {
                return Err(AppError::bad_request(
                    "invalidIdentityFile",
                    "Identity file path contains unsupported characters.",
                ));
            }
            Some(raw.to_string())
        }
        _ => None,
    };
    let proxy_jump = match cfg.proxy_jump.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(crate::ssh_diagnostics::validate_proxy_jump(raw)?),
        _ => None,
    };
    Ok(DirectSshConfig {
        host: host.to_string(),
        user: user.to_string(),
        port: cfg.port,
        identity_file,
        proxy_jump,
    })
}

pub fn expand_ssh_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Lists literal Host aliases from `~/.ssh/config` and included files (read-only).
pub fn list_ssh_config_aliases() -> Vec<String> {
    let Some(home) = dirs::home_dir() else { return vec![] };
    list_aliases_in_dir(&home.join(".ssh"))
}

pub fn discover_ssh_config_hosts(registered_aliases: &HashSet<String>) -> Vec<DiscoveredSshHost> {
    let Some(home) = dirs::home_dir() else { return vec![] };
    discover_in_ssh_dir(&home.join(".ssh"), registered_aliases)
}

fn list_aliases_in_dir(ssh_dir: &Path) -> Vec<String> {
    let mut entries = BTreeMap::new();
    let mut visited = HashSet::new();
    let config_path = ssh_dir.join("config");
    parse_config_file(ssh_dir, &config_path, 0, &mut visited, &mut entries);
    let mut out: Vec<String> = entries.into_keys().collect();
    out.sort_by_key(|a| a.to_ascii_lowercase());
    out
}

fn discover_in_ssh_dir(ssh_dir: &Path, registered_aliases: &HashSet<String>) -> Vec<DiscoveredSshHost> {
    let mut entries = BTreeMap::new();
    let mut visited = HashSet::new();
    let config_path = ssh_dir.join("config");
    parse_config_file(ssh_dir, &config_path, 0, &mut visited, &mut entries);
    let kh = load_known_hosts_index(ssh_dir);

    let mut out: Vec<DiscoveredSshHost> = entries
        .into_iter()
        .map(|(alias, info)| {
            let already_registered = registered_aliases.contains(&alias.to_ascii_lowercase());
            let host_key_status = resolve_key_status(&kh, &alias, info.host_name.as_deref(), info.port);
            DiscoveredSshHost {
                alias,
                host_name: info.host_name,
                user: info.user,
                port: info.port,
                identity_file: info.identity_file,
                proxy_jump: info.proxy_jump,
                source_file: info.source_file,
                host_key_status,
                already_registered,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        a.already_registered
            .cmp(&b.already_registered)
            .then_with(|| a.alias.to_ascii_lowercase().cmp(&b.alias.to_ascii_lowercase()))
    });
    out
}

fn parse_config_file(
    ssh_dir: &Path,
    file_path: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    entries: &mut BTreeMap<String, ParsedHostEntry>,
) {
    if depth > 4 || visited.len() >= 32 {
        return;
    }
    let canonical = std::fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    if !visited.insert(canonical) {
        return;
    }
    let Ok(content) = read_bounded_text(file_path, 1_048_576) else { return };
    let rel_source = file_path
        .strip_prefix(ssh_dir)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "config".into());

    let mut active_aliases: Vec<String> = Vec::new();
    for raw_line in content.lines() {
        let stripped = strip_ssh_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }
        let Some((key, val)) = split_ssh_directive(stripped) else { continue };
        match key.to_ascii_lowercase().as_str() {
            "include" => {
                for pattern in split_ssh_tokens(val) {
                    for inc in expand_include_pattern(ssh_dir, &pattern) {
                        parse_config_file(ssh_dir, &inc, depth + 1, visited, entries);
                    }
                }
            }
            "host" => {
                active_aliases.clear();
                for token in split_ssh_tokens(val) {
                    if !token.contains('*')
                        && !token.contains('?')
                        && !token.starts_with('!')
                        && is_valid_alias(&token)
                    {
                        active_aliases.push(token.clone());
                        entries.entry(token).or_insert_with(|| ParsedHostEntry {
                            source_file: rel_source.clone(),
                            ..Default::default()
                        });
                    }
                }
            }
            "match" => {
                active_aliases.clear();
            }
            "hostname" => {
                let first = split_ssh_tokens(val).into_iter().next();
                if let Some(h) = first.filter(|h| is_valid_host(h)) {
                    for a in &active_aliases {
                        if let Some(e) = entries.get_mut(a) {
                            if e.host_name.is_none() {
                                e.host_name = Some(h.clone());
                            }
                        }
                    }
                }
            }
            "user" => {
                let first = split_ssh_tokens(val).into_iter().next();
                if let Some(u) = first.filter(|u| is_valid_account(u)) {
                    for a in &active_aliases {
                        if let Some(e) = entries.get_mut(a) {
                            if e.user.is_none() {
                                e.user = Some(u.clone());
                            }
                        }
                    }
                }
            }
            "port" => {
                if let Some(port) = val.trim().parse::<u16>().ok().filter(|p| *p > 0) {
                    for a in &active_aliases {
                        if let Some(e) = entries.get_mut(a) {
                            if e.port.is_none() {
                                e.port = Some(port);
                            }
                        }
                    }
                }
            }
            "identityfile" => {
                if let Some(id_path) = split_ssh_tokens(val).into_iter().next() {
                    if id_path.len() <= 260 && !id_path.starts_with('-') && !id_path.chars().any(is_unsafe_path_char) {
                        for a in &active_aliases {
                            if let Some(e) = entries.get_mut(a) {
                                if e.identity_file.is_none() {
                                    e.identity_file = Some(id_path.clone());
                                }
                            }
                        }
                    }
                }
            }
            "proxyjump" => {
                if let Some(raw_jump) = split_ssh_tokens(val).into_iter().next() {
                    if let Ok(clean_jump) = crate::ssh_diagnostics::validate_proxy_jump(&raw_jump) {
                        for a in &active_aliases {
                            if let Some(e) = entries.get_mut(a) {
                                if e.proxy_jump.is_none() {
                                    e.proxy_jump = Some(clean_jump.clone());
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn expand_include_pattern(ssh_dir: &Path, pattern: &str) -> Vec<PathBuf> {
    let raw_path = if pattern.starts_with("~/") || pattern.starts_with("~\\") { expand_ssh_path(pattern) } else {
        let p = Path::new(pattern);
        if p.is_absolute() { p.to_path_buf() } else { ssh_dir.join(p) }
    };
    let Some(file_pat) = raw_path.file_name().and_then(|s| s.to_str()) else { return vec![] };
    let Some(parent) = raw_path.parent() else { return vec![] };
    if !file_pat.contains('*') && !file_pat.contains('?') {
        return if raw_path.is_file() { vec![raw_path] } else { vec![] };
    }
    let Ok(read_dir) = std::fs::read_dir(parent) else { return vec![] };
    let mut matches: Vec<PathBuf> = read_dir.filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_file() && p.file_name().and_then(|s| s.to_str()).is_some_and(|n| glob_eq(&file_pat.to_ascii_lowercase(), &n.to_ascii_lowercase())))
        .collect();
    matches.sort();
    matches
}

fn glob_eq(pat: &str, text: &str) -> bool {
    let (p, s) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut si, mut star, mut mi) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) { pi += 1; si += 1; }
        else if pi < p.len() && p[pi] == b'*' { star = Some(pi); mi = si; pi += 1; }
        else if let Some(st) = star { pi = st + 1; mi += 1; si = mi; }
        else { return false; }
    }
    while pi < p.len() && p[pi] == b'*' { pi += 1; }
    pi == p.len()
}

fn load_known_hosts_index(ssh_dir: &Path) -> KnownHostsIndex {
    let mut idx = KnownHostsIndex::default();
    for name in ["known_hosts", "known_hosts2"] {
        let Ok(content) = read_bounded_text(&ssh_dir.join(name), 2_097_152) else { continue };
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(first) = parts.next() else { continue };
            let hosts_field = if first.starts_with('@') {
                if first.eq_ignore_ascii_case("@revoked") {
                    continue;
                }
                let Some(h) = parts.next() else { continue };
                h
            } else {
                first
            };
            if hosts_field.starts_with("|1|") {
                idx.has_hashed = true;
                continue;
            }
            for pat in hosts_field.split(',') {
                let p = pat.trim().to_ascii_lowercase();
                if !p.is_empty() && !p.starts_with('!') && !p.contains('*') && !p.contains('?') {
                    idx.plain_hosts.insert(p);
                }
            }
        }
    }
    idx
}

fn resolve_key_status(kh: &KnownHostsIndex, alias: &str, host_name: Option<&str>, port: Option<u16>) -> String {
    let mut candidates = vec![alias.to_ascii_lowercase()];
    if let Some(h) = host_name {
        let hl = h.to_ascii_lowercase();
        candidates.push(hl.clone());
        let p = port.unwrap_or(22);
        if p != 22 {
            candidates.push(format!("[{hl}]:{p}"));
        }
    }
    if candidates.iter().any(|c| kh.plain_hosts.contains(c)) {
        "pinned".into()
    } else if kh.has_hashed {
        "hashed".into()
    } else {
        "missing".into()
    }
}

fn strip_ssh_comment(line: &str) -> &str {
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

fn split_ssh_directive(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = &line[..idx];
    let rest = line[idx..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
    if key.is_empty() || rest.is_empty() { None } else { Some((key, rest)) }
}

pub fn split_ssh_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ' ' | '\t' if !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn read_bounded_text(path: &Path, limit: usize) -> std::io::Result<String> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() || meta.len() > limit as u64 { return Err(std::io::Error::other("skipped")); }
    std::fs::read_to_string(path)
}

fn is_unsafe_path_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '"' | '\'' | '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_hosts_across_includes_and_known_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let ssh_dir = dir.path();
        std::fs::create_dir_all(ssh_dir.join("conf.d")).unwrap();
        std::fs::write(
            ssh_dir.join("config"),
            "Include conf.d/*.conf\n\nHost prod-web-01\n  HostName 203.0.113.10\n  User ops\n  Port 2222\n  IdentityFile ~/.ssh/id_ed25519\n\nHost *\n  ServerAliveInterval 60\n",
        ).unwrap();
        std::fs::write(
            ssh_dir.join("conf.d/staging.conf"),
            "# Comment\nHost staging-eu\n  HostName=203.0.113.20\n  User deploy\n",
        ).unwrap();
        std::fs::write(
            ssh_dir.join("known_hosts"),
            "[203.0.113.10]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA==\n",
        ).unwrap();

        let registered = HashSet::from(["prod-web-01".to_string()]);
        let list = discover_in_ssh_dir(ssh_dir, &registered);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].alias, "staging-eu");
        assert!(!list[0].already_registered);
        assert_eq!(list[0].host_key_status, "missing");
        assert_eq!(list[0].source_file, "conf.d/staging.conf");
        assert_eq!(list[1].alias, "prod-web-01");
        assert!(list[1].already_registered);
        assert_eq!(list[1].host_key_status, "pinned");
        assert_eq!(list[1].port, Some(2222));
    }

    #[test]
    fn direct_config_rejects_flag_injection_and_bad_identity() {
        assert!(validate_direct_config(&DirectSshConfig {
            host: "-oProxyCommand=calc".into(),
            user: "ops".into(),
            port: 22,
            identity_file: None,
            proxy_jump: None,
        }).is_err());
        assert!(validate_direct_config(&DirectSshConfig {
            host: "203.0.113.10".into(),
            user: "ops".into(),
            port: 0,
            identity_file: None,
            proxy_jump: None,
        }).is_err());
        assert!(validate_direct_config(&DirectSshConfig {
            host: "203.0.113.10".into(),
            user: "ops".into(),
            port: 2222,
            identity_file: Some("bad\"quote".into()),
            proxy_jump: None,
        }).is_err());
        let ok = validate_direct_config(&DirectSshConfig {
            host: "203.0.113.10".into(),
            user: "ops".into(),
            port: 2222,
            identity_file: Some("  ".into()),
            proxy_jump: Some("bastion.example.com".into()),
        }).unwrap();
        assert_eq!(ok.identity_file, None);
        assert_eq!(ok.proxy_jump.as_deref(), Some("bastion.example.com"));
    }
}
