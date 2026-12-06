//! Read-only `~/.ssh/config` `Include` expansion and local SSH path validation (blocks UNC/SMB leaks).

use crate::ssh_discovery::expand_ssh_path;
use std::path::{Component, Path, PathBuf};

/// Validates an SSH IdentityFile or Include path string to block UNC/SMB network paths and traversal.
pub(crate) fn is_safe_local_ssh_path(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 260 || raw.starts_with('-') {
        return false;
    }
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        return false;
    }
    if raw.chars().any(is_unsafe_ssh_path_char) {
        return false;
    }
    let expanded = expand_ssh_path(raw);
    if expanded.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        if expanded.is_absolute() {
            match expanded.components().next() {
                Some(Component::Prefix(pref)) if matches!(pref.kind(), Prefix::Disk(_)) => {}
                _ => return false,
            }
        }
    }
    true
}

pub(crate) fn is_unsafe_ssh_path_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '"' | '\''
                | '\u{2018}'..='\u{201b}'
                | '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

pub(crate) fn expand_include_pattern(ssh_dir: &Path, pattern: &str) -> Vec<PathBuf> {
    if pattern.is_empty()
        || pattern.len() > 260
        || pattern.starts_with("\\\\")
        || pattern.starts_with("//")
        || pattern.chars().any(is_unsafe_ssh_path_char)
    {
        return vec![];
    }
    let pat_path = Path::new(pattern);
    if pat_path.components().any(|c| matches!(c, Component::ParentDir)) {
        return vec![];
    }
    let raw_path = if pattern.starts_with("~/") || pattern.starts_with("~\\") {
        expand_ssh_path(pattern)
    } else if pat_path.is_absolute() {
        #[cfg(windows)]
        {
            use std::path::Prefix;
            match pat_path.components().next() {
                Some(Component::Prefix(pref)) if matches!(pref.kind(), Prefix::Disk(_)) => {}
                _ => return vec![],
            }
        }
        pat_path.to_path_buf()
    } else {
        ssh_dir.join(pat_path)
    };
    let Some(file_pat) = raw_path.file_name().and_then(|s| s.to_str()) else { return vec![] };
    let Some(parent) = raw_path.parent() else { return vec![] };
    // Confine non-absolute Include targets within ssh_dir after canonicalization.
    if !pat_path.is_absolute() && !pattern.starts_with("~/") && !pattern.starts_with("~\\") {
        if let (Ok(canon_ssh), Ok(canon_parent)) = (std::fs::canonicalize(ssh_dir), std::fs::canonicalize(parent)) {
            if !canon_parent.starts_with(&canon_ssh) {
                return vec![];
            }
        }
    }
    if !file_pat.contains('*') && !file_pat.contains('?') {
        return if raw_path.is_file() { vec![raw_path] } else { vec![] };
    }
    let Ok(read_dir) = std::fs::read_dir(parent) else { return vec![] };
    let mut matches: Vec<PathBuf> = read_dir
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| glob_eq(&file_pat.to_ascii_lowercase(), &n.to_ascii_lowercase()))
        })
        .collect();
    matches.sort();
    matches
}

fn glob_eq(pat: &str, text: &str) -> bool {
    let (p, s) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut si, mut star, mut mi) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mi = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mi += 1;
            si = mi;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_discovery::{validate_direct_config, DirectSshConfig};

    #[test]
    fn unc_and_traversal_paths_are_rejected_for_identity_and_include() {
        assert!(!is_safe_local_ssh_path(r"\\203.0.113.99\share\id_ed25519"));
        assert!(!is_safe_local_ssh_path("//203.0.113.99/share/id_ed25519"));
        assert!(!is_safe_local_ssh_path("~/.ssh/../secret"));
        assert!(is_safe_local_ssh_path("~/.ssh/id_ed25519"));

        assert!(validate_direct_config(&DirectSshConfig {
            host: "203.0.113.10".into(),
            user: "ops".into(),
            port: 22,
            identity_file: Some(r"\\203.0.113.99\share\id_ed25519".into()),
            proxy_jump: None,
        })
        .is_err());

        let dir = tempfile::tempdir().unwrap();
        assert!(expand_include_pattern(dir.path(), r"\\203.0.113.99\share\*.conf").is_empty());
        assert!(expand_include_pattern(dir.path(), "../outside/*.conf").is_empty());
    }
}
