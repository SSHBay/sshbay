//! Remote SFTP path normalization, tilde resolution, Windows OpenSSH `/C:/...` path handling,
//! and protected system root guards (`FUT-03` / `ADR-010`).

use crate::error::{AppError, AppResult};
use crate::sftp_session::SftpSession;
use tokio::io::{AsyncRead, AsyncWrite};

const PROTECTED_POSIX_ROOTS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root",
    "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
];

const PROTECTED_WIN_ROOTS: &[&str] = &[
    "windows",
    "users",
    "program files",
    "program files (x86)",
    "programdata",
];

/// Normalizes POSIX paths (`/home/ops`), tilde paths (`~`, `~/sub`), and Windows OpenSSH
/// SFTP paths (`C:/Users/...` or `/C:/Users/...`), rejecting traversal (`..`, `.`), drive-relative
/// paths (`C:foo`), and control chars.
pub fn normalize_sftp_input_path(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.chars().any(|c| c.is_control() || c == '\0')
    {
        return Err(AppError::bad_request("invalidPath", "Enter a valid remote path."));
    }
    let slash_norm = trimmed.replace('\\', "/");
    if slash_norm == "~" || slash_norm.starts_with("~/") {
        let mut s = slash_norm;
        while s.contains("//") {
            s = s.replace("//", "/");
        }
        for seg in s.split('/') {
            if seg == ".." || seg == "." {
                return Err(AppError::bad_request("invalidPath", "Path traversal ('.' or '..') is not allowed."));
            }
        }
        return Ok(s.trim_end_matches('/').to_string());
    }
    let bytes = slash_norm.as_bytes();
    let prefixed = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() > 2 && bytes[2] != b'/' {
            return Err(AppError::bad_request("invalidPath", "Drive-relative Windows paths are not allowed."));
        }
        format!("/{slash_norm}")
    } else if slash_norm.starts_with('/') {
        slash_norm
    } else {
        return Err(AppError::bad_request("invalidPath", "Remote path must start with '/', '~', or a drive letter."));
    };
    let mut s = prefixed;
    while s.contains("//") {
        s = s.replace("//", "/");
    }
    let sb = s.as_bytes();
    if sb.len() >= 3 && sb[0] == b'/' && sb[1].is_ascii_alphabetic() && sb[2] == b':' && sb.len() > 3 && sb[3] != b'/' {
        return Err(AppError::bad_request("invalidPath", "Drive-relative Windows paths are not allowed."));
    }
    for seg in s.split('/') {
        if seg == ".." || seg == "." {
            return Err(AppError::bad_request("invalidPath", "Path traversal ('.' or '..') is not allowed."));
        }
    }
    if s.len() > 1 && !(s.len() == 4 && s.as_bytes()[1].is_ascii_alphabetic() && s.as_bytes()[2] == b':' && s.ends_with('/')) {
        s = s.trim_end_matches('/').to_string();
    }
    if s.is_empty() { Ok("/".into()) } else { Ok(s) }
}

pub fn is_protected_sftp_path(path: &str) -> bool {
    let norm = path.trim_end_matches('/');
    let effective = if norm.is_empty() { "/" } else { norm };
    if PROTECTED_POSIX_ROOTS.contains(&effective) {
        return true;
    }
    let trimmed = path.trim_start_matches('/').trim_end_matches('/');
    let b = trimmed.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let rest = trimmed[2..].trim_start_matches('/');
        if rest.is_empty() {
            return true;
        }
        // Strip NTFS Alternate Data Streams (`:stream`) and trailing dots/spaces per segment.
        let clean_segs: Vec<String> = rest
            .split('/')
            .map(|seg| {
                let no_ads = seg.split(':').next().unwrap_or(seg);
                no_ads.trim_end_matches(['.', ' ']).to_ascii_lowercase()
            })
            .filter(|seg| !seg.is_empty())
            .collect();
        if clean_segs.is_empty() {
            return true;
        }
        if clean_segs.len() == 1 && PROTECTED_WIN_ROOTS.contains(&clean_segs[0].as_str()) {
            return true;
        }
    }
    false
}

pub fn join_sftp_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", dir.trim_end_matches('/'))
    }
}

pub fn sftp_parent_path(path: &str) -> Option<String> {
    if path == "/" {
        return None;
    }
    let trimmed = path.trim_end_matches('/');
    let tb = trimmed.as_bytes();
    if tb.len() == 3 && tb[0] == b'/' && tb[1].is_ascii_alphabetic() && tb[2] == b':' {
        return None;
    }
    match trimmed.rsplit_once('/') {
        Some(("", _)) => Some("/".into()),
        Some((parent, _)) => {
            if parent.len() == 3 && parent.as_bytes()[1].is_ascii_alphabetic() && parent.as_bytes()[2] == b':' {
                Some(format!("{parent}/"))
            } else {
                Some(parent.into())
            }
        }
        None => None,
    }
}

pub async fn resolve_sftp_path<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    session: &mut SftpSession<W, R>,
    raw: &str,
) -> AppResult<(String, Option<String>)> {
    let norm = normalize_sftp_input_path(raw)?;
    if norm == "~" || norm.starts_with("~/") {
        let home = session.realpath(".").await?;
        let home_norm = normalize_sftp_input_path(&home).unwrap_or(home);
        let resolved = if norm == "~" {
            home_norm.clone()
        } else {
            join_sftp_path(&home_norm, norm.trim_start_matches("~/"))
        };
        return Ok((resolved, Some(home_norm)));
    }
    Ok((norm, None))
}

pub fn ensure_safe_sftp_mutate(path: &str, home_dir: Option<&str>) -> AppResult<()> {
    if is_protected_sftp_path(path) {
        return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete a protected root or system directory."));
    }
    if let Some(h) = home_dir {
        if path.eq_ignore_ascii_case(h) {
            return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete the remote home directory."));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_posix_tilde_and_windows_sftp_paths_and_blocks_traversal_and_roots() {
        assert_eq!(normalize_sftp_input_path("/home/ops/").unwrap(), "/home/ops");
        assert_eq!(normalize_sftp_input_path("~/uploads/").unwrap(), "~/uploads");
        assert_eq!(normalize_sftp_input_path("C:\\Users\\ops\\file.txt").unwrap(), "/C:/Users/ops/file.txt");
        assert_eq!(normalize_sftp_input_path("/C:/").unwrap(), "/C:/");
        assert!(normalize_sftp_input_path("/etc/../shadow").is_err());
        assert!(normalize_sftp_input_path("~/../etc").is_err());
        assert!(is_protected_sftp_path("/etc"));
        assert!(is_protected_sftp_path("/C:/Windows"));
        assert!(is_protected_sftp_path("/C:/"));
        assert!(!is_protected_sftp_path("/C:/Users/ops/app.log"));
        assert_eq!(sftp_parent_path("/C:/Users/ops").as_deref(), Some("/C:/Users"));
        assert_eq!(sftp_parent_path("/C:/Users").as_deref(), Some("/C:/"));
        assert_eq!(sftp_parent_path("/C:/"), None);
    }
}
