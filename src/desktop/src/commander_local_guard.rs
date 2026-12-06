//! Local filesystem security guards for SSHBay Commander:
//! - Blocks reading, listing, modifying, uploading, or downloading inside `~/.ssh` and `%LOCALAPPDATA%\SSHBay`.
//! - Detects Windows NTFS reparse points / directory junctions alongside symlinks.
//! - Prevents deleting or overwriting filesystem roots and protected OS/user directories.

use crate::error::{AppError, AppResult};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(windows)]
pub fn is_local_link_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(windows))]
pub fn is_local_link_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Canonicalizes the deepest existing ancestor so NTFS junctions or symlink parents
/// pointing into `~/.ssh` or `%LOCALAPPDATA%\SSHBay` cannot bypass path comparisons.
fn collapse_lexical_path(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Prefix(pre) => out.push(pre.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => {
                #[cfg(windows)]
                {
                    let raw = seg.to_string_lossy();
                    let no_ads = raw.split(':').next().unwrap_or(&raw);
                    let trimmed = no_ads.trim_end_matches(['.', ' ']);
                    if !trimmed.is_empty() {
                        out.push(trimmed);
                    }
                }
                #[cfg(not(windows))]
                {
                    out.push(seg);
                }
            }
        }
    }
    out
}

pub fn normalize_for_compare(p: &Path) -> String {
    let lex = collapse_lexical_path(p);
    let raw = if let Ok(c) = fs::canonicalize(&lex) {
        c
    } else {
        let mut tail = Vec::new();
        let mut cur = lex;
        while !cur.exists() {
            let Some(name) = cur.file_name() else { break };
            tail.push(name.to_os_string());
            let Some(parent) = cur.parent() else { break };
            cur = parent.to_path_buf();
        }
        let mut base = fs::canonicalize(&cur).unwrap_or(cur);
        for seg in tail.into_iter().rev() {
            base.push(seg);
        }
        collapse_lexical_path(&base)
    };
    let s = raw.to_string_lossy();
    let stripped: std::borrow::Cow<'_, str> = if let Some(rest) = s.strip_prefix(r"\\?\UNC\").or_else(|| s.strip_prefix(r"\\?\unc\")) {
        std::borrow::Cow::Owned(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        std::borrow::Cow::Borrowed(rest)
    } else {
        std::borrow::Cow::Borrowed(s.as_ref())
    };
    let trimmed = stripped.trim_end_matches(['\\', '/']);
    #[cfg(windows)]
    {
        trimmed.replace('/', "\\").to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        if trimmed.is_empty() { "/".into() } else { trimmed.into() }
    }
}

pub fn is_same_or_subpath_local(candidate_norm: &str, root_norm: &str) -> bool {
    if candidate_norm == root_norm {
        return true;
    }
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let prefix = if root_norm == "/" { "/".to_string() } else { format!("{root_norm}{sep}") };
    candidate_norm.starts_with(&prefix)
}

fn collect_blocked_commander_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(home) = dirs::home_dir() {
        roots.push(home.join(".ssh"));
    }
    if let Some(local_app) = dirs::data_local_dir() {
        roots.push(local_app.join("SSHBay"));
        roots.push(local_app.join("Hostward"));
        roots.push(local_app.join("VpsControl"));
    }
    if let Some(roaming) = dirs::data_dir() {
        roots.push(roaming.join("SSHBay"));
    }
    #[cfg(windows)]
    {
        if let Ok(up) = std::env::var("USERPROFILE") {
            let p = PathBuf::from(&up);
            if p.is_absolute() {
                roots.push(p.join(".ssh"));
            }
        }
        if let Ok(la) = std::env::var("LOCALAPPDATA") {
            let p = PathBuf::from(&la);
            if p.is_absolute() {
                roots.push(p.join("SSHBay"));
                roots.push(p.join("Hostward"));
                roots.push(p.join("VpsControl"));
            }
        }
    }
    roots
}

pub fn is_wsl_unc_path(target: &Path) -> bool {
    let norm = normalize_for_compare(target);
    norm.starts_with(r"\\wsl.localhost\") || norm.starts_with(r"\\wsl$\")
}

/// Projects `\\wsl.localhost\<distro>\mnt\<drive>\...` to a real `<drive>:\...` PathBuf
/// so NTFS Zone.Identifier tagging still runs for WSL-mounted Windows drives.
pub fn project_wsl_mnt_to_windows(target: &Path) -> Option<PathBuf> {
    let norm = normalize_for_compare(target);
    project_wsl_windows_drive(&norm).map(PathBuf::from)
}

/// Projects `\\wsl.localhost\<distro>\mnt\<drive>(\...)` onto `<drive>:\...` so Windows
/// blocked roots (`%LOCALAPPDATA%\SSHBay`, `~/.ssh`, `C:\Windows`) cannot be bypassed via WSL2.
fn project_wsl_windows_drive(norm: &str) -> Option<String> {
    let rest = norm
        .strip_prefix(r"\\wsl.localhost\")
        .or_else(|| norm.strip_prefix(r"\\wsl$\"))?;
    let mut parts = rest.split('\\');
    let _distro = parts.next()?;
    if parts.next()? != "mnt" {
        return None;
    }
    let drive = parts.next()?;
    if drive.len() != 1 || !drive.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let mut out = format!("{drive}:");
    for seg in parts {
        if !seg.is_empty() {
            out.push('\\');
            out.push_str(seg);
        }
    }
    Some(out)
}

fn check_blocked_roots_norm(candidate_norm: &str) -> AppResult<()> {
    for blocked in collect_blocked_commander_roots() {
        let bnorm = normalize_for_compare(&blocked);
        if !bnorm.is_empty() && is_same_or_subpath_local(candidate_norm, &bnorm) {
            return Err(AppError::forbidden(
                "protectedPath",
                "Access to local SSH keys (~/.ssh) and SSHBay application state is blocked in Commander.",
            ));
        }
    }
    Ok(())
}

/// Blocks ALL Commander local access (list, preview, stat, upload, download, mutations)
/// inside `~/.ssh`, `%LOCALAPPDATA%\SSHBay`, arbitrary UNC/SMB shares (including via NTFS
/// junctions), `\\wsl$\`, WSL2 `.ssh`, and WSL2 `/mnt/<drive>` projections to blocked roots.
pub fn ensure_allowed_local_commander_path(target: &Path) -> AppResult<()> {
    let norm = normalize_for_compare(target);
    if norm.starts_with(r"\\") {
        if norm.starts_with(r"\\wsl$\") {
            return Err(AppError::forbidden(
                "uncBlocked",
                "Legacy \\\\wsl$\\ paths are blocked in Commander; use \\\\wsl.localhost\\<distro>\\ instead.",
            ));
        }
        if !norm.starts_with(r"\\wsl.localhost\") {
            return Err(AppError::forbidden(
                "uncBlocked",
                "Network UNC/SMB paths (including via NTFS junctions) are blocked in Commander.",
            ));
        }
        let parts: Vec<&str> = norm.trim_start_matches(r"\\").split('\\').collect();
        let valid_distro = parts.get(1).is_some_and(|d| crate::commander_wsl::is_valid_wsl_distro(d));
        if !valid_distro {
            return Err(AppError::forbidden("uncBlocked", "Invalid WSL distribution path in Commander."));
        }
        if parts[2..].iter().any(|seg| seg.eq_ignore_ascii_case(".ssh")) {
            return Err(AppError::forbidden(
                "protectedPath",
                "Access to SSH key directories (.ssh) inside WSL is blocked in Commander.",
            ));
        }
        if let Some(win_proj) = project_wsl_windows_drive(&norm) {
            check_blocked_roots_norm(&win_proj)?;
        }
    }
    check_blocked_roots_norm(&norm)
}

pub fn is_blocked_commander_entry(target: &Path) -> bool {
    ensure_allowed_local_commander_path(target).is_err()
}

fn collect_protected_local_paths() -> Vec<PathBuf> {
    let mut list = collect_blocked_commander_roots();
    if let Some(home) = dirs::home_dir() {
        list.push(home.clone());
        if let Some(parent) = home.parent() {
            if parent.parent().is_some() {
                list.push(parent.to_path_buf());
            }
        }
    }
    #[cfg(windows)]
    {
        for key in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE"] {
            if let Ok(val) = std::env::var(key) {
                let p = PathBuf::from(&val);
                if p.is_absolute() {
                    list.push(p);
                }
            }
        }
        for fallback in [r"C:\Windows", r"C:\Users", r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData"] {
            list.push(PathBuf::from(fallback));
        }
    }
    list
}

pub fn ensure_safe_local_delete(target: &Path) -> AppResult<()> {
    ensure_allowed_local_commander_path(target)?;
    if target.parent().is_none() {
        return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete a filesystem root."));
    }
    let norm = normalize_for_compare(target);
    if norm.is_empty() || norm == "/" || (norm.len() == 2 && norm.ends_with(':')) {
        return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete a drive or root directory."));
    }
    if norm.starts_with(r"\\wsl.localhost\") {
        let parts: Vec<&str> = norm.trim_start_matches(r"\\").split('\\').collect();
        // parts[0] = "wsl.localhost", parts[1] = distro, parts[2..] = unix segments
        if parts.len() <= 2
            || (parts.len() == 3
                && matches!(
                    parts[2],
                    "bin" | "boot" | "dev" | "etc" | "home" | "lib" | "lib64" | "mnt" | "opt"
                        | "proc" | "root" | "run" | "sbin" | "srv" | "sys" | "tmp" | "usr" | "var"
                ))
            || (parts.len() == 4 && parts[2] == "mnt" && parts[3].len() == 1)
        {
            return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete a protected WSL root directory."));
        }
        if let Some(win_proj) = project_wsl_windows_drive(&norm) {
            for protected in collect_protected_local_paths() {
                let pnorm = normalize_for_compare(&protected);
                if !pnorm.is_empty() && (win_proj == pnorm || is_same_or_subpath_local(&pnorm, &win_proj)) {
                    return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete a protected Windows directory via WSL."));
                }
            }
        }
    }
    for protected in collect_protected_local_paths() {
        let pnorm = normalize_for_compare(&protected);
        if !pnorm.is_empty() && (norm == pnorm || is_same_or_subpath_local(&pnorm, &norm)) {
            return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete a protected system or user directory."));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commander_blocks_ssh_and_app_state_subpaths() {
        if let Some(home) = dirs::home_dir() {
            assert_eq!(
                ensure_allowed_local_commander_path(&home.join(".ssh")).unwrap_err().code,
                "protectedPath"
            );
            assert_eq!(
                ensure_allowed_local_commander_path(&home.join(".ssh").join("config")).unwrap_err().code,
                "protectedPath"
            );
            assert_eq!(
                ensure_allowed_local_commander_path(&home.join(".ssh").join("id_ed25519")).unwrap_err().code,
                "protectedPath"
            );
            // Non-existent path with trailing .. or Windows ADS/dots cannot escape blocked roots.
            let escaped = home.join(".ssh").join("nonexistent").join("..");
            assert_eq!(
                ensure_allowed_local_commander_path(&escaped).unwrap_err().code,
                "protectedPath"
            );
        }
        if let Some(local_app) = dirs::data_local_dir() {
            assert_eq!(
                ensure_allowed_local_commander_path(&local_app.join("SSHBay").join("control.sqlite3")).unwrap_err().code,
                "protectedPath"
            );
            // Ancestor directory containing SSHBay must be blocked from delete/move.
            assert_eq!(
                ensure_safe_local_delete(&local_app).unwrap_err().code,
                "protectedPath"
            );
        }
    }
}
