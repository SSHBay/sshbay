//! Native local filesystem backend for SSHBay Commander (`std::fs`).
//! Supports Windows drive enumeration, Home/Downloads shortcuts, bounded previews (text + hex),
//! properties with SHA-256, and guarded local file mutations.

pub use crate::commander_types::{
    format_hex_dump, CommanderEntry, CommanderFilePreview, CommanderFileStat, LocalDirListing, LocalRootInfo,
};
use crate::error::{AppError, AppResult};
use crate::file_transfer::sanitize_filename_segment;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const MAX_LOCAL_ENTRIES: usize = 1000;
const MAX_PREVIEW_BYTES: usize = 128 * 1024;
const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;

pub fn enumerate_local_roots() -> Vec<LocalRootInfo> {
    let mut roots = Vec::new();
    if let Some(home) = dirs::home_dir() {
        roots.push(LocalRootInfo {
            label: "Home".into(),
            path: home.to_string_lossy().into_owned(),
            kind: "home".into(),
        });
    }
    if let Some(dl) = dirs::download_dir() {
        roots.push(LocalRootInfo {
            label: "Downloads".into(),
            path: dl.to_string_lossy().into_owned(),
            kind: "downloads".into(),
        });
    }
    #[cfg(windows)]
    {
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:\\", letter as char);
            if Path::new(&drive).exists() {
                roots.push(LocalRootInfo {
                    label: format!("{}:", letter as char),
                    path: drive,
                    kind: "drive".into(),
                });
            }
        }
    }
    #[cfg(not(windows))]
    {
        roots.push(LocalRootInfo { label: "/".into(), path: "/".into(), kind: "drive".into() });
    }
    roots
}

pub fn validate_local_entry_name(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return Err(AppError::bad_request("invalidName", "Enter a valid file or folder name without path separators."));
    }
    let stem = trimmed.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    ) {
        return Err(AppError::bad_request("invalidName", "Reserved Windows device name is not allowed."));
    }
    Ok(trimmed.to_string())
}

fn validate_local_path(raw: &str) -> AppResult<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(|c| c.is_control() || c == '\0') {
        return Err(AppError::bad_request("invalidPath", "Enter a valid local path."));
    }
    let p = PathBuf::from(trimmed);
    if !p.is_absolute() {
        return Err(AppError::bad_request("invalidPath", "Local path must be absolute."));
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AppError::bad_request("invalidPath", "Path traversal ('..') is not allowed."));
    }
    Ok(p)
}

fn normalize_for_compare(p: &Path) -> String {
    let raw = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = raw.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let trimmed = stripped.trim_end_matches(['\\', '/']);
    #[cfg(windows)]
    {
        trimmed.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        if trimmed.is_empty() { "/".into() } else { trimmed.into() }
    }
}

pub fn ensure_safe_local_delete(target: &Path) -> AppResult<()> {
    if target.parent().is_none() {
        return Err(AppError::forbidden("protectedPath", "Refusing to delete a filesystem root."));
    }
    let norm = normalize_for_compare(target);
    if norm.is_empty() || norm == "/" || (norm.len() == 2 && norm.ends_with(':')) {
        return Err(AppError::forbidden("protectedPath", "Refusing to delete a drive or root directory."));
    }
    if let Some(home) = dirs::home_dir() {
        if norm == normalize_for_compare(&home) {
            return Err(AppError::forbidden("protectedPath", "Refusing to delete your home directory."));
        }
    }
    #[cfg(windows)]
    {
        for protected in ["c:\\windows", "c:\\users", "c:\\program files", "c:\\program files (x86)", "c:\\programdata"] {
            if norm == protected {
                return Err(AppError::forbidden("protectedPath", "Refusing to delete a protected Windows system folder."));
            }
        }
    }
    Ok(())
}

fn format_mtime(meta: &fs::Metadata) -> Option<String> {
    meta.modified().ok().map(|t| DateTime::<Utc>::from(t).to_rfc3339())
}

fn format_local_mode(meta: &fs::Metadata) -> String {
    let prefix = if meta.file_type().is_symlink() {
        'l'
    } else if meta.is_dir() {
        'd'
    } else {
        '-'
    };
    if meta.permissions().readonly() {
        format!("{prefix}r--r--r--")
    } else {
        format!("{prefix}rw-r--r--")
    }
}

pub fn list_local_dir(raw_path: Option<&str>) -> AppResult<LocalDirListing> {
    let target = match raw_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => validate_local_path(p)?,
        None => dirs::home_dir()
            .or_else(dirs::download_dir)
            .unwrap_or_else(|| PathBuf::from(if cfg!(windows) { r"C:\" } else { "/" })),
    };
    let meta = fs::metadata(&target)
        .map_err(|e| AppError::unavailable("localReadFailed", format!("Could not open local directory: {e}")))?;
    if !meta.is_dir() {
        return Err(AppError::bad_request("notADirectory", "Target local path is not a directory."));
    }
    let rd = fs::read_dir(&target)
        .map_err(|e| AppError::unavailable("localReadFailed", format!("Could not read local directory: {e}")))?;

    let mut entries = Vec::new();
    let mut truncated = false;
    for entry in rd.flatten() {
        if entries.len() >= MAX_LOCAL_ENTRIES {
            truncated = true;
            break;
        }
        let path = entry.path();
        let Ok(lmeta) = fs::symlink_metadata(&path) else { continue };
        let is_link = lmeta.file_type().is_symlink();
        let is_dir = lmeta.is_dir() || (is_link && fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false));
        let kind = if is_dir { "dir" } else if is_link { "link" } else { "file" };
        let symlink_target = if is_link {
            fs::read_link(&path).ok().map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };
        entries.push(CommanderEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: path.to_string_lossy().into_owned(),
            kind: kind.into(),
            size: if is_dir { 0 } else { lmeta.len() },
            mode: format_local_mode(&lmeta),
            mode_octal: None,
            owner: None,
            group: None,
            modified_at: format_mtime(&lmeta),
            symlink_target,
        });
    }
    entries.sort_by(|a, b| {
        let ao = if a.kind == "dir" { 0 } else { 1 };
        let bo = if b.kind == "dir" { 0 } else { 1 };
        (ao, a.name.to_ascii_lowercase()).cmp(&(bo, b.name.to_ascii_lowercase()))
    });
    let parent = target.parent().map(|p| p.to_string_lossy().into_owned());
    Ok(LocalDirListing {
        path: target.to_string_lossy().into_owned(),
        parent,
        roots: enumerate_local_roots(),
        truncated,
        entries,
    })
}

pub fn preview_local_file(raw_path: &str) -> AppResult<CommanderFilePreview> {
    let target = validate_local_path(raw_path)?;
    let meta = fs::metadata(&target)
        .map_err(|e| AppError::unavailable("localReadFailed", format!("Could not stat local file: {e}")))?;
    if !meta.is_file() {
        return Err(AppError::bad_request("notAFile", "Only regular files can be viewed."));
    }
    let mut f = fs::File::open(&target)
        .map_err(|e| AppError::unavailable("localReadFailed", format!("Could not read local file: {e}")))?;
    let mut buf = vec![0u8; MAX_PREVIEW_BYTES + 1];
    let mut total = 0usize;
    while total < buf.len() {
        let n = f.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    let truncated = total > MAX_PREVIEW_BYTES;
    let slice = &buf[..total.min(MAX_PREVIEW_BYTES)];
    let binary = slice.contains(&0);
    let content = if binary { String::new() } else { String::from_utf8_lossy(slice).into_owned() };
    Ok(CommanderFilePreview {
        path: target.to_string_lossy().into_owned(),
        size: meta.len(),
        truncated,
        binary,
        content,
        hex_preview: format_hex_dump(slice),
    })
}

pub fn stat_local_entry(raw_path: &str, include_sha256: bool) -> AppResult<CommanderFileStat> {
    let target = validate_local_path(raw_path)?;
    let lmeta = fs::symlink_metadata(&target)
        .map_err(|e| AppError::unavailable("localReadFailed", format!("Could not stat path: {e}")))?;
    let is_link = lmeta.file_type().is_symlink();
    let is_dir = lmeta.is_dir() || (is_link && fs::metadata(&target).map(|m| m.is_dir()).unwrap_or(false));
    let kind = if is_dir { "dir" } else if is_link { "link" } else { "file" };
    let symlink_target = if is_link {
        fs::read_link(&target).ok().map(|p| p.to_string_lossy().into_owned())
    } else {
        None
    };
    let sha256 = if include_sha256 && lmeta.is_file() {
        if lmeta.len() > MAX_HASH_BYTES {
            return Err(AppError::bad_request("fileTooLarge", "File exceeds 256 MiB checksum cap."));
        }
        let mut f = fs::File::open(&target)?;
        let mut hasher = Sha256::new();
        let mut chunk = [0u8; 65536];
        loop {
            let n = f.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            hasher.update(&chunk[..n]);
        }
        Some(hex::encode(hasher.finalize()))
    } else {
        None
    };
    Ok(CommanderFileStat {
        path: target.to_string_lossy().into_owned(),
        name: target.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
        kind: kind.into(),
        size: lmeta.len(),
        mode: format_local_mode(&lmeta),
        mode_octal: None,
        owner: None,
        group: None,
        modified_at: format_mtime(&lmeta),
        symlink_target,
        sha256,
    })
}

pub fn local_mkdir(parent_dir: &str, name: &str) -> AppResult<String> {
    let parent = validate_local_path(parent_dir)?;
    let safe = validate_local_entry_name(name)?;
    let next = parent.join(safe);
    fs::create_dir(&next)
        .map_err(|e| AppError::unavailable("localWriteFailed", format!("Could not create folder: {e}")))?;
    Ok(next.to_string_lossy().into_owned())
}

pub fn local_rename(src_path: &str, new_name: &str) -> AppResult<String> {
    let src = validate_local_path(src_path)?;
    ensure_safe_local_delete(&src)?;
    let parent = src.parent().ok_or_else(|| AppError::bad_request("invalidPath", "Cannot rename root."))?;
    let safe = validate_local_entry_name(new_name)?;
    let dst = parent.join(safe);
    if dst.exists() {
        return Err(AppError::conflict("fileExists", "A file or folder with that name already exists."));
    }
    fs::rename(&src, &dst)
        .map_err(|e| AppError::unavailable("localWriteFailed", format!("Rename failed: {e}")))?;
    Ok(dst.to_string_lossy().into_owned())
}

fn copy_recursive(src: &Path, dst: &Path, depth: u8) -> AppResult<()> {
    if depth > 24 {
        return Err(AppError::bad_request("depthLimit", "Directory nesting exceeds safe copy depth."));
    }
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(AppError::bad_request("symlinkCopyBlocked", "Refusing to follow symlinks during local copy."));
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_recursive(&entry.path(), &dst.join(entry.file_name()), depth + 1)?;
        }
    } else {
        fs::copy(src, dst)?;
    }
    Ok(())
}

pub fn local_copy(src_path: &str, dest_dir: &str, overwrite: bool) -> AppResult<String> {
    let src = validate_local_path(src_path)?;
    let dst_dir = validate_local_path(dest_dir)?;
    let name = src.file_name().and_then(|s| s.to_str()).ok_or_else(|| AppError::bad_request("invalidPath", "Missing filename."))?;
    let safe_name = sanitize_filename_segment(name, "item");
    let dst = dst_dir.join(safe_name);
    if dst.exists() && !overwrite {
        return Err(AppError::conflict("fileExists", "Destination already exists."));
    }
    copy_recursive(&src, &dst, 0)?;
    Ok(dst.to_string_lossy().into_owned())
}

pub fn local_move(src_path: &str, dest_dir: &str, overwrite: bool) -> AppResult<String> {
    let src = validate_local_path(src_path)?;
    ensure_safe_local_delete(&src)?;
    let dst_dir = validate_local_path(dest_dir)?;
    let name = src.file_name().and_then(|s| s.to_str()).ok_or_else(|| AppError::bad_request("invalidPath", "Missing filename."))?;
    let dst = dst_dir.join(validate_local_entry_name(name)?);
    if dst.exists() && !overwrite {
        return Err(AppError::conflict("fileExists", "Destination already exists."));
    }
    if fs::rename(&src, &dst).is_err() {
        copy_recursive(&src, &dst, 0)?;
        if src.is_dir() { fs::remove_dir_all(&src)?; } else { fs::remove_file(&src)?; }
    }
    Ok(dst.to_string_lossy().into_owned())
}

pub fn local_delete(raw_path: &str) -> AppResult<()> {
    let target = validate_local_path(raw_path)?;
    ensure_safe_local_delete(&target)?;
    let lmeta = fs::symlink_metadata(&target)
        .map_err(|e| AppError::not_found("notFound", format!("Path not found: {e}")))?;
    if lmeta.is_dir() && !lmeta.file_type().is_symlink() {
        fs::remove_dir_all(&target)
            .map_err(|e| AppError::unavailable("localWriteFailed", format!("Could not remove folder: {e}")))?;
    } else {
        fs::remove_file(&target)
            .map_err(|e| AppError::unavailable("localWriteFailed", format!("Could not remove file: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_validation_blocks_traversal_and_roots() {
        assert!(validate_local_entry_name("../evil").is_err());
        assert!(validate_local_entry_name("a/b").is_err());
        assert!(validate_local_entry_name("CON.txt").is_err());
        assert!(validate_local_entry_name("notes.txt").is_ok());
        assert!(validate_local_path("relative/path").is_err());
        if cfg!(windows) {
            assert!(ensure_safe_local_delete(Path::new(r"C:\")).is_err());
            assert!(ensure_safe_local_delete(Path::new(r"C:\Windows")).is_err());
        } else {
            assert!(ensure_safe_local_delete(Path::new("/")).is_err());
        }
        if let Some(home) = dirs::home_dir() {
            assert!(ensure_safe_local_delete(&home).is_err());
        }
    }

    #[test]
    fn local_crud_preview_and_sha256_work() {
        let tmp = tempfile::tempdir().unwrap();
        let sub = local_mkdir(&tmp.path().to_string_lossy(), "alpha").unwrap();
        let file = PathBuf::from(&sub).join("hello.txt");
        fs::write(&file, b"hello sshbay").unwrap();
        let listed = list_local_dir(Some(&sub)).unwrap();
        assert_eq!(listed.entries.len(), 1);
        let prev = preview_local_file(&file.to_string_lossy()).unwrap();
        assert!(!prev.binary && prev.content == "hello sshbay");
        assert!(prev.hex_preview.contains("68 65 6c 6c 6f"));
        let st = stat_local_entry(&file.to_string_lossy(), true).unwrap();
        assert_eq!(st.sha256.as_deref().unwrap().len(), 64);
        let renamed = local_rename(&file.to_string_lossy(), "renamed.txt").unwrap();
        let copied = local_copy(&renamed, &tmp.path().to_string_lossy(), false).unwrap();
        assert!(Path::new(&copied).is_file());
        local_delete(&sub).unwrap();
        assert!(!Path::new(&sub).exists());
    }
}
