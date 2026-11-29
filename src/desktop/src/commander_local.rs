//! Native local filesystem backend for SSHBay Commander (`std::fs`).
//! Supports Windows drive enumeration, Home/Downloads shortcuts, bounded previews (text + hex),
//! properties with SHA-256, UNC path rejection, and guarded local file mutations.

pub use crate::commander_types::{
    enumerate_local_roots, format_hex_dump, validate_local_disk_path, CommanderEntry,
    CommanderFilePreview, CommanderFileStat, LocalDirListing, LocalRootInfo,
};
use crate::error::{AppError, AppResult};
use crate::file_transfer::sanitize_filename_segment;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_LOCAL_ENTRIES: usize = 1000;
const MAX_PREVIEW_BYTES: usize = 128 * 1024;
const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;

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

fn normalize_for_compare(p: &Path) -> String {
    let raw = fs::canonicalize(p).unwrap_or_else(|_| {
        if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                return canon_parent.join(name);
            }
        }
        p.to_path_buf()
    });
    let s = raw.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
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

fn is_same_or_subpath_local(candidate_norm: &str, root_norm: &str) -> bool {
    if candidate_norm == root_norm {
        return true;
    }
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let prefix = if root_norm == "/" { "/".to_string() } else { format!("{root_norm}{sep}") };
    candidate_norm.starts_with(&prefix)
}

fn collect_protected_local_paths() -> Vec<PathBuf> {
    let mut list = Vec::new();
    if let Some(home) = dirs::home_dir() {
        list.push(home.clone());
        list.push(home.join(".ssh"));
        if let Some(parent) = home.parent() {
            if parent.parent().is_some() {
                list.push(parent.to_path_buf());
            }
        }
    }
    if let Some(local_app) = dirs::data_local_dir() {
        list.push(local_app.join("SSHBay"));
    }
    #[cfg(windows)]
    {
        for key in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE"] {
            if let Ok(val) = std::env::var(key) {
                let p = PathBuf::from(&val);
                if p.is_absolute() {
                    if key == "USERPROFILE" {
                        list.push(p.join(".ssh"));
                    }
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
    if target.parent().is_none() {
        return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete a filesystem root."));
    }
    let norm = normalize_for_compare(target);
    if norm.is_empty() || norm == "/" || (norm.len() == 2 && norm.ends_with(':')) {
        return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete a drive or root directory."));
    }
    for protected in collect_protected_local_paths() {
        let pnorm = normalize_for_compare(&protected);
        if !pnorm.is_empty() && norm == pnorm {
            return Err(AppError::forbidden("protectedPath", "Refusing to modify or delete a protected system or user directory."));
        }
    }
    Ok(())
}

fn format_mtime(meta: &fs::Metadata) -> Option<String> {
    meta.modified().ok().map(|t| DateTime::<Utc>::from(t).to_rfc3339())
}

fn format_local_mode(meta: &fs::Metadata) -> String {
    let prefix = if meta.file_type().is_symlink() { 'l' } else if meta.is_dir() { 'd' } else { '-' };
    if meta.permissions().readonly() { format!("{prefix}r--r--r--") } else { format!("{prefix}rw-r--r--") }
}

pub fn list_local_dir(raw_path: Option<&str>) -> AppResult<LocalDirListing> {
    let target = match raw_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => validate_local_disk_path(p)?,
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
        let symlink_target = if is_link { fs::read_link(&path).ok().map(|p| p.to_string_lossy().into_owned()) } else { None };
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
    let target = validate_local_disk_path(raw_path)?;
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
        if n == 0 { break; }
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
    let target = validate_local_disk_path(raw_path)?;
    let lmeta = fs::symlink_metadata(&target)
        .map_err(|e| AppError::unavailable("localReadFailed", format!("Could not stat path: {e}")))?;
    let is_link = lmeta.file_type().is_symlink();
    let is_dir = lmeta.is_dir() || (is_link && fs::metadata(&target).map(|m| m.is_dir()).unwrap_or(false));
    let kind = if is_dir { "dir" } else if is_link { "link" } else { "file" };
    let symlink_target = if is_link { fs::read_link(&target).ok().map(|p| p.to_string_lossy().into_owned()) } else { None };
    let sha256 = if include_sha256 && lmeta.is_file() {
        if lmeta.len() > MAX_HASH_BYTES {
            return Err(AppError::bad_request("fileTooLarge", "File exceeds 256 MiB checksum cap."));
        }
        let mut f = fs::File::open(&target)?;
        let mut hasher = Sha256::new();
        let mut chunk = [0u8; 65536];
        loop {
            let n = f.read(&mut chunk)?;
            if n == 0 { break; }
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
    let parent = validate_local_disk_path(parent_dir)?;
    let safe = validate_local_entry_name(name)?;
    let next = parent.join(safe);
    fs::create_dir(&next)
        .map_err(|e| AppError::unavailable("localWriteFailed", format!("Could not create folder: {e}")))?;
    Ok(next.to_string_lossy().into_owned())
}

pub fn local_rename(src_path: &str, new_name: &str) -> AppResult<String> {
    let src = validate_local_disk_path(src_path)?;
    ensure_safe_local_delete(&src)?;
    let parent = src.parent().ok_or_else(|| AppError::bad_request("invalidPath", "Cannot rename root."))?;
    let safe = validate_local_entry_name(new_name)?;
    let dst = parent.join(safe);
    ensure_safe_local_delete(&dst)?;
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

fn check_local_copy_move_target(src: &Path, dst_dir: &Path, dst: &Path, overwrite: bool) -> AppResult<()> {
    let src_meta = fs::symlink_metadata(src)
        .map_err(|e| AppError::not_found("notFound", format!("Source path not found: {e}")))?;
    let src_norm = normalize_for_compare(src);
    let dst_dir_norm = normalize_for_compare(dst_dir);
    let dst_norm = normalize_for_compare(dst);
    if is_same_or_subpath_local(&dst_norm, &src_norm) || is_same_or_subpath_local(&dst_dir_norm, &src_norm) {
        return Err(AppError::bad_request(
            "invalidPath",
            "Cannot copy or move an item onto itself or into its own subdirectory.",
        ));
    }
    ensure_safe_local_delete(dst)?;
    if let Ok(dst_meta) = fs::symlink_metadata(dst) {
        if !overwrite {
            return Err(AppError::conflict("fileExists", "Destination already exists."));
        }
        if dst_meta.is_dir() && !dst_meta.file_type().is_symlink() {
            return Err(AppError::conflict("fileExists", "Cannot overwrite an existing directory."));
        }
        if src_meta.is_dir() && !src_meta.file_type().is_symlink() {
            return Err(AppError::conflict("fileExists", "Cannot overwrite an existing entry with a directory."));
        }
    }
    Ok(())
}

fn remove_existing_non_dir_for_overwrite(dst: &Path) -> AppResult<()> {
    if let Ok(dm) = fs::symlink_metadata(dst) {
        if dm.file_type().is_symlink() {
            fs::remove_file(dst).or_else(|_| fs::remove_dir(dst))?;
        } else if !dm.is_dir() {
            fs::remove_file(dst)?;
        }
    }
    Ok(())
}

pub fn local_copy(src_path: &str, dest_dir: &str, overwrite: bool) -> AppResult<String> {
    let src = validate_local_disk_path(src_path)?;
    let dst_dir = validate_local_disk_path(dest_dir)?;
    let name = src.file_name().and_then(|s| s.to_str()).ok_or_else(|| AppError::bad_request("invalidPath", "Missing filename."))?;
    let safe_name = sanitize_filename_segment(name, "item");
    let dst = dst_dir.join(safe_name);
    check_local_copy_move_target(&src, &dst_dir, &dst, overwrite)?;
    if overwrite { remove_existing_non_dir_for_overwrite(&dst)?; }
    copy_recursive(&src, &dst, 0)?;
    Ok(dst.to_string_lossy().into_owned())
}

pub fn local_move(src_path: &str, dest_dir: &str, overwrite: bool) -> AppResult<String> {
    let src = validate_local_disk_path(src_path)?;
    ensure_safe_local_delete(&src)?;
    let dst_dir = validate_local_disk_path(dest_dir)?;
    let name = src.file_name().and_then(|s| s.to_str()).ok_or_else(|| AppError::bad_request("invalidPath", "Missing filename."))?;
    let dst = dst_dir.join(validate_local_entry_name(name)?);
    check_local_copy_move_target(&src, &dst_dir, &dst, overwrite)?;
    if overwrite { remove_existing_non_dir_for_overwrite(&dst)?; }
    if fs::rename(&src, &dst).is_err() {
        copy_recursive(&src, &dst, 0)?;
        if src.is_dir() { fs::remove_dir_all(&src)?; } else { fs::remove_file(&src)?; }
    }
    Ok(dst.to_string_lossy().into_owned())
}

pub fn local_delete(raw_path: &str) -> AppResult<()> {
    let target = validate_local_disk_path(raw_path)?;
    ensure_safe_local_delete(&target)?;
    let lmeta = fs::symlink_metadata(&target)
        .map_err(|e| AppError::not_found("notFound", format!("Path not found: {e}")))?;
    if lmeta.is_dir() && !lmeta.file_type().is_symlink() {
        fs::remove_dir_all(&target)
            .map_err(|e| AppError::unavailable("localWriteFailed", format!("Could not remove folder: {e}")))?;
    } else if lmeta.file_type().is_symlink() {
        fs::remove_file(&target)
            .or_else(|_| fs::remove_dir(&target))
            .map_err(|e| AppError::unavailable("localWriteFailed", format!("Could not remove symlink: {e}")))?;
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
    fn local_validation_blocks_traversal_unc_and_protected_dirs() {
        assert!(validate_local_entry_name("../evil").is_err());
        assert!(validate_local_entry_name("a/b").is_err());
        assert!(validate_local_entry_name("CON.txt").is_err());
        assert!(validate_local_entry_name("notes.txt").is_ok());
        assert!(validate_local_disk_path("relative/path").is_err());
        #[cfg(windows)]
        {
            assert_eq!(validate_local_disk_path(r"\\evil-server\share\secret").unwrap_err().code, "invalidPath");
            assert_eq!(validate_local_disk_path(r"\\?\UNC\evil-server\share").unwrap_err().code, "invalidPath");
            assert_eq!(validate_local_disk_path(r"\\.\PhysicalDrive0").unwrap_err().code, "invalidPath");
            assert!(ensure_safe_local_delete(Path::new(r"C:\")).is_err());
            if let Ok(sr) = std::env::var("SystemRoot") {
                assert!(ensure_safe_local_delete(Path::new(&sr)).is_err());
            }
        }
        if let Some(home) = dirs::home_dir() {
            assert!(ensure_safe_local_delete(&home).is_err());
            assert!(ensure_safe_local_delete(&home.join(".ssh")).is_err());
        }
        if let Some(local_app) = dirs::data_local_dir() {
            assert!(ensure_safe_local_delete(&local_app.join("SSHBay")).is_err());
        }
    }

    #[test]
    fn local_copy_move_blocks_self_subdir_and_dir_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = PathBuf::from(local_mkdir(&tmp.path().to_string_lossy(), "app").unwrap());
        let sub = PathBuf::from(local_mkdir(&folder.to_string_lossy(), "sub").unwrap());
        let file = folder.join("keep.txt");
        fs::write(&file, b"important").unwrap();
        let target_dir = PathBuf::from(local_mkdir(&tmp.path().to_string_lossy(), "dest").unwrap());
        let existing_sub = PathBuf::from(local_mkdir(&target_dir.to_string_lossy(), "app").unwrap());
        fs::write(existing_sub.join("existing.txt"), b"stay").unwrap();

        assert_eq!(local_move(&folder.to_string_lossy(), &tmp.path().to_string_lossy(), true).unwrap_err().code, "invalidPath");
        assert!(file.is_file());
        assert_eq!(local_copy(&folder.to_string_lossy(), &sub.to_string_lossy(), true).unwrap_err().code, "invalidPath");
        assert_eq!(local_move(&folder.to_string_lossy(), &sub.to_string_lossy(), true).unwrap_err().code, "invalidPath");
        assert_eq!(local_move(&folder.to_string_lossy(), &target_dir.to_string_lossy(), true).unwrap_err().code, "fileExists");
        assert!(existing_sub.join("existing.txt").is_file());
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

    #[test]
    fn local_copy_overwrite_replaces_file_and_never_follows_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = PathBuf::from(local_mkdir(&tmp.path().to_string_lossy(), "src").unwrap());
        let dst_dir = PathBuf::from(local_mkdir(&tmp.path().to_string_lossy(), "dst").unwrap());
        let src_file = src_dir.join("data.txt");
        let dst_file = dst_dir.join("data.txt");
        fs::write(&src_file, b"new-content").unwrap();
        fs::write(&dst_file, b"old-content").unwrap();

        assert_eq!(local_copy(&src_file.to_string_lossy(), &dst_dir.to_string_lossy(), false).unwrap_err().code, "fileExists");
        local_copy(&src_file.to_string_lossy(), &dst_dir.to_string_lossy(), true).unwrap();
        assert_eq!(fs::read(&dst_file).unwrap(), b"new-content");

        // If the OS allows unprivileged symlinks, prove overwrite unlinks the symlink instead of writing through it.
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, b"do-not-touch").unwrap();
        let link_dst = dst_dir.join("data.txt");
        fs::remove_file(&link_dst).unwrap();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&victim, &link_dst).is_ok();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&victim, &link_dst).is_ok();
        if linked {
            local_copy(&src_file.to_string_lossy(), &dst_dir.to_string_lossy(), true).unwrap();
            assert_eq!(fs::read(&victim).unwrap(), b"do-not-touch");
            assert!(!fs::symlink_metadata(&link_dst).unwrap().file_type().is_symlink());
            assert_eq!(fs::read(&link_dst).unwrap(), b"new-content");
        }
    }
}
