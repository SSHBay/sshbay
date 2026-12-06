//! `CVE-2019-6111` isolated SCP quarantine staging, recursive post-exit tree audit,
//! pre-upload local directory safety walk, and Mark-of-the-Web tagging (`ADR-010`).

use crate::acl::ensure_private_dir;
use crate::commander_local::validate_local_entry_name;
use crate::commander_local_guard::{
    ensure_allowed_local_commander_path, is_local_link_or_reparse, is_wsl_unc_path,
};
use crate::commander_remote::validate_remote_segment;
use crate::commander_stream::finalize_download_file;
use crate::error::{AppError, AppResult};
use crate::sftp_transfer::{
    write_motw_zone_identifier, MAX_RECURSIVE_DEPTH, MAX_RECURSIVE_ENTRIES,
};
use crate::transfer_types::{numbered_rename_candidate, ConflictPolicy};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub struct ScpQuarantineGuard {
    pub dir: PathBuf,
}

impl ScpQuarantineGuard {
    /// Creates an isolated `.sshbay-scp-stage-<uuid>` child directory without mutating ACLs
    /// on the user's destination directory `parent` (safe for Downloads, OneDrive, WSL2, FAT32).
    pub fn create(parent: &Path) -> AppResult<Self> {
        let pmeta = std::fs::symlink_metadata(parent)
            .map_err(|e| AppError::bad_request("notADirectory", format!("Destination directory unavailable: {e}")))?;
        if !pmeta.is_dir() {
            return Err(AppError::bad_request("notADirectory", "Target local destination must be an existing directory."));
        }
        let dir = parent.join(format!(".sshbay-scp-stage-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir)?;
        // Apply restrictive DACL strictly to our child quarantine folder (skip on non-NTFS/WSL mounts).
        if !is_wsl_unc_path(&dir) {
            let _ = ensure_private_dir(&dir);
        }
        Ok(Self { dir })
    }
}

impl Drop for ScpQuarantineGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Walks a local folder before `scp -r` upload, rejecting any nested symlinks/NTFS junctions,
/// blocked `.ssh`/`SSHBay` subpaths, or trees exceeding depth 32 / 10,000 entries.
pub(crate) fn prewalk_local_scp_upload_dir(root: &Path) -> AppResult<(u64, u64)> {
    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let mut total_entries = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((cur, depth)) = stack.pop() {
        if depth >= MAX_RECURSIVE_DEPTH {
            return Err(AppError::bad_request("invalidPath", "Directory nesting exceeds maximum depth (32)."));
        }
        for entry in std::fs::read_dir(&cur)? {
            let entry = entry?;
            total_entries += 1;
            if total_entries > MAX_RECURSIVE_ENTRIES {
                return Err(AppError::bad_request("tooManyEntries", "Folder exceeds 10,000-entry recursive transfer cap."));
            }
            let p = entry.path();
            ensure_allowed_local_commander_path(&p)?;
            let meta = std::fs::symlink_metadata(&p)?;
            if is_local_link_or_reparse(&meta) {
                return Err(AppError::forbidden(
                    "symlinkBlocked",
                    "Refusing to run scp -r on a folder containing symlinks or NTFS reparse points; use SFTP instead.",
                ));
            }
            let raw_name = entry
                .file_name()
                .to_str()
                .ok_or_else(|| AppError::bad_request("invalidPath", "Local filename is not valid UTF-8."))?
                .to_string();
            validate_remote_segment(&raw_name)?;
            if meta.is_dir() {
                stack.push((p, depth + 1));
            } else if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
                total_files += 1;
            }
        }
    }
    Ok((total_bytes, total_files))
}

/// `CVE-2019-6111` post-exit quarantine audit: verifies exact top-level basename & count (1),
/// zero symlinks/reparse points, entry/depth bounds, and tags MOTW on all promoted files
/// before moving into the destination directory.
pub fn audit_and_promote_quarantine(
    stage_dir: &Path,
    expected_name: &str,
    dest_dir: &Path,
    conflict: ConflictPolicy,
) -> AppResult<(PathBuf, u64, Option<String>, u64)> {
    let safe_expected = validate_local_entry_name(expected_name)?;
    let top_entries: Vec<_> = std::fs::read_dir(stage_dir)?.collect::<Result<Vec<_>, _>>()?;
    if top_entries.len() != 1 {
        return Err(AppError::forbidden(
            "scpQuarantineViolation",
            format!("SCP server sent {} unexpected top-level items (expected 1); download blocked.", top_entries.len()),
        ));
    }
    let only = &top_entries[0];
    let actual_name = only.file_name().to_string_lossy().into_owned();
    if actual_name != safe_expected {
        return Err(AppError::forbidden(
            "scpQuarantineViolation",
            format!("SCP server sent unrequested filename '{actual_name}' (expected '{safe_expected}'); download blocked."),
        ));
    }
    let staged_root = only.path();
    let mut visited = 0usize;
    let mut staged_files = Vec::new();
    let total_bytes = audit_staged_tree(&staged_root, 0, &mut visited, &mut staged_files)?;
    let file_count = staged_files.len() as u64;
    let root_meta = std::fs::symlink_metadata(&staged_root)?;

    let mut final_dest = dest_dir.join(&safe_expected);
    if std::fs::symlink_metadata(&final_dest).is_ok() {
        match conflict {
            ConflictPolicy::Ask => {
                return Err(AppError::conflict("fileExists", "Local destination already exists."));
            }
            ConflictPolicy::Skip => return Ok((final_dest, 0, None, 0)),
            ConflictPolicy::Rename => {
                let mut allocated = None;
                for idx in 1..=999u32 {
                    let cand = dest_dir.join(numbered_rename_candidate(&safe_expected, idx));
                    if std::fs::symlink_metadata(&cand).is_err() {
                        allocated = Some(cand);
                        break;
                    }
                }
                final_dest = allocated.ok_or_else(|| {
                    AppError::conflict("fileExists", "Could not allocate a unique local filename.")
                })?;
            }
            ConflictPolicy::Overwrite => {}
        }
    }
    ensure_allowed_local_commander_path(&final_dest)?;

    // Tag MOTW on every staged file BEFORE atomic promotion into `dest_dir` (skips WSL ext4).
    for sf in &staged_files {
        write_motw_zone_identifier(sf);
    }

    if root_meta.is_file() {
        let sha = sha256_file(&staged_root)?;
        let overwrite = matches!(conflict, ConflictPolicy::Overwrite);
        finalize_download_file(&staged_root, &final_dest, overwrite)?;
        Ok((final_dest, total_bytes, Some(sha), 1))
    } else {
        if std::fs::symlink_metadata(&final_dest).is_ok() {
            return Err(AppError::conflict("fileExists", "Cannot overwrite an existing local directory or symlink via SCP."));
        }
        std::fs::rename(&staged_root, &final_dest)?;
        Ok((final_dest, total_bytes, None, file_count))
    }
}

fn audit_staged_tree(
    path: &Path,
    depth: usize,
    visited: &mut usize,
    staged_files: &mut Vec<PathBuf>,
) -> AppResult<u64> {
    if depth >= MAX_RECURSIVE_DEPTH {
        return Err(AppError::forbidden("scpQuarantineViolation", "SCP downloaded tree exceeds max depth (32)."));
    }
    *visited += 1;
    if *visited > MAX_RECURSIVE_ENTRIES {
        return Err(AppError::forbidden("scpQuarantineViolation", "SCP downloaded tree exceeds 10,000-entry safety cap."));
    }
    let meta = std::fs::symlink_metadata(path)?;
    if is_local_link_or_reparse(&meta) {
        return Err(AppError::forbidden(
            "scpQuarantineViolation",
            "SCP server attempted to stage a symlink or NTFS reparse point; download blocked.",
        ));
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| AppError::forbidden("scpQuarantineViolation", "SCP staged a non-UTF-8 filename."))?;
    validate_local_entry_name(name)?;
    if meta.is_file() {
        staged_files.push(path.to_path_buf());
        return Ok(meta.len());
    }
    if meta.is_dir() {
        let mut bytes = 0u64;
        for entry in std::fs::read_dir(path)? {
            bytes = bytes.saturating_add(audit_staged_tree(&entry?.path(), depth + 1, visited, staged_files)?);
        }
        return Ok(bytes);
    }
    Err(AppError::forbidden("scpQuarantineViolation", "SCP staged an unsupported filesystem entry."))
}

pub(crate) fn sha256_file(path: &Path) -> AppResult<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}
