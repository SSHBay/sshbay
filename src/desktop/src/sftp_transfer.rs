//! SFTP single-file and recursive-directory transfer engine with `.sshbay-part.<8hex>` resume,
//! conflict resolution (`Ask`/`Overwrite`/`Skip`/`Rename`), atomic finalization, and Windows
//! Mark-of-the-Web (`Zone.Identifier`) tagging (`FUT-03` / `ADR-010`).

use crate::commander_local::validate_local_entry_name;
use crate::commander_local_guard::{ensure_allowed_local_commander_path, is_local_link_or_reparse, is_wsl_unc_path};
use crate::commander_remote::validate_remote_segment;
use crate::commander_stream::finalize_download_file;
use crate::error::{AppError, AppResult};
use crate::sftp_client::SftpSession;
use crate::sftp_path::{ensure_safe_sftp_mutate, join_sftp_path};
pub use crate::sftp_transfer_dir::{run_sftp_download, run_sftp_upload};
use crate::sftp_wire::{SftpAttrs, SSH_FXF_CREAT, SSH_FXF_EXCL, SSH_FXF_READ, SSH_FXF_WRITE};
use crate::transfer_types::{
    compute_part_suffix, make_part_filename, numbered_rename_candidate, BandwidthLimiter,
    CancelReason, ConflictPolicy, TransferOptions,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite};
use tokio::sync::oneshot;

pub const MAX_RECURSIVE_DEPTH: usize = 32;
pub const MAX_RECURSIVE_ENTRIES: usize = 10_000;
const RESUME_VERIFY_TAIL_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone)]
pub struct TransferProgressTick {
    pub bytes: u64,
    pub total: u64,
    pub status: &'static str,
    pub files_completed: u64,
    pub files_total: u64,
    pub partial_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TransferOutcome {
    pub bytes: u64,
    pub total: u64,
    pub sha256: Option<String>,
    pub dest_path: String,
    pub files_completed: u64,
    pub files_total: u64,
    pub symlinks_skipped: u64,
    pub files_skipped: u64,
}

pub fn write_motw_zone_identifier(target_path: &Path) {
    #[cfg(windows)]
    {
        // Never create stray `:Zone.Identifier` sibling files on WSL2 ext4 mounts,
        // but still tag Windows NTFS targets accessed via `\\wsl.localhost\<distro>\mnt\<drive>`.
        let effective = if is_wsl_unc_path(target_path) {
            let Some(projected) = crate::commander_local_guard::project_wsl_mnt_to_windows(target_path) else {
                return;
            };
            projected
        } else {
            target_path.to_path_buf()
        };
        let mut ads = effective.as_os_str().to_os_string();
        ads.push(":Zone.Identifier");
        let _ = std::fs::write(PathBuf::from(ads), "[ZoneTransfer]\r\nZoneId=3\r\n");
    }
    #[cfg(not(windows))]
    {
        let _ = target_path;
    }
}

fn file_mtime_secs(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn hash_local_prefix(file: &mut tokio::fs::File, limit: u64, hasher: &mut Sha256) -> AppResult<()> {
    file.seek(std::io::SeekFrom::Start(0)).await?;
    let mut rem = limit;
    let mut buf = vec![0u8; 32 * 1024];
    while rem > 0 {
        let want = rem.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(AppError::conflict(
                "fileChangedDuringTransfer",
                "Local file shrank before resume verification completed.",
            ));
        }
        hasher.update(&buf[..n]);
        rem -= n as u64;
    }
    Ok(())
}

async fn hash_local_range(file: &mut tokio::fs::File, start: u64, len: u64) -> AppResult<[u8; 32]> {
    file.seek(std::io::SeekFrom::Start(start)).await?;
    let mut rem = len;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 32 * 1024];
    while rem > 0 {
        let want = rem.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(AppError::conflict("fileChangedDuringTransfer", "Local file shrank during resume check."));
        }
        hasher.update(&buf[..n]);
        rem -= n as u64;
    }
    Ok(hasher.finalize().into())
}

pub(crate) async fn resolve_remote_conflict<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    session: &mut SftpSession<W, R>,
    dest_dir: &str,
    name: &str,
    policy: ConflictPolicy,
) -> AppResult<Option<String>> {
    let base_dest = join_sftp_path(dest_dir, name);
    let attrs = match session.lstat(&base_dest).await {
        Ok(a) => a,
        Err(e) if e.code == "notFound" => return Ok(Some(base_dest)),
        Err(e) => return Err(e),
    };
    if attrs.is_dir() && !attrs.is_symlink() {
        return Err(AppError::conflict("fileExists", "Cannot overwrite an existing remote directory."));
    }
    match policy {
        ConflictPolicy::Ask => Err(AppError::conflict("fileExists", "Remote destination file already exists.")),
        ConflictPolicy::Overwrite => Ok(Some(base_dest)),
        ConflictPolicy::Skip => Ok(None),
        ConflictPolicy::Rename => {
            for idx in 1..=999u32 {
                let cand = join_sftp_path(dest_dir, &numbered_rename_candidate(name, idx));
                match session.lstat(&cand).await {
                    Ok(_) => continue,
                    Err(e) if e.code == "notFound" => return Ok(Some(cand)),
                    Err(e) => return Err(e),
                }
            }
            Err(AppError::conflict("fileExists", "Could not allocate a unique remote filename."))
        }
    }
}

fn resolve_local_conflict(dest_dir: &Path, name: &str, policy: ConflictPolicy) -> AppResult<Option<PathBuf>> {
    let base_dest = dest_dir.join(name);
    let Ok(meta) = std::fs::symlink_metadata(&base_dest) else {
        return Ok(Some(base_dest));
    };
    if meta.is_dir() && !is_local_link_or_reparse(&meta) {
        return Err(AppError::conflict("fileExists", "Cannot overwrite an existing local directory."));
    }
    match policy {
        ConflictPolicy::Ask => Err(AppError::conflict("fileExists", "Local destination file already exists.")),
        ConflictPolicy::Overwrite => Ok(Some(base_dest)),
        ConflictPolicy::Skip => Ok(None),
        ConflictPolicy::Rename => {
            for idx in 1..=999u32 {
                let cand = dest_dir.join(numbered_rename_candidate(name, idx));
                if std::fs::symlink_metadata(&cand).is_err() {
                    return Ok(Some(cand));
                }
            }
            Err(AppError::conflict("fileExists", "Could not allocate a unique local filename."))
        }
    }
}

/// Uploads a single local regular file over an open `SftpSession` with `.sshbay-part.<8hex>` staging and verified resume.
#[allow(clippy::too_many_arguments)]
pub async fn sftp_upload_single_file<W, R, F>(
    session: &mut SftpSession<W, R>,
    src: &Path,
    dest_dir: &str,
    file_name: &str,
    opts: &TransferOptions,
    limiter: &BandwidthLimiter,
    cancel_rx: &mut oneshot::Receiver<CancelReason>,
    mut on_tick: F,
) -> AppResult<(u64, String, String)>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    F: FnMut(u64, &'static str, Option<String>),
{
    let meta = std::fs::symlink_metadata(src)
        .map_err(|e| AppError::not_found("notFound", format!("Local file not found: {e}")))?;
    if is_local_link_or_reparse(&meta) {
        return Err(AppError::forbidden("symlinkBlocked", "Refusing to upload symlinks or NTFS reparse points."));
    }
    if !meta.is_file() {
        return Err(AppError::bad_request("notAFile", "Only regular files can be uploaded here."));
    }
    let total = meta.len();
    let mtime = file_mtime_secs(&meta);
    let safe_name = validate_remote_segment(file_name)?;
    let Some(final_remote) = resolve_remote_conflict(session, dest_dir, &safe_name, opts.conflict_policy).await? else {
        return Ok((0, String::new(), join_sftp_path(dest_dir, &safe_name)));
    };
    ensure_safe_sftp_mutate(&final_remote, None)?;

    let suffix = compute_part_suffix(&src.to_string_lossy(), total, mtime);
    let part_remote = join_sftp_path(dest_dir, &make_part_filename(&safe_name, &suffix));
    let mut file = tokio::fs::File::open(src).await?;
    let mut start_offset = 0u64;

    if let Ok(pst) = session.lstat(&part_remote).await {
        if pst.is_symlink() || pst.is_dir() {
            return Err(AppError::forbidden("symlinkBlocked", "Refusing to write through a remote symlink or directory at partial path."));
        }
        if opts.resume && pst.is_regular() {
            let sz = pst.size.unwrap_or(0);
            if sz > 0 && sz <= total {
                // Verify the trailing pipeline window (`<= 512 KiB`) matches local bytes to defeat sparse holes.
                let tail_start = sz.saturating_sub(RESUME_VERIFY_TAIL_BYTES);
                let tail_len = sz - tail_start;
                if let Ok(rh) = session.open(&part_remote, SSH_FXF_READ, None).await {
                    let remote_hash = session.read_range_sha256(&rh, tail_start, tail_len).await.ok().flatten();
                    let _ = session.close(&rh).await;
                    if let Some(rh_bytes) = remote_hash {
                        if hash_local_range(&mut file, tail_start, tail_len).await.ok().as_ref() == Some(&rh_bytes) {
                            start_offset = sz;
                        }
                    }
                }
            }
        }
        if start_offset == 0 {
            session.remove(&part_remote).await?;
        }
    }

    let mut hasher = Sha256::new();
    if start_offset > 0 {
        hash_local_prefix(&mut file, start_offset, &mut hasher).await?;
    } else {
        file.seek(std::io::SeekFrom::Start(0)).await?;
    }

    let open_flags = if start_offset > 0 {
        SSH_FXF_WRITE
    } else {
        SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL
    };
    let handle = session.open(&part_remote, open_flags, Some(0o600)).await?;
    on_tick(start_offset, "running", Some(part_remote.clone()));

    let write_res = session
        .write_stream(&handle, start_offset, total, &mut file, &mut hasher, limiter, cancel_rx, |b| {
            on_tick(b, "running", Some(part_remote.clone()));
        })
        .await;

    match write_res {
        Ok(sent) => {
            on_tick(sent, "verifying", Some(part_remote.clone()));
            let _ = session.fsync(&handle).await;
            let fst = session.fstat(&handle).await?;
            let _ = session.close(&handle).await;
            if fst.size.unwrap_or(0) != total {
                return Err(AppError::unavailable(
                    "uploadFailed",
                    format!("Remote file size mismatch ({} != {total}).", fst.size.unwrap_or(0)),
                ));
            }
            if opts.preserve_timestamps && mtime > 0 {
                let ts = mtime.clamp(0, u32::MAX as i64) as u32;
                let _ = session
                    .setstat(&part_remote, &SftpAttrs { atime: Some(ts), mtime: Some(ts), ..Default::default() })
                    .await;
            }
            let overwrite = matches!(opts.conflict_policy, ConflictPolicy::Overwrite);
            session.rename_atomic(&part_remote, &final_remote, overwrite).await?;
            Ok((sent, hex::encode(hasher.finalize()), final_remote))
        }
        Err(e) => {
            if !session.stream_dirty {
                let _ = session.close(&handle).await;
                if e.code == "transferCancelled" {
                    let _ = session.remove(&part_remote).await;
                }
            }
            Err(e)
        }
    }
}

/// Downloads a single remote regular file over an open `SftpSession` with `.sshbay-part.<8hex>` resume.
#[allow(clippy::too_many_arguments)]
pub async fn sftp_download_single_file<W, R, F>(
    session: &mut SftpSession<W, R>,
    remote_path: &str,
    local_dir: &Path,
    opts: &TransferOptions,
    limiter: &BandwidthLimiter,
    cancel_rx: &mut oneshot::Receiver<CancelReason>,
    mut on_tick: F,
) -> AppResult<(u64, String, PathBuf)>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    F: FnMut(u64, u64, &'static str, Option<String>),
{
    let attrs = session.stat(remote_path).await?;
    if !attrs.is_regular() {
        return Err(AppError::bad_request("notAFile", "Remote path is not a regular file."));
    }
    let total = attrs.size.unwrap_or(0);
    let mtime = attrs.mtime.unwrap_or(0) as i64;
    let raw_name = remote_path.rsplit('/').next().unwrap_or("download.bin");
    let safe_name = validate_local_entry_name(raw_name)?;
    let Some(final_local) = resolve_local_conflict(local_dir, &safe_name, opts.conflict_policy)? else {
        return Ok((0, String::new(), local_dir.join(&safe_name)));
    };
    ensure_allowed_local_commander_path(&final_local)?;

    let suffix = compute_part_suffix(remote_path, total, mtime);
    let part_local = local_dir.join(make_part_filename(&safe_name, &suffix));
    let mut start_offset = 0u64;
    let mut hasher = Sha256::new();

    if let Ok(pm) = std::fs::symlink_metadata(&part_local) {
        if is_local_link_or_reparse(&pm) || pm.is_dir() {
            return Err(AppError::forbidden("symlinkBlocked", "Refusing to write through a local symlink or directory at partial path."));
        }
        if opts.resume && pm.is_file() && pm.len() > 0 && pm.len() <= total {
            start_offset = pm.len();
            let mut existing = tokio::fs::File::open(&part_local).await?;
            hash_local_prefix(&mut existing, start_offset, &mut hasher).await?;
        } else {
            std::fs::remove_file(&part_local)?;
        }
    }

    let mut out_file = if start_offset > 0 {
        let mut f = tokio::fs::OpenOptions::new().write(true).open(&part_local).await?;
        f.seek(std::io::SeekFrom::Start(start_offset)).await?;
        f
    } else {
        tokio::fs::OpenOptions::new().write(true).create_new(true).open(&part_local).await?
    };

    let handle = session.open(remote_path, SSH_FXF_READ, None).await?;
    let part_str = part_local.to_string_lossy().into_owned();
    on_tick(start_offset, total, "running", Some(part_str.clone()));

    let read_res = session
        .read_stream(&handle, start_offset, total, &mut out_file, &mut hasher, limiter, cancel_rx, |b| {
            on_tick(b, total, "running", Some(part_str.clone()));
        })
        .await;
    if !session.stream_dirty {
        let _ = session.close(&handle).await;
    }
    drop(out_file);

    match read_res {
        Ok(got) => {
            on_tick(got, total, "verifying", Some(part_str));
            if got != total {
                return Err(AppError::unavailable(
                    "downloadFailed",
                    format!("Downloaded size mismatch ({got} != {total})."),
                ));
            }
            if opts.preserve_timestamps && mtime > 0 {
                if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&part_local) {
                    let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(mtime as u64));
                }
            }
            // Write Mark-of-the-Web BEFORE atomic rename so no untagged window exists.
            write_motw_zone_identifier(&part_local);
            let overwrite = matches!(opts.conflict_policy, ConflictPolicy::Overwrite);
            finalize_download_file(&part_local, &final_local, overwrite)?;
            Ok((got, hex::encode(hasher.finalize()), final_local))
        }
        Err(e) => {
            if e.code == "transferCancelled" {
                let _ = std::fs::remove_file(&part_local);
            }
            Err(e)
        }
    }
}
