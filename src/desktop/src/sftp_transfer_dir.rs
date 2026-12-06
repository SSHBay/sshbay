//! Recursive SFTP directory upload & download orchestration built on `sftp_transfer` (`FUT-03`).

use crate::commander_local::validate_local_entry_name;
use crate::commander_local_guard::{ensure_allowed_local_commander_path, is_local_link_or_reparse};
use crate::commander_remote::validate_remote_segment;
use crate::error::{AppError, AppResult};
use crate::sftp_client::SftpClient;
use crate::sftp_path::{ensure_safe_sftp_mutate, join_sftp_path, resolve_sftp_path};
use crate::sftp_stream::check_cancel;
use crate::sftp_transfer::{
    sftp_download_single_file, sftp_upload_single_file, TransferOutcome, TransferProgressTick,
    MAX_RECURSIVE_DEPTH, MAX_RECURSIVE_ENTRIES,
};
use crate::transfer_types::{BandwidthLimiter, CancelReason, TransferOptions};
use std::path::{Path, PathBuf};
use tokio::sync::oneshot;

struct LocalWalkPlan {
    dirs: Vec<String>,
    files: Vec<(PathBuf, String, String, u64)>,
    total_bytes: u64,
    symlinks_skipped: u64,
    non_regular_skipped: u64,
}

fn collect_local_dir_plan(root: &Path, remote_root: &str) -> AppResult<LocalWalkPlan> {
    let mut plan = LocalWalkPlan {
        dirs: vec![remote_root.to_string()],
        files: Vec::new(),
        total_bytes: 0,
        symlinks_skipped: 0,
        non_regular_skipped: 0,
    };
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), remote_root.to_string(), 0)];
    while let Some((cur_local, cur_remote, depth)) = stack.pop() {
        if depth >= MAX_RECURSIVE_DEPTH {
            return Err(AppError::bad_request("invalidPath", "Directory nesting exceeds maximum depth (32)."));
        }
        let rd = std::fs::read_dir(&cur_local)?;
        for entry in rd {
            let entry = entry?;
            let path = entry.path();
            ensure_allowed_local_commander_path(&path)?;
            let meta = std::fs::symlink_metadata(&path)?;
            if plan.dirs.len() + plan.files.len() + (plan.symlinks_skipped as usize) >= MAX_RECURSIVE_ENTRIES {
                return Err(AppError::bad_request("tooManyEntries", "Folder exceeds 10,000-entry recursive transfer cap."));
            }
            if is_local_link_or_reparse(&meta) {
                plan.symlinks_skipped += 1;
                continue;
            }
            let raw_name = entry
                .file_name()
                .to_str()
                .ok_or_else(|| AppError::bad_request("invalidPath", "Local filename is not valid UTF-8."))?
                .to_string();
            let safe_name = validate_remote_segment(&raw_name)?;
            let child_remote = join_sftp_path(&cur_remote, &safe_name);
            if meta.is_dir() {
                plan.dirs.push(child_remote.clone());
                stack.push((path, child_remote, depth + 1));
            } else if meta.is_file() {
                plan.total_bytes = plan.total_bytes.saturating_add(meta.len());
                plan.files.push((path, cur_remote.clone(), safe_name, meta.len()));
            } else {
                plan.non_regular_skipped += 1;
            }
        }
    }
    Ok(plan)
}

fn create_local_dir_safe(base_dir: &Path, target: &Path) -> AppResult<()> {
    let rel = target
        .strip_prefix(base_dir)
        .map_err(|_| AppError::forbidden("invalidPath", "Download directory escaped destination root."))?;
    let mut cur = base_dir.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if is_local_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(AppError::forbidden(
                    "symlinkBlocked",
                    "Refusing to download into a local symlink, junction, or non-directory.",
                ));
            }
        } else {
            std::fs::create_dir(&cur)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_sftp_upload<F>(
    mut client: SftpClient,
    src: &Path,
    remote_dir_raw: &str,
    override_name: Option<&str>,
    opts: &TransferOptions,
    limiter: &BandwidthLimiter,
    mut cancel_rx: oneshot::Receiver<CancelReason>,
    mut on_tick: F,
) -> AppResult<TransferOutcome>
where
    F: FnMut(TransferProgressTick),
{
    let (remote_dir, _) = resolve_sftp_path(&mut client.session, remote_dir_raw).await?;
    let meta = std::fs::symlink_metadata(src)
        .map_err(|e| AppError::not_found("notFound", format!("Local path not found: {e}")))?;
    if is_local_link_or_reparse(&meta) {
        return Err(AppError::forbidden("symlinkBlocked", "Refusing to upload symlinks or NTFS reparse points."));
    }
    if meta.is_file() {
        let name = match override_name {
            Some(n) => n.to_string(),
            None => src
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| AppError::bad_request("invalidPath", "Local path must name a regular file."))?
                .to_string(),
        };
        let total = meta.len();
        let (bytes, sha, dest_path) = sftp_upload_single_file(
            &mut client.session,
            src,
            &remote_dir,
            &name,
            opts,
            limiter,
            &mut cancel_rx,
            |b, status, partial_path| {
                on_tick(TransferProgressTick { bytes: b, total, status, files_completed: 0, files_total: 1, partial_path });
            },
        )
        .await?;
        client.verify_and_close().await?;
        let skipped = sha.is_empty();
        return Ok(TransferOutcome {
            bytes,
            total,
            sha256: (!skipped).then_some(sha),
            dest_path,
            files_completed: if skipped { 0 } else { 1 },
            files_total: 1,
            symlinks_skipped: 0,
            files_skipped: if skipped { 1 } else { 0 },
        });
    }
    if !meta.is_dir() {
        return Err(AppError::bad_request("notAFile", "Unsupported local filesystem object."));
    }
    let raw_folder = src
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| AppError::bad_request("invalidPath", "Local folder must have a valid UTF-8 name."))?;
    let folder_name = validate_remote_segment(raw_folder)?;
    let remote_root = join_sftp_path(&remote_dir, &folder_name);
    ensure_safe_sftp_mutate(&remote_root, None)?;
    let plan = collect_local_dir_plan(src, &remote_root)?;
    let files_total = plan.files.len() as u64;
    for d in &plan.dirs {
        check_cancel(&mut cancel_rx, "upload")?;
        if let Err(mk_err) = client.session.mkdir(d, 0o755).await {
            match client.session.lstat(d).await {
                Ok(st) if st.is_dir() && !st.is_symlink() => {}
                _ => return Err(mk_err),
            }
        }
    }
    let mut agg_bytes = 0u64;
    let mut files_done = 0u64;
    let mut files_skipped = plan.non_regular_skipped;
    for (local_file, parent_remote, name, _fsize) in plan.files {
        check_cancel(&mut cancel_rx, "upload")?;
        let base_bytes = agg_bytes;
        let (sent, sha, _) = sftp_upload_single_file(
            &mut client.session,
            &local_file,
            &parent_remote,
            &name,
            opts,
            limiter,
            &mut cancel_rx,
            |b, status, partial_path| {
                on_tick(TransferProgressTick {
                    bytes: base_bytes + b,
                    total: plan.total_bytes,
                    status,
                    files_completed: files_done,
                    files_total,
                    partial_path,
                });
            },
        )
        .await?;
        if sha.is_empty() {
            files_skipped += 1;
        } else {
            agg_bytes = base_bytes + sent;
            files_done += 1;
        }
    }
    client.verify_and_close().await?;
    Ok(TransferOutcome {
        bytes: agg_bytes,
        total: plan.total_bytes,
        sha256: None,
        dest_path: remote_root,
        files_completed: files_done,
        files_total,
        symlinks_skipped: plan.symlinks_skipped,
        files_skipped,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_sftp_download<F>(
    mut client: SftpClient,
    remote_raw: &str,
    local_dir: &Path,
    opts: &TransferOptions,
    limiter: &BandwidthLimiter,
    mut cancel_rx: oneshot::Receiver<CancelReason>,
    mut on_tick: F,
) -> AppResult<TransferOutcome>
where
    F: FnMut(TransferProgressTick),
{
    let (remote_path, _) = resolve_sftp_path(&mut client.session, remote_raw).await?;
    let attrs = client.session.lstat(&remote_path).await?;
    if !attrs.is_dir() {
        let (bytes, sha, final_local) = sftp_download_single_file(
            &mut client.session,
            &remote_path,
            local_dir,
            opts,
            limiter,
            &mut cancel_rx,
            |b, t, status, partial_path| {
                on_tick(TransferProgressTick { bytes: b, total: t, status, files_completed: 0, files_total: 1, partial_path });
            },
        )
        .await?;
        client.verify_and_close().await?;
        let skipped = sha.is_empty();
        return Ok(TransferOutcome {
            bytes,
            total: bytes,
            sha256: (!skipped).then_some(sha),
            dest_path: final_local.to_string_lossy().into_owned(),
            files_completed: if skipped { 0 } else { 1 },
            files_total: 1,
            symlinks_skipped: 0,
            files_skipped: if skipped { 1 } else { 0 },
        });
    }

    let folder_name = validate_local_entry_name(remote_path.rsplit('/').next().unwrap_or("folder"))?;
    let local_root = local_dir.join(&folder_name);
    ensure_allowed_local_commander_path(&local_root)?;
    let mut dirs = vec![local_root.clone()];
    let mut files: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut total_bytes = 0u64;
    let mut symlinks_skipped = 0u64;
    let mut non_regular_skipped = 0u64;
    let mut stack: Vec<(String, PathBuf, usize)> = vec![(remote_path.clone(), local_root.clone(), 0)];

    while let Some((cur_rem, cur_loc, depth)) = stack.pop() {
        check_cancel(&mut cancel_rx, "download")?;
        if depth >= MAX_RECURSIVE_DEPTH {
            return Err(AppError::bad_request("invalidPath", "Remote directory nesting exceeds maximum depth (32)."));
        }
        let (entries, truncated) = client.session.readdir_all(&cur_rem, MAX_RECURSIVE_ENTRIES).await?;
        if truncated {
            return Err(AppError::bad_request("tooManyEntries", "Remote folder exceeds 10,000-entry recursive transfer cap."));
        }
        for e in entries {
            if dirs.len() + files.len() + (symlinks_skipped as usize) >= MAX_RECURSIVE_ENTRIES {
                return Err(AppError::bad_request("tooManyEntries", "Remote folder exceeds 10,000-entry recursive transfer cap."));
            }
            let child_rem = join_sftp_path(&cur_rem, &e.filename);
            if e.attrs.is_symlink() {
                symlinks_skipped += 1;
                continue;
            }
            let safe_seg = validate_local_entry_name(&e.filename)?;
            let child_loc = cur_loc.join(&safe_seg);
            ensure_allowed_local_commander_path(&child_loc)?;
            if e.attrs.is_dir() {
                dirs.push(child_loc.clone());
                stack.push((child_rem, child_loc, depth + 1));
            } else if e.attrs.is_regular() {
                let sz = e.attrs.size.unwrap_or(0);
                total_bytes = total_bytes.saturating_add(sz);
                files.push((child_rem, cur_loc.clone(), sz));
            } else {
                non_regular_skipped += 1;
            }
        }
    }

    for d in &dirs {
        check_cancel(&mut cancel_rx, "download")?;
        create_local_dir_safe(local_dir, d)?;
    }
    let files_total = files.len() as u64;
    let mut agg_bytes = 0u64;
    let mut files_done = 0u64;
    let mut files_skipped = non_regular_skipped;
    for (rem_file, dst_dir, _fsize) in files {
        check_cancel(&mut cancel_rx, "download")?;
        let base_bytes = agg_bytes;
        let (got, sha, _) = sftp_download_single_file(
            &mut client.session,
            &rem_file,
            &dst_dir,
            opts,
            limiter,
            &mut cancel_rx,
            |b, _t, status, partial_path| {
                on_tick(TransferProgressTick {
                    bytes: base_bytes + b,
                    total: total_bytes,
                    status,
                    files_completed: files_done,
                    files_total,
                    partial_path,
                });
            },
        )
        .await?;
        if sha.is_empty() {
            files_skipped += 1;
        } else {
            agg_bytes = base_bytes + got;
            files_done += 1;
        }
    }
    client.verify_and_close().await?;
    Ok(TransferOutcome {
        bytes: agg_bytes,
        total: total_bytes,
        sha256: None,
        dest_path: local_root.to_string_lossy().into_owned(),
        files_completed: files_done,
        files_total,
        symlinks_skipped,
        files_skipped,
    })
}
