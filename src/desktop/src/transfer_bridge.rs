//! Client-mediated cross-host SFTP streaming bridge (`Server A -> SSHBay RAM -> Server B`, `WP-03B` / `ADR-010`).
//! Streams directly between two verified `SftpClient` sessions over a bounded `256 KiB` Tokio duplex
//! pipe (`ForwardAgent=no`, zero remote keys, zero local disk temp files, SHA-256 verification, atomic rename).

use crate::commander_remote::validate_remote_segment;
use crate::commander_transfer::{TransferInfo, TransferManager, TransferSlotGuard};
use crate::error::{AppError, AppResult};
use crate::sftp_client::{SftpClient, SftpSession};
use crate::sftp_path::{ensure_safe_sftp_mutate, join_sftp_path, normalize_sftp_input_path, resolve_sftp_path};
use crate::sftp_transfer::{
    resolve_remote_conflict, TransferOutcome, TransferProgressTick, MAX_RECURSIVE_DEPTH, MAX_RECURSIVE_ENTRIES,
};
use crate::sftp_wire::{SftpAttrs, SSH_FXF_CREAT, SSH_FXF_EXCL, SSH_FXF_READ, SSH_FXF_WRITE};
use crate::ssh_auth::SshAuthMode;
use crate::transfer_queue::FinishUpdate;
use crate::transfer_types::{
    compute_part_suffix, make_part_filename, BandwidthLimiter, CancelReason, ConflictPolicy, TransferOptions,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{oneshot, watch};
use uuid::Uuid;

const BRIDGE_PIPE_CAPACITY: usize = 256 * 1024;

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) { self.0.abort(); }
}

fn check_bridge_cancel(cancel_watch: &watch::Receiver<Option<CancelReason>>) -> AppResult<()> {
    match *cancel_watch.borrow() {
        Some(CancelReason::LockInterrupt) => Err(AppError::conflict(
            "sessionInterrupted",
            "Transfer interrupted because Windows locked or suspended.",
        )),
        Some(CancelReason::UserCancel) => Err(AppError::conflict("transferCancelled", "Cross-host transfer was cancelled.")),
        None => Ok(()),
    }
}

fn watch_from_oneshot(mut cancel_rx: oneshot::Receiver<CancelReason>) -> (watch::Receiver<Option<CancelReason>>, AbortOnDrop) {
    let initial = match cancel_rx.try_recv() {
        Ok(r) => Some(r),
        Err(oneshot::error::TryRecvError::Closed) => Some(CancelReason::UserCancel),
        Err(oneshot::error::TryRecvError::Empty) => None,
    };
    let (tx, rx) = watch::channel(initial);
    let relay = AbortOnDrop(tokio::spawn(async move {
        if initial.is_some() {
            return;
        }
        let reason = cancel_rx.await.unwrap_or(CancelReason::UserCancel);
        let _ = tx.send(Some(reason));
    }));
    (rx, relay)
}

fn spawn_cancel_forwarder(
    mut cancel_watch: watch::Receiver<Option<CancelReason>>,
    tx_a: oneshot::Sender<CancelReason>,
    tx_b: oneshot::Sender<CancelReason>,
) -> AbortOnDrop {
    AbortOnDrop(tokio::spawn(async move {
        let reason = loop {
            if let Some(r) = *cancel_watch.borrow() { break r; }
            if cancel_watch.changed().await.is_err() { return; }
        };
        let _ = tx_a.send(reason);
        let _ = tx_b.send(reason);
    }))
}

#[derive(Default)]
struct BridgeCounts {
    bytes_done: u64,
    total_bytes: u64,
    files_completed: u64,
    files_total: u64,
    symlinks_skipped: u64,
    files_skipped: u64,
}

#[allow(clippy::too_many_arguments)]
async fn bridge_single_file<W1, R1, W2, R2, F>(
    src: &mut SftpSession<W1, R1>,
    dst: &mut SftpSession<W2, R2>,
    src_path: &str,
    src_attrs: &SftpAttrs,
    dst_dir: &str,
    dst_name: &str,
    dst_home: Option<&str>,
    opts: &TransferOptions,
    limiter: &BandwidthLimiter,
    cancel_watch: &watch::Receiver<Option<CancelReason>>,
    counts: &mut BridgeCounts,
    on_tick: &mut F,
) -> AppResult<(String, Option<String>)>
where
    W1: AsyncWrite + Unpin,
    R1: AsyncRead + Unpin,
    W2: AsyncWrite + Unpin,
    R2: AsyncRead + Unpin,
    F: FnMut(TransferProgressTick),
{
    check_bridge_cancel(cancel_watch)?;
    let safe_name = validate_remote_segment(dst_name)?;
    let Some(final_dest) = resolve_remote_conflict(dst, dst_dir, &safe_name, opts.conflict_policy).await? else {
        counts.files_skipped += 1;
        return Ok((join_sftp_path(dst_dir, &safe_name), None));
    };
    ensure_safe_sftp_mutate(&final_dest, dst_home)?;

    let src_handle = src.open(src_path, SSH_FXF_READ, None).await?;
    let size = match src_attrs.size {
        Some(sz) => sz,
        None => match src.fstat(&src_handle).await.ok().and_then(|a| a.size) {
            Some(sz) => sz,
            None => {
                if !src.stream_dirty { let _ = src.close(&src_handle).await; }
                return Err(AppError::unavailable("transferIoFailed", "Source SFTP server did not report file size."));
            }
        },
    };
    let mtime = src_attrs.mtime.unwrap_or(0) as i64;
    let suffix = compute_part_suffix(src_path, size, mtime);
    let part_name = make_part_filename(final_dest.rsplit('/').next().unwrap_or(&safe_name), &suffix);
    let part_path = join_sftp_path(dst_dir, &part_name);
    ensure_safe_sftp_mutate(&part_path, dst_home)?;
    let _ = dst.remove(&part_path).await;

    let dst_handle = match dst.open(&part_path, SSH_FXF_CREAT | SSH_FXF_EXCL | SSH_FXF_WRITE, Some(0o600)).await {
        Ok(h) => h,
        Err(e) => { if !src.stream_dirty { let _ = src.close(&src_handle).await; } return Err(e); }
    };

    let base_bytes = counts.bytes_done;
    let total_bytes = counts.total_bytes.max(base_bytes + size);
    let (fc, ft) = (counts.files_completed, counts.files_total);
    let (pipe_w, pipe_r) = tokio::io::duplex(BRIDGE_PIPE_CAPACITY);
    let (tx_a, mut rx_a) = oneshot::channel();
    let (tx_b, mut rx_b) = oneshot::channel();
    let _fwd = spawn_cancel_forwarder(cancel_watch.clone(), tx_a, tx_b);

    let mut src_hasher = Sha256::new();
    let mut dst_hasher = Sha256::new();
    let unthrottled = BandwidthLimiter::new(0);
    let read_fut = async {
        let mut pw = pipe_w;
        let r = src.read_stream(&src_handle, 0, size, &mut pw, &mut src_hasher, limiter, &mut rx_a, |_| {}).await;
        let _ = pw.shutdown().await;
        drop(pw);
        r
    };
    let write_fut = async {
        let mut pr = pipe_r;
        let r = dst.write_stream(&dst_handle, 0, size, &mut pr, &mut dst_hasher, &unthrottled, &mut rx_b, |acked| {
            on_tick(TransferProgressTick {
                bytes: base_bytes + acked, total: total_bytes, status: "running",
                files_completed: fc, files_total: ft, partial_path: None,
            });
        }).await;
        drop(pr);
        r
    };
    let (read_res, write_res) = tokio::join!(read_fut, write_fut);
    drop(_fwd);

    if let Err(err) = write_res.and(read_res) {
        if !src.stream_dirty { let _ = src.close(&src_handle).await; }
        if !dst.stream_dirty {
            let _ = dst.close(&dst_handle).await;
            let _ = dst.remove(&part_path).await;
        }
        return Err(err);
    }

    on_tick(TransferProgressTick {
        bytes: base_bytes + size, total: total_bytes, status: "verifying",
        files_completed: fc, files_total: ft, partial_path: None,
    });
    let _ = dst.fsync(&dst_handle).await;
    let verified = dst.fstat(&dst_handle).await;
    let _ = src.close(&src_handle).await;
    let _ = dst.close(&dst_handle).await;

    let fstat_attrs = match verified {
        Ok(a) => a,
        Err(e) => { if !dst.stream_dirty { let _ = dst.remove(&part_path).await; } return Err(e); }
    };
    if fstat_attrs.size != Some(size) {
        let _ = dst.remove(&part_path).await;
        return Err(AppError::conflict("checksumMismatch", format!("Cross-host destination size mismatch (expected {size} bytes, got {:?}).", fstat_attrs.size)));
    }
    let src_digest = hex::encode(src_hasher.finalize());
    let dst_digest = hex::encode(dst_hasher.finalize());
    if src_digest != dst_digest {
        let _ = dst.remove(&part_path).await;
        return Err(AppError::conflict("checksumMismatch", "Cross-host stream SHA-256 verification failed."));
    }
    if opts.preserve_timestamps {
        if let Some(mt) = src_attrs.mtime {
            let _ = dst.setstat(&part_path, &SftpAttrs { atime: src_attrs.atime.or(Some(mt)), mtime: Some(mt), ..Default::default() }).await;
        }
    }
    let overwrite = opts.conflict_policy == ConflictPolicy::Overwrite;
    if let Err(e) = dst.rename_atomic(&part_path, &final_dest, overwrite).await {
        let _ = dst.remove(&part_path).await;
        return Err(e);
    }
    counts.bytes_done += size;
    counts.files_completed += 1;
    Ok((final_dest, Some(dst_digest)))
}

struct BridgeDirPlan {
    dirs: Vec<String>,
    files: Vec<(String, String, SftpAttrs)>,
    total_bytes: u64,
    symlinks_skipped: u64,
    non_regular_skipped: u64,
}

async fn plan_remote_tree<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    src: &mut SftpSession<W, R>,
    root_path: &str,
    cancel_watch: &watch::Receiver<Option<CancelReason>>,
) -> AppResult<BridgeDirPlan> {
    let mut plan = BridgeDirPlan { dirs: Vec::new(), files: Vec::new(), total_bytes: 0, symlinks_skipped: 0, non_regular_skipped: 0 };
    let mut stack: Vec<(String, String, usize)> = vec![(root_path.to_string(), String::new(), 0)];
    let mut visited = 0usize;
    while let Some((cur_path, rel, depth)) = stack.pop() {
        check_bridge_cancel(cancel_watch)?;
        if depth >= MAX_RECURSIVE_DEPTH {
            return Err(AppError::bad_request("directoryTooDeep", format!("Remote directory exceeds maximum depth ({MAX_RECURSIVE_DEPTH}).")));
        }
        let (entries, truncated) = src.readdir_all(&cur_path, MAX_RECURSIVE_ENTRIES).await?;
        if truncated {
            return Err(AppError::bad_request("tooManyEntries", format!("Remote directory exceeds entry cap ({MAX_RECURSIVE_ENTRIES}).")));
        }
        for entry in entries {
            visited += 1;
            if visited > MAX_RECURSIVE_ENTRIES {
                return Err(AppError::bad_request("tooManyEntries", format!("Remote directory exceeds entry cap ({MAX_RECURSIVE_ENTRIES}).")));
            }
            let safe_seg = validate_remote_segment(&entry.filename)?;
            let child_src = join_sftp_path(&cur_path, &safe_seg);
            let child_rel = if rel.is_empty() { safe_seg } else { format!("{rel}/{safe_seg}") };
            if entry.attrs.is_symlink() {
                plan.symlinks_skipped += 1;
            } else if entry.attrs.is_dir() {
                plan.dirs.push(child_rel.clone());
                stack.push((child_src, child_rel, depth + 1));
            } else if entry.attrs.is_regular() {
                plan.total_bytes = plan.total_bytes.saturating_add(entry.attrs.size.unwrap_or(0));
                plan.files.push((child_src, child_rel, entry.attrs));
            } else {
                plan.non_regular_skipped += 1;
            }
        }
    }
    plan.dirs.sort();
    Ok(plan)
}

async fn ensure_remote_dir<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(dst: &mut SftpSession<W, R>, path: &str) -> AppResult<()> {
    match dst.lstat(path).await {
        Ok(a) if a.is_dir() && !a.is_symlink() => Ok(()),
        Ok(_) => Err(AppError::conflict("fileExists", format!("Cannot create directory '{path}': a non-directory entry already exists."))),
        Err(e) if e.code == "notFound" => { dst.mkdir(path, 0o755).await?; Ok(()) }
        Err(e) => Err(e),
    }
}

/// Core generic cross-host bridge engine (directly testable with two in-memory mock SFTP v3 sessions).
#[allow(clippy::too_many_arguments)]
pub async fn run_sftp_bridge_sessions<W1, R1, W2, R2, F>(
    src: &mut SftpSession<W1, R1>,
    dst: &mut SftpSession<W2, R2>,
    source_path: &str,
    dest_dir: &str,
    opts: &TransferOptions,
    limiter: &BandwidthLimiter,
    cancel_rx: oneshot::Receiver<CancelReason>,
    mut on_tick: F,
) -> AppResult<TransferOutcome>
where
    W1: AsyncWrite + Unpin,
    R1: AsyncRead + Unpin,
    W2: AsyncWrite + Unpin,
    R2: AsyncRead + Unpin,
    F: FnMut(TransferProgressTick),
{
    let (cancel_watch, _relay) = watch_from_oneshot(cancel_rx);
    check_bridge_cancel(&cancel_watch)?;

    let (resolved_src, _) = resolve_sftp_path(src, source_path).await?;
    let (raw_dst_dir, _) = resolve_sftp_path(dst, dest_dir).await?;
    let dst_home = dst.realpath(".").await.ok().and_then(|h| normalize_sftp_input_path(&h).ok());
    let resolved_dst_dir = normalize_sftp_input_path(&dst.realpath(&raw_dst_dir).await?)?;
    let dst_dir_attrs = dst.lstat(&resolved_dst_dir).await?;
    if !dst_dir_attrs.is_dir() || dst_dir_attrs.is_symlink() {
        return Err(AppError::bad_request("notADirectory", "Destination remote path is not a directory."));
    }

    let src_attrs = src.lstat(&resolved_src).await?;
    if src_attrs.is_symlink() {
        return Err(AppError::forbidden("symlinkBlocked", "Refusing to bridge a top-level symlink across hosts."));
    }
    if !src_attrs.is_dir() && !src_attrs.is_regular() {
        return Err(AppError::bad_request("notAFile", "Refusing to bridge a special file (FIFO, socket, or device)."));
    }
    let root_name = validate_remote_segment(resolved_src.rsplit('/').next().unwrap_or(""))?;

    if !src_attrs.is_dir() {
        let mut counts = BridgeCounts { total_bytes: src_attrs.size.unwrap_or(0), files_total: 1, ..Default::default() };
        let (final_dest, sha256) = bridge_single_file(
            src, dst, &resolved_src, &src_attrs, &resolved_dst_dir, &root_name, dst_home.as_deref(),
            opts, limiter, &cancel_watch, &mut counts, &mut on_tick,
        ).await?;
        return Ok(TransferOutcome {
            bytes: counts.bytes_done, total: counts.total_bytes, sha256, dest_path: final_dest,
            files_completed: counts.files_completed, files_total: counts.files_total,
            symlinks_skipped: counts.symlinks_skipped, files_skipped: counts.files_skipped,
        });
    }

    let plan = plan_remote_tree(src, &resolved_src, &cancel_watch).await?;
    let root_dst = join_sftp_path(&resolved_dst_dir, &root_name);
    ensure_safe_sftp_mutate(&root_dst, dst_home.as_deref())?;
    ensure_remote_dir(dst, &root_dst).await?;
    for rel_dir in &plan.dirs {
        check_bridge_cancel(&cancel_watch)?;
        let sub = join_sftp_path(&root_dst, rel_dir);
        ensure_safe_sftp_mutate(&sub, dst_home.as_deref())?;
        ensure_remote_dir(dst, &sub).await?;
    }

    let mut counts = BridgeCounts {
        total_bytes: plan.total_bytes,
        files_total: plan.files.len() as u64,
        symlinks_skipped: plan.symlinks_skipped,
        files_skipped: plan.non_regular_skipped,
        ..Default::default()
    };
    for (file_src, rel_file, f_attrs) in &plan.files {
        let (parent_dir, fname) = match rel_file.rsplit_once('/') {
            Some((p, n)) => (join_sftp_path(&root_dst, p), n),
            None => (root_dst.clone(), rel_file.as_str()),
        };
        bridge_single_file(
            src, dst, file_src, f_attrs, &parent_dir, fname, dst_home.as_deref(),
            opts, limiter, &cancel_watch, &mut counts, &mut on_tick,
        ).await?;
    }
    Ok(TransferOutcome {
        bytes: counts.bytes_done, total: counts.total_bytes, sha256: None, dest_path: root_dst,
        files_completed: counts.files_completed, files_total: counts.files_total,
        symlinks_skipped: counts.symlinks_skipped, files_skipped: counts.files_skipped,
    })
}

fn check_bridge_auth_mode(mode: SshAuthMode, server_label: &str) -> AppResult<()> {
    if matches!(mode, SshAuthMode::Password | SshAuthMode::KeyboardInteractive) {
        return Err(AppError::forbidden(
            "passwordInteractiveRequired",
            format!("Cross-host SFTP bridge requires key or ssh-agent authentication on '{server_label}'. Authorize an SSH key first."),
        ));
    }
    Ok(())
}

impl TransferManager {
    /// Detached-worker wrapper so an HTTP disconnect over Web Access does not kill the bridge mid-write.
    pub async fn bridge_remote_detached(
        self: &Arc<Self>,
        source_server_id: String,
        source_path: String,
        dest_server_id: String,
        dest_dir: String,
        opts: TransferOptions,
    ) -> AppResult<TransferInfo> {
        let mgr = self.clone();
        tokio::spawn(async move {
            mgr.bridge_remote_with_opts(&source_server_id, &source_path, &dest_server_id, &dest_dir, opts).await
        })
        .await
        .map_err(|e| AppError::internal(format!("Bridge worker task panicked: {e}")))?
    }

    pub async fn bridge_remote_with_opts(
        &self,
        source_server_id: &str,
        source_path: &str,
        dest_server_id: &str,
        dest_dir: &str,
        opts: TransferOptions,
    ) -> AppResult<TransferInfo> {
        if source_server_id == dest_server_id {
            return Err(AppError::bad_request("sameServer", "Source and destination are the same server; use same-host copy or move instead."));
        }
        self.precheck_server_access(source_server_id, false)?;
        self.precheck_server_access(dest_server_id, true)?;
        let src_profile = self.store.get_server(source_server_id)?;
        let dst_profile = self.store.get_server(dest_server_id)?;
        let norm_src = normalize_sftp_input_path(source_path)?;
        let norm_dst_dir = normalize_sftp_input_path(dest_dir)?;
        let base_name = validate_remote_segment(norm_src.rsplit('/').next().unwrap_or(""))?;
        let preview_dst = join_sftp_path(&norm_dst_dir, &base_name);
        ensure_safe_sftp_mutate(&preview_dst, None)?;

        let transfer_id = Uuid::new_v4().to_string();
        let info = TransferInfo::new_queued(
            transfer_id.clone(), dest_server_id, "bridge",
            format!("{}:{}", src_profile.alias, norm_src),
            format!("{}:{}", dst_profile.alias, preview_dst),
            0, "sftpBridge",
        );
        let cancel_rx = self.queue.enqueue_with_secondary(info.clone(), None, Some(source_server_id.to_string()))?;
        let start_epoch = self.current_epoch();
        let mut guard = TransferSlotGuard::new(self.queue.clone(), transfer_id.clone(), None);

        if let Err(e) = self.queue.acquire_slot(&transfer_id, dest_server_id).await {
            let st = if e.code == "sessionInterrupted" { "interrupted" } else { "cancelled" };
            let _ = self.queue.finish(&transfer_id, st, FinishUpdate { error_code: Some(e.code.clone()), error: Some(e.message.clone()), ..Default::default() });
            guard.disarm();
            return Err(e);
        }
        if let Err(e) = self.verify_still_permitted(source_server_id, start_epoch, false)
            .and_then(|()| self.verify_still_permitted(dest_server_id, start_epoch, true))
        {
            let _ = self.queue.finish(&transfer_id, "interrupted", FinishUpdate { error_code: Some(e.code.clone()), error: Some(e.message.clone()), ..Default::default() });
            guard.disarm();
            return Err(e);
        }

        let res = async {
            let (cancel_watch, _relay) = watch_from_oneshot(cancel_rx);
            check_bridge_cancel(&cancel_watch)?;
            let (src_b, src_hk, src_lease, src_auth) = self.resolve_verified(source_server_id, false).await?;
            check_bridge_auth_mode(src_auth, &src_profile.display_name)?;
            let (dst_b, dst_hk, dst_lease, dst_auth) = self.resolve_verified(dest_server_id, true).await?;
            check_bridge_auth_mode(dst_auth, &dst_profile.display_name)?;

            let mut cw = cancel_watch.clone();
            let mut src_client = tokio::select! {
                _ = cw.changed() => return Err(check_bridge_cancel(&cancel_watch).unwrap_err()),
                c = SftpClient::connect(&self.data_dir, &src_b, &src_hk, src_lease, src_auth) => c?,
            };
            let mut dst_client = tokio::select! {
                _ = cw.changed() => { let _ = src_client.verify_and_close().await; return Err(check_bridge_cancel(&cancel_watch).unwrap_err()); }
                c = SftpClient::connect(&self.data_dir, &dst_b, &dst_hk, dst_lease, dst_auth) => match c {
                    Ok(cli) => cli,
                    Err(e) => { let _ = src_client.verify_and_close().await; return Err(e); }
                },
            };
            let (fwd_tx, fwd_rx) = oneshot::channel();
            let _f = AbortOnDrop(tokio::spawn(async move {
                let mut w = cancel_watch;
                let r = loop {
                    if let Some(reason) = *w.borrow() { break reason; }
                    if w.changed().await.is_err() { return; }
                };
                let _ = fwd_tx.send(r);
            }));
            let outcome = run_sftp_bridge_sessions(
                &mut src_client.session, &mut dst_client.session, &norm_src, &norm_dst_dir, &opts, &self.queue.limiter, fwd_rx,
                |tick| self.queue.update_progress(&transfer_id, tick.bytes, tick.total, tick.status, Some(tick.files_completed), Some(tick.files_total), None),
            ).await;
            let src_close = src_client.verify_and_close().await;
            let dst_close = dst_client.verify_and_close().await;
            let mut out = outcome?;
            src_close?;
            dst_close?;
            out.dest_path = format!("{}:{}", dst_profile.alias, out.dest_path);
            Ok(out)
        }.await;

        guard.disarm();
        match res {
            Ok(out) => Ok(self.queue.finish(&transfer_id, "completed", FinishUpdate {
                bytes: Some(out.bytes), total: Some(out.total), sha256: out.sha256, dest_override: Some(out.dest_path),
                files_completed: Some(out.files_completed), files_total: Some(out.files_total),
                symlinks_skipped: Some(out.symlinks_skipped), files_skipped: Some(out.files_skipped), ..Default::default()
            }).unwrap_or(info)),
            Err(e) => {
                let st = if e.code == "transferCancelled" { "cancelled" } else if e.code == "sessionInterrupted" { "interrupted" } else { "failed" };
                let _ = self.queue.finish(&transfer_id, st, FinishUpdate { error_code: Some(e.code.clone()), error: Some(e.message.clone()), ..Default::default() });
                Err(e)
            }
        }
    }
}
