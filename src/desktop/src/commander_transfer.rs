//! Unified SFTP/SCP file transfer manager (`FUT-03` / `ADR-010`).
//! Routes Commander uploads/downloads, Terminal drag-and-drop, and queued background transfers
//! through `TransferQueueState`, `SftpClient` (`ssh.exe -s sftp`), and `ScpProvider` (`scp.exe`).

use crate::commander_local::validate_local_entry_name;
use crate::commander_local_guard::{ensure_allowed_local_commander_path, is_local_link_or_reparse};
use crate::commander_remote::validate_remote_segment;
pub use crate::commander_types::TransferInfo;
use crate::commander_types::{validate_local_transfer_path, verified_fresh_transfer_binding};
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::scp_provider::{run_scp_download, run_scp_upload};
use crate::sftp_client::SftpClient;
use crate::sftp_path::{ensure_safe_sftp_mutate, join_sftp_path, normalize_sftp_input_path};
use crate::sftp_transfer::{run_sftp_download, run_sftp_upload};
use crate::ssh::{acquire_pinned_known_hosts, run_ssh, PinnedKnownHostsLease, SshAliasBinding};
use crate::ssh_auth::{get_server_auth_mode, get_server_transfer_protocol, SshAuthMode};
use crate::storage::Store;
use crate::transfer_queue::{FinishUpdate, TransferQueueState, TransferRetrySpec};
use crate::transfer_types::{
    CancelReason, ConflictPolicy, TransferOptions, TransferProtocol, TransferSettings,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

/// RAII guard guaranteeing queue slot release and staged temp-file cleanup even on dropped/panicked futures.
pub(crate) struct TransferSlotGuard {
    queue: Arc<TransferQueueState>,
    transfer_id: String,
    stage_file: Option<PathBuf>,
    armed: bool,
}

impl TransferSlotGuard {
    pub(crate) fn new(queue: Arc<TransferQueueState>, transfer_id: String, stage_file: Option<PathBuf>) -> Self {
        Self { queue, transfer_id, stage_file, armed: true }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
        if let Some(f) = self.stage_file.take() {
            let _ = std::fs::remove_file(f);
        }
    }
}

impl Drop for TransferSlotGuard {
    fn drop(&mut self) {
        if let Some(f) = self.stage_file.take() {
            let _ = std::fs::remove_file(f);
        }
        if self.armed {
            self.queue.abort_abandoned(&self.transfer_id);
        }
    }
}

pub struct TransferManager {
    pub(crate) data_dir: PathBuf,
    pub(crate) store: Arc<Store>,
    observations: Arc<ObservationManager>,
    pub queue: Arc<TransferQueueState>,
    teardown_epoch: Mutex<Arc<AtomicU64>>,
}

fn cleanup_stale_stage_dirs(data_dir: &Path) {
    let dir = data_dir.join("upload-stage");
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(p);
            } else if p.is_file() {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

impl TransferManager {
    pub fn new(
        data_dir: PathBuf,
        store: Arc<Store>,
        observations: Arc<ObservationManager>,
        events_tx: broadcast::Sender<(String, Value)>,
    ) -> Self {
        cleanup_stale_stage_dirs(&data_dir);
        let queue = Arc::new(TransferQueueState::new(store.clone(), events_tx));
        Self {
            data_dir,
            store,
            observations,
            queue,
            teardown_epoch: Mutex::new(Arc::new(AtomicU64::new(0))),
        }
    }

    pub fn set_teardown_epoch(&self, epoch: Arc<AtomicU64>) {
        *self.teardown_epoch.lock().unwrap_or_else(|e| e.into_inner()) = epoch;
    }

    pub(crate) fn current_epoch(&self) -> u64 {
        self.teardown_epoch.lock().unwrap_or_else(|e| e.into_inner()).load(Ordering::SeqCst)
    }

    pub fn list(&self) -> Vec<TransferInfo> { self.queue.list() }
    pub fn active_or_queued_count(&self) -> usize { self.queue.active_or_queued_count() }
    pub fn is_close_confirmed(&self) -> bool { self.queue.is_close_confirmed() }
    pub fn confirm_close(&self) { self.queue.confirm_close(); }
    pub fn get_settings(&self) -> TransferSettings { self.queue.get_settings() }
    pub fn set_settings(&self, next: TransferSettings) -> AppResult<TransferSettings> { self.queue.update_settings(next) }
    pub fn clear_finished(&self) -> usize { self.queue.clear_finished() }
    pub fn cancel(&self, transfer_id: &str) -> bool { self.queue.cancel(transfer_id) }
    pub fn cancel_for_server(&self, server_id: &str) { self.queue.cancel_for_server(server_id); }
    pub fn cancel_all(&self) { self.queue.cancel_all(); }
    pub fn interrupt_all_for_lock(&self) { self.queue.interrupt_all_for_lock(); }

    pub(crate) fn effective_protocol(&self, server_id: &str, override_proto: Option<TransferProtocol>) -> TransferProtocol {
        if let Some(p) = override_proto {
            return p;
        }
        let pref = get_server_transfer_protocol(self.store.db_path(), server_id).unwrap_or_default();
        TransferProtocol::from_pref(pref)
    }

    pub(crate) fn precheck_server_access(&self, server_id: &str, require_shell: bool) -> AppResult<()> {
        let profile = self.store.get_server(server_id)?;
        crate::asset_query::require_ssh_transfer_server(self.store.db_path(), server_id, "SSH file transfers")?;
        if !profile.access.view {
            return Err(AppError::forbidden("viewDenied", "View access is required for file transfers."));
        }
        if require_shell && !profile.access.interactive_shell {
            return Err(AppError::forbidden("shellDenied", "Interactive shell access is required to upload files."));
        }
        Ok(())
    }

    pub(crate) async fn resolve_verified(
        &self,
        server_id: &str,
        require_shell: bool,
    ) -> AppResult<(SshAliasBinding, String, PinnedKnownHostsLease, SshAuthMode)> {
        self.precheck_server_access(server_id, require_shell)?;
        let (fresh, target) = verified_fresh_transfer_binding(&self.observations, server_id).await?;
        let lease = acquire_pinned_known_hosts(&self.data_dir, &fresh, &target.host_key)?;
        let auth_mode = get_server_auth_mode(self.store.db_path(), server_id).unwrap_or_default();
        Ok((fresh, target.host_key, lease, auth_mode))
    }

    pub(crate) fn verify_still_permitted(&self, server_id: &str, start_epoch: u64, require_shell: bool) -> AppResult<()> {
        let ok = self.current_epoch() == start_epoch
            && self
                .store
                .get_server(server_id)
                .is_ok_and(|p| p.access.view && (!require_shell || p.access.interactive_shell));
        if !ok {
            return Err(AppError::conflict(
                "sessionInterrupted",
                "Transfer interrupted because workspace locked or server permissions changed.",
            ));
        }
        Ok(())
    }

    pub async fn upload_local_file(&self, server_id: &str, local_path: &str, remote_dir: &str, overwrite: bool) -> AppResult<TransferInfo> {
        let opts = TransferOptions {
            conflict_policy: if overwrite { ConflictPolicy::Overwrite } else { ConflictPolicy::Ask },
            ..Default::default()
        };
        self.upload_local_with_opts(server_id, local_path, remote_dir, opts).await
    }

    pub(crate) fn prepare_local_upload(
        &self,
        server_id: &str,
        local_path: &str,
        remote_dir: &str,
        opts: &TransferOptions,
    ) -> AppResult<(PathBuf, String, String, TransferInfo, TransferProtocol, oneshot::Receiver<CancelReason>)> {
        self.precheck_server_access(server_id, true)?;
        let src = validate_local_transfer_path(local_path)?;
        ensure_allowed_local_commander_path(&src)?;
        let lmeta = std::fs::symlink_metadata(&src)
            .map_err(|e| AppError::not_found("notFound", format!("Local path not found: {e}")))?;
        if is_local_link_or_reparse(&lmeta) {
            return Err(AppError::forbidden("symlinkBlocked", "Refusing to upload symlinks or NTFS reparse points."));
        }
        let raw_name = src
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| AppError::bad_request("invalidPath", "Local source must name a file or folder with valid UTF-8."))?;
        let safe_name = validate_remote_segment(raw_name)?;
        let dst_dir = normalize_sftp_input_path(remote_dir)?;
        let preview_dest = join_sftp_path(&dst_dir, &safe_name);
        ensure_safe_sftp_mutate(&preview_dest, None)?;
        let total_hint = if lmeta.is_file() { lmeta.len() } else { 0 };
        let proto = self.effective_protocol(server_id, opts.protocol_override);
        let label = src.to_string_lossy().into_owned();
        let transfer_id = Uuid::new_v4().to_string();
        let info = TransferInfo::new_queued(transfer_id, server_id, "upload", label.clone(), preview_dest, total_hint, proto.effective_label());
        let retry_spec = Some(TransferRetrySpec {
            server_id: server_id.into(),
            direction: "upload".into(),
            local_path: label,
            remote_path: dst_dir.clone(),
            protocol: proto,
            conflict_policy: opts.conflict_policy,
            preserve_timestamps: opts.preserve_timestamps,
            is_bytes_upload: false,
        });
        let cancel_rx = self.queue.enqueue(info.clone(), retry_spec)?;
        Ok((src, dst_dir, safe_name, info, proto, cancel_rx))
    }

    pub async fn upload_local_with_opts(
        &self,
        server_id: &str,
        local_path: &str,
        remote_dir: &str,
        opts: TransferOptions,
    ) -> AppResult<TransferInfo> {
        let (src, dst_dir, safe_name, info, proto, cancel_rx) =
            self.prepare_local_upload(server_id, local_path, remote_dir, &opts)?;
        self.run_queued_upload(server_id, &src, &dst_dir, &safe_name, info, proto, opts, false, None, cancel_rx)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_queued_upload(
        &self,
        server_id: &str,
        src: &Path,
        dst_dir: &str,
        safe_name: &str,
        info: TransferInfo,
        proto: TransferProtocol,
        opts: TransferOptions,
        is_bytes_upload: bool,
        stage_file: Option<PathBuf>,
        cancel_rx: oneshot::Receiver<CancelReason>,
    ) -> AppResult<TransferInfo> {
        let transfer_id = info.transfer_id.clone();
        let start_epoch = self.current_epoch();
        let mut guard = TransferSlotGuard::new(self.queue.clone(), transfer_id.clone(), stage_file);
        if let Err(e) = self.queue.acquire_slot(&transfer_id, server_id).await {
            let st = if e.code == "sessionInterrupted" { "interrupted" } else { "cancelled" };
            let _ = self.queue.finish(&transfer_id, st, FinishUpdate { error_code: Some(e.code.clone()), error: Some(e.message.clone()), ..Default::default() });
            guard.disarm();
            return Err(e);
        }
        if let Err(e) = self.verify_still_permitted(server_id, start_epoch, true) {
            let _ = self.queue.finish(&transfer_id, "interrupted", FinishUpdate { error_code: Some(e.code.clone()), error: Some(e.message.clone()), ..Default::default() });
            guard.disarm();
            return Err(e);
        }
        let res = match self.resolve_verified(server_id, true).await {
            Ok((binding, expected_hk, lease, auth_mode)) => match proto {
                TransferProtocol::AutoSftp | TransferProtocol::SftpOnly => {
                    match SftpClient::connect(&self.data_dir, &binding, &expected_hk, lease, auth_mode).await {
                        Ok(client) => {
                            let name_override = is_bytes_upload.then_some(safe_name);
                            run_sftp_upload(client, src, dst_dir, name_override, &opts, &self.queue.limiter, cancel_rx, |tick| {
                                self.queue.update_progress(
                                    &transfer_id, tick.bytes, tick.total, tick.status,
                                    Some(tick.files_completed), Some(tick.files_total), tick.partial_path,
                                );
                            })
                            .await
                        }
                        Err(e) => Err(e),
                    }
                }
                TransferProtocol::ModernScp | TransferProtocol::LegacyScp => {
                    let legacy = proto == TransferProtocol::LegacyScp;
                    let kbps = self.queue.limiter.limit_kbps();
                    run_scp_upload(
                        &self.data_dir, &binding, &expected_hk, &lease, auth_mode, src, dst_dir,
                        legacy, &opts, kbps, cancel_rx,
                    )
                    .await
                }
            },
            Err(e) => Err(e),
        };
        guard.disarm();
        match res {
            Ok(out) => Ok(self
                .queue
                .finish(
                    &transfer_id,
                    "completed",
                    FinishUpdate {
                        bytes: Some(out.bytes),
                        total: Some(out.total),
                        sha256: out.sha256,
                        dest_override: Some(out.dest_path),
                        files_completed: Some(out.files_completed),
                        files_total: Some(out.files_total),
                        symlinks_skipped: Some(out.symlinks_skipped),
                        files_skipped: Some(out.files_skipped),
                        ..Default::default()
                    },
                )
                .unwrap_or(info)),
            Err(e) => {
                let st = if e.code == "transferCancelled" { "cancelled" } else if e.code == "sessionInterrupted" { "interrupted" } else { "failed" };
                let _ = self.queue.finish(&transfer_id, st, FinishUpdate { error_code: Some(e.code.clone()), error: Some(e.message.clone()), ..Default::default() });
                Err(e)
            }
        }
    }

    pub async fn download_remote_to_local(&self, server_id: &str, remote_path: &str, local_dir: &str, overwrite: bool) -> AppResult<TransferInfo> {
        let opts = TransferOptions {
            conflict_policy: if overwrite { ConflictPolicy::Overwrite } else { ConflictPolicy::Ask },
            ..Default::default()
        };
        self.download_remote_with_opts(server_id, remote_path, local_dir, opts).await
    }

    pub(crate) fn prepare_remote_download(
        &self,
        server_id: &str,
        remote_path: &str,
        local_dir: &str,
        opts: &TransferOptions,
    ) -> AppResult<(String, PathBuf, TransferInfo, TransferProtocol, oneshot::Receiver<CancelReason>)> {
        self.precheck_server_access(server_id, false)?;
        let rpath = normalize_sftp_input_path(remote_path)?;
        let ldir = validate_local_transfer_path(local_dir)?;
        ensure_allowed_local_commander_path(&ldir)?;
        if !ldir.is_dir() {
            return Err(AppError::bad_request("notADirectory", "Target local directory does not exist."));
        }
        let raw_name = rpath.rsplit('/').next().unwrap_or("download.bin");
        let safe_name = validate_local_entry_name(raw_name)?;
        let preview_dest = ldir.join(&safe_name);
        ensure_allowed_local_commander_path(&preview_dest)?;
        let proto = self.effective_protocol(server_id, opts.protocol_override);
        let transfer_id = Uuid::new_v4().to_string();
        let info = TransferInfo::new_queued(
            transfer_id,
            server_id,
            "download",
            rpath.clone(),
            preview_dest.to_string_lossy().into_owned(),
            0,
            proto.effective_label(),
        );
        let retry_spec = Some(TransferRetrySpec {
            server_id: server_id.into(),
            direction: "download".into(),
            local_path: ldir.to_string_lossy().into_owned(),
            remote_path: rpath.clone(),
            protocol: proto,
            conflict_policy: opts.conflict_policy,
            preserve_timestamps: opts.preserve_timestamps,
            is_bytes_upload: false,
        });
        let cancel_rx = self.queue.enqueue(info.clone(), retry_spec)?;
        Ok((rpath, ldir, info, proto, cancel_rx))
    }

    pub async fn download_remote_with_opts(
        &self,
        server_id: &str,
        remote_path: &str,
        local_dir: &str,
        opts: TransferOptions,
    ) -> AppResult<TransferInfo> {
        let (rpath, ldir, info, proto, cancel_rx) = self.prepare_remote_download(server_id, remote_path, local_dir, &opts)?;
        self.run_queued_download(server_id, &rpath, &ldir, info, proto, opts, cancel_rx).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_queued_download(
        &self,
        server_id: &str,
        rpath: &str,
        ldir: &Path,
        info: TransferInfo,
        proto: TransferProtocol,
        opts: TransferOptions,
        cancel_rx: oneshot::Receiver<CancelReason>,
    ) -> AppResult<TransferInfo> {
        let transfer_id = info.transfer_id.clone();
        let start_epoch = self.current_epoch();
        let mut guard = TransferSlotGuard::new(self.queue.clone(), transfer_id.clone(), None);
        if let Err(e) = self.queue.acquire_slot(&transfer_id, server_id).await {
            let st = if e.code == "sessionInterrupted" { "interrupted" } else { "cancelled" };
            let _ = self.queue.finish(&transfer_id, st, FinishUpdate { error_code: Some(e.code.clone()), error: Some(e.message.clone()), ..Default::default() });
            guard.disarm();
            return Err(e);
        }
        if let Err(e) = self.verify_still_permitted(server_id, start_epoch, false) {
            let _ = self.queue.finish(&transfer_id, "interrupted", FinishUpdate { error_code: Some(e.code.clone()), error: Some(e.message.clone()), ..Default::default() });
            guard.disarm();
            return Err(e);
        }
        let res = match self.resolve_verified(server_id, false).await {
            Ok((binding, expected_hk, lease, auth_mode)) => match proto {
                TransferProtocol::AutoSftp | TransferProtocol::SftpOnly => {
                    match SftpClient::connect(&self.data_dir, &binding, &expected_hk, lease, auth_mode).await {
                        Ok(client) => {
                            run_sftp_download(client, rpath, ldir, &opts, &self.queue.limiter, cancel_rx, |tick| {
                                self.queue.update_progress(
                                    &transfer_id, tick.bytes, tick.total, tick.status,
                                    Some(tick.files_completed), Some(tick.files_total), tick.partial_path,
                                );
                            })
                            .await
                        }
                        Err(e) => Err(e),
                    }
                }
                TransferProtocol::ModernScp | TransferProtocol::LegacyScp => {
                    let legacy = proto == TransferProtocol::LegacyScp;
                    let quoted = crate::scp_provider::shell_quote_remote_path_allowing_tilde(rpath);
                    let recursive = run_ssh(&binding, Some(&lease.path), &format!("if [ -d {quoted} ]; then printf DIR; fi"), None, Duration::from_secs(8), 64)
                        .await
                        .is_ok_and(|o| o.host_key.as_deref() == Some(expected_hk.as_str()) && o.stdout.trim() == "DIR");
                    let kbps = self.queue.limiter.limit_kbps();
                    run_scp_download(
                        &self.data_dir, &binding, &expected_hk, &lease, auth_mode, rpath, ldir,
                        legacy, recursive, &opts, kbps, cancel_rx,
                    )
                    .await
                }
            },
            Err(e) => Err(e),
        };
        guard.disarm();
        match res {
            Ok(out) => Ok(self
                .queue
                .finish(
                    &transfer_id,
                    "completed",
                    FinishUpdate {
                        bytes: Some(out.bytes),
                        total: Some(out.total),
                        sha256: out.sha256,
                        dest_override: Some(out.dest_path),
                        files_completed: Some(out.files_completed),
                        files_total: Some(out.files_total),
                        symlinks_skipped: Some(out.symlinks_skipped),
                        files_skipped: Some(out.files_skipped),
                        ..Default::default()
                    },
                )
                .unwrap_or(info)),
            Err(e) => {
                let st = if e.code == "transferCancelled" { "cancelled" } else if e.code == "sessionInterrupted" { "interrupted" } else { "failed" };
                let _ = self.queue.finish(&transfer_id, st, FinishUpdate { error_code: Some(e.code.clone()), error: Some(e.message.clone()), ..Default::default() });
                Err(e)
            }
        }
    }
}
