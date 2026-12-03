//! Streaming OpenSSH file upload & download manager for SSHBay Commander.
//! Coordinates active transfer tracking, cancellation, private staging ACLs,
//! exact remote filename preservation, and automatic teardown on disconnect/lock.

use crate::acl::ensure_private_dir;
use crate::commander_local::validate_local_entry_name;
use crate::commander_local_guard::{ensure_allowed_local_commander_path, is_local_link_or_reparse};
use crate::commander_remote::{is_protected_remote_path, validate_remote_commander_path, validate_remote_segment};
use crate::commander_stream::{stream_download, stream_upload, MAX_STREAM_BYTES};
pub use crate::commander_types::TransferInfo;
use crate::commander_types::{validate_local_disk_path, verified_fresh_binding};
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, PinnedKnownHostsLease, SshAliasBinding};
use crate::storage::Store;
use base64::Engine;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

const MAX_EXPLORER_DROP_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONCURRENT_TRANSFERS: usize = 6;

struct ActiveTransfer {
    info: TransferInfo,
    cancel_tx: Option<oneshot::Sender<()>>,
}

pub struct TransferManager {
    data_dir: PathBuf,
    store: Arc<Store>,
    observations: Arc<ObservationManager>,
    events_tx: broadcast::Sender<(String, Value)>,
    active: Arc<Mutex<HashMap<String, ActiveTransfer>>>,
    teardown_epoch: Mutex<Arc<AtomicU64>>,
}

fn cleanup_stale_upload_stage(data_dir: &Path) {
    let staging_dir = data_dir.join("upload-stage");
    if let Ok(rd) = std::fs::read_dir(&staging_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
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
        cleanup_stale_upload_stage(&data_dir);
        Self {
            data_dir,
            store,
            observations,
            events_tx,
            active: Arc::new(Mutex::new(HashMap::new())),
            teardown_epoch: Mutex::new(Arc::new(AtomicU64::new(0))),
        }
    }

    pub fn set_teardown_epoch(&self, epoch: Arc<AtomicU64>) {
        *self.teardown_epoch.lock().unwrap() = epoch;
    }

    fn current_epoch(&self) -> u64 {
        self.teardown_epoch.lock().unwrap().load(Ordering::SeqCst)
    }

    pub fn list(&self) -> Vec<TransferInfo> {
        self.active.lock().unwrap().values().map(|t| t.info.clone()).collect()
    }

    fn emit_progress(&self, info: &TransferInfo) {
        let _ = self.events_tx.send(("transfer-progress".into(), serde_json::to_value(info).unwrap_or(Value::Null)));
    }

    fn register(&self, info: TransferInfo, start_epoch: u64, require_shell: bool) -> AppResult<oneshot::Receiver<()>> {
        let mut guard = self.active.lock().unwrap();
        let ok = self.current_epoch() == start_epoch
            && self
                .store
                .get_server(&info.server_id)
                .is_ok_and(|p| p.access.view && (!require_shell || p.access.interactive_shell));
        if !ok {
            return Err(AppError::conflict(
                "sessionInterrupted",
                "Transfer cancelled because workspace locked or server permissions changed.",
            ));
        }
        if guard.len() >= MAX_CONCURRENT_TRANSFERS {
            return Err(AppError::conflict("transferQuota", "Maximum concurrent file transfers reached (6)."));
        }
        let (tx, rx) = oneshot::channel();
        self.emit_progress(&info);
        guard.insert(info.transfer_id.clone(), ActiveTransfer { info, cancel_tx: Some(tx) });
        Ok(rx)
    }

    fn update_bytes(&self, id: &str, bytes: u64, total: u64, status: &str) {
        let snapshot = self.active.lock().unwrap().get_mut(id).map(|t| {
            t.info.bytes_transferred = bytes;
            t.info.total_bytes = total;
            t.info.status = status.into();
            t.info.clone()
        });
        if let Some(info) = snapshot {
            self.emit_progress(&info);
        }
    }

    fn finish(
        &self,
        id: &str,
        status: &str,
        bytes: u64,
        sha256: Option<String>,
        error: Option<String>,
    ) -> Option<TransferInfo> {
        self.active.lock().unwrap().remove(id).map(|mut t| {
            t.info.bytes_transferred = bytes;
            t.info.status = status.into();
            t.info.sha256 = sha256;
            t.info.error = error;
            self.emit_progress(&t.info);
            t.info
        })
    }

    pub fn cancel(&self, transfer_id: &str) -> bool {
        if let Some(mut t) = self.active.lock().unwrap().remove(transfer_id) {
            if let Some(tx) = t.cancel_tx.take() {
                let _ = tx.send(());
            }
            t.info.status = "cancelled".into();
            t.info.error = Some("Transfer cancelled.".into());
            self.emit_progress(&t.info);
            return true;
        }
        false
    }

    pub fn cancel_for_server(&self, server_id: &str) {
        let ids: Vec<String> = self
            .active
            .lock()
            .unwrap()
            .values()
            .filter(|t| t.info.server_id == server_id)
            .map(|t| t.info.transfer_id.clone())
            .collect();
        for id in ids {
            let _ = self.cancel(&id);
        }
    }

    pub fn cancel_all(&self) {
        let ids: Vec<String> = self.active.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.cancel(&id);
        }
    }

    async fn resolve_verified(
        &self,
        server_id: &str,
        require_shell: bool,
    ) -> AppResult<(SshAliasBinding, String, PinnedKnownHostsLease)> {
        let profile = self.store.get_server(server_id)?;
        crate::asset_query::require_linux_server(self.store.db_path(), server_id, "Commander file transfers")?;
        if !profile.access.view {
            return Err(AppError::forbidden("viewDenied", "View access is required for file transfers."));
        }
        if require_shell && !profile.access.interactive_shell {
            return Err(AppError::forbidden("shellDenied", "Interactive shell access is required to upload files."));
        }
        let (fresh, target) = verified_fresh_binding(&self.observations, server_id).await?;
        let lease = acquire_pinned_known_hosts(&self.data_dir, &fresh, &target.host_key)?;
        Ok((fresh, target.host_key, lease))
    }

    pub async fn upload_local_file(
        &self,
        server_id: &str,
        local_path: &str,
        remote_dir: &str,
        overwrite: bool,
    ) -> AppResult<TransferInfo> {
        let src = validate_local_disk_path(local_path)?;
        ensure_allowed_local_commander_path(&src)?;
        let lmeta = std::fs::symlink_metadata(&src)
            .map_err(|e| AppError::not_found("notFound", format!("Local file not found: {e}")))?;
        if is_local_link_or_reparse(&lmeta) {
            return Err(AppError::forbidden("symlinkBlocked", "Refusing to upload symlinks or NTFS reparse points."));
        }
        let raw_name = src.file_name().and_then(|s| s.to_str()).unwrap_or("upload.bin");
        let safe_name = validate_remote_segment(raw_name)?;
        let label = src.to_string_lossy().into_owned();
        self.upload_local_file_as(server_id, &src, remote_dir, &safe_name, &label, overwrite).await
    }

    async fn upload_local_file_as(
        &self,
        server_id: &str,
        src: &Path,
        remote_dir: &str,
        remote_file_name: &str,
        source_label: &str,
        overwrite: bool,
    ) -> AppResult<TransferInfo> {
        let start_epoch = self.current_epoch();
        let dst_dir = validate_remote_commander_path(remote_dir)?;
        let safe_name = validate_remote_segment(remote_file_name)?;
        let dest_path = if dst_dir == "/" {
            format!("/{safe_name}")
        } else {
            format!("{}/{safe_name}", dst_dir.trim_end_matches('/'))
        };
        if is_protected_remote_path(&dest_path) {
            return Err(AppError::forbidden(
                "protectedPath",
                "Refusing to upload over a protected root or system path.",
            ));
        }
        let meta = std::fs::metadata(src)
            .map_err(|e| AppError::not_found("notFound", format!("Local file not found: {e}")))?;
        if !meta.is_file() {
            return Err(AppError::bad_request("notAFile", "Only regular files can be uploaded."));
        }
        if meta.len() > MAX_STREAM_BYTES {
            return Err(AppError::bad_request("fileTooLarge", "File exceeds 512 MiB transfer cap."));
        }
        let (binding, expected_hk, lease) = self.resolve_verified(server_id, true).await?;

        let transfer_id = Uuid::new_v4().to_string();
        let info = TransferInfo {
            transfer_id: transfer_id.clone(),
            server_id: server_id.into(),
            direction: "upload".into(),
            source_path: source_label.into(),
            dest_path: dest_path.clone(),
            bytes_transferred: 0,
            total_bytes: meta.len(),
            status: "running".into(),
            sha256: None,
            error: None,
        };
        let cancel_rx = self.register(info, start_epoch, true)?;
        let res = stream_upload(
            &binding,
            &expected_hk,
            &lease,
            src,
            &dst_dir,
            &safe_name,
            meta.len(),
            overwrite,
            cancel_rx,
            |bytes, total, status| self.update_bytes(&transfer_id, bytes, total, status),
        )
        .await;
        match res {
            Ok((bytes, sha)) => Ok(self
                .finish(&transfer_id, "completed", bytes, Some(sha), None)
                .unwrap_or(TransferInfo {
                    transfer_id,
                    server_id: server_id.into(),
                    direction: "upload".into(),
                    source_path: source_label.into(),
                    dest_path,
                    bytes_transferred: bytes,
                    total_bytes: meta.len(),
                    status: "completed".into(),
                    sha256: None,
                    error: None,
                })),
            Err(e) => {
                let status = if e.code == "transferCancelled" { "cancelled" } else { "failed" };
                let _ = self.finish(&transfer_id, status, 0, None, Some(e.message.clone()));
                Err(e)
            }
        }
    }

    pub async fn upload_bytes_to_remote(
        &self,
        server_id: &str,
        remote_dir: &str,
        file_name: &str,
        data_base64: &str,
        overwrite: bool,
    ) -> AppResult<TransferInfo> {
        let safe_name = validate_remote_segment(file_name)?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data_base64.as_bytes())
            .map_err(|_| AppError::bad_request("invalidPayload", "Invalid base64 upload payload."))?;
        if bytes.len() > MAX_EXPLORER_DROP_BYTES {
            return Err(AppError::bad_request(
                "fileTooLarge",
                "Dropped file exceeds 32 MiB browser drop cap. Copy from the Local pane for files up to 512 MiB.",
            ));
        }
        let staging_dir = self.data_dir.join("upload-stage");
        ensure_private_dir(&staging_dir)?;
        let tmp_file = staging_dir.join(format!("{}.tmp", Uuid::new_v4()));
        std::fs::write(&tmp_file, &bytes)?;
        let res = self
            .upload_local_file_as(server_id, &tmp_file, remote_dir, &safe_name, &safe_name, overwrite)
            .await;
        let _ = std::fs::remove_file(&tmp_file);
        res
    }

    pub async fn download_remote_to_local(
        &self,
        server_id: &str,
        remote_path: &str,
        local_dir: &str,
        overwrite: bool,
    ) -> AppResult<TransferInfo> {
        let start_epoch = self.current_epoch();
        let rpath = validate_remote_commander_path(remote_path)?;
        let ldir = validate_local_disk_path(local_dir)?;
        ensure_allowed_local_commander_path(&ldir)?;
        if !ldir.is_dir() {
            return Err(AppError::bad_request("notADirectory", "Target local directory does not exist."));
        }
        let raw_name = Path::new(&rpath).file_name().and_then(|s| s.to_str()).unwrap_or("download.bin");
        let safe_name = validate_local_entry_name(raw_name)?;
        let final_path = ldir.join(&safe_name);
        ensure_allowed_local_commander_path(&final_path)?;
        if let Ok(meta) = std::fs::symlink_metadata(&final_path) {
            if !overwrite {
                return Err(AppError::conflict("fileExists", "Local destination file already exists."));
            }
            if meta.is_dir() && !is_local_link_or_reparse(&meta) {
                return Err(AppError::conflict("fileExists", "Cannot overwrite an existing local directory."));
            }
        }
        let (binding, expected_hk, lease) = self.resolve_verified(server_id, false).await?;

        let transfer_id = Uuid::new_v4().to_string();
        let info = TransferInfo {
            transfer_id: transfer_id.clone(),
            server_id: server_id.into(),
            direction: "download".into(),
            source_path: rpath.clone(),
            dest_path: final_path.to_string_lossy().into_owned(),
            bytes_transferred: 0,
            total_bytes: 0,
            status: "running".into(),
            sha256: None,
            error: None,
        };
        let cancel_rx = self.register(info, start_epoch, false)?;
        let tmp_path = ldir.join(format!(".sshbay-dl-{}.tmp", Uuid::new_v4()));
        let res = stream_download(
            &binding,
            &expected_hk,
            &lease,
            &rpath,
            &tmp_path,
            &final_path,
            overwrite,
            cancel_rx,
            |bytes, total, status| self.update_bytes(&transfer_id, bytes, total, status),
        )
        .await;
        match res {
            Ok((bytes, sha)) => Ok(self
                .finish(&transfer_id, "completed", bytes, Some(sha), None)
                .unwrap_or(TransferInfo {
                    transfer_id,
                    server_id: server_id.into(),
                    direction: "download".into(),
                    source_path: rpath,
                    dest_path: final_path.to_string_lossy().into_owned(),
                    bytes_transferred: bytes,
                    total_bytes: bytes,
                    status: "completed".into(),
                    sha256: None,
                    error: None,
                })),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                let status = if e.code == "transferCancelled" { "cancelled" } else { "failed" };
                let _ = self.finish(&transfer_id, status, 0, None, Some(e.message.clone()));
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_manager_cleans_stale_stage_and_cancels_by_server_and_all() {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("upload-stage");
        std::fs::create_dir_all(&stage).unwrap();
        let orphan = stage.join("orphan.tmp");
        std::fs::write(&orphan, b"stale").unwrap();

        let store = Arc::new(Store::open(dir.path().join("control.sqlite3")).unwrap());
        let p1 = store.add_server("S1", "s1").unwrap();
        let p2 = store.add_server("S2", "s2").unwrap();
        let (tx, _rx) = broadcast::channel(32);
        let obs = Arc::new(ObservationManager::new(dir.path().to_path_buf(), store.clone(), tx.clone()));
        let tm = TransferManager::new(dir.path().to_path_buf(), store, obs, tx);
        assert!(!orphan.exists());

        let ep = tm.current_epoch();
        let rx1 = tm.register(TransferInfo {
            transfer_id: "t1".into(), server_id: p1.id.clone(), direction: "upload".into(),
            source_path: "a".into(), dest_path: "b".into(), bytes_transferred: 0, total_bytes: 100,
            status: "running".into(), sha256: None, error: None,
        }, ep, false).unwrap();
        let _rx2 = tm.register(TransferInfo {
            transfer_id: "t2".into(), server_id: p2.id.clone(), direction: "download".into(),
            source_path: "c".into(), dest_path: "d".into(), bytes_transferred: 0, total_bytes: 200,
            status: "running".into(), sha256: None, error: None,
        }, ep, false).unwrap();
        assert_eq!(tm.list().len(), 2);
        tm.cancel_for_server(&p1.id);
        assert_eq!(tm.list().len(), 1);
        assert!(rx1.blocking_recv().is_ok());
        tm.cancel_all();
        assert!(tm.list().is_empty());
        // Stale teardown epoch must refuse registration.
        assert_eq!(
            tm.register(TransferInfo {
                transfer_id: "t3".into(), server_id: p2.id, direction: "download".into(),
                source_path: "c".into(), dest_path: "d".into(), bytes_transferred: 0, total_bytes: 10,
                status: "running".into(), sha256: None, error: None,
            }, ep.wrapping_add(1), false).unwrap_err().code,
            "sessionInterrupted"
        );
    }
}
