//! Streaming OpenSSH file upload & download manager for SSHBay Commander.
//! Streams in 64 KiB chunks over native OpenSSH with pinned known_hosts, live progress events,
//! SHA-256 verification, cancellation, and automatic teardown on disconnect or Windows lock/suspend.

use crate::commander_local::validate_local_entry_name;
use crate::commander_remote::{validate_remote_commander_path, validate_remote_segment};
pub use crate::commander_types::TransferInfo;
use crate::commander_types::{
    spawn_streaming_ssh, validate_local_transfer_path, verify_sha256_match, REMOTE_DOWNLOAD_PY, REMOTE_UPLOAD_PY,
};
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{
    acquire_pinned_known_hosts, resolve_binding, verified_fingerprint_from_stderr,
    PinnedKnownHostsLease, SshAliasBinding,
};
use crate::storage::Store;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

const MAX_STREAM_BYTES: u64 = 512 * 1024 * 1024;
const MAX_EXPLORER_DROP_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONCURRENT_TRANSFERS: usize = 6;
const CHUNK_SIZE: usize = 64 * 1024;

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
}

impl TransferManager {
    pub fn new(data_dir: PathBuf, store: Arc<Store>, observations: Arc<ObservationManager>, events_tx: broadcast::Sender<(String, Value)>) -> Self {
        Self { data_dir, store, observations, events_tx, active: Arc::new(Mutex::new(HashMap::new())) }
    }

    pub fn list(&self) -> Vec<TransferInfo> {
        self.active.lock().unwrap().values().map(|t| t.info.clone()).collect()
    }

    fn emit_progress(&self, info: &TransferInfo) {
        let _ = self.events_tx.send(("transfer-progress".into(), serde_json::to_value(info).unwrap_or(Value::Null)));
    }

    fn register(&self, info: TransferInfo) -> AppResult<oneshot::Receiver<()>> {
        let mut guard = self.active.lock().unwrap();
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
        if let Some(info) = snapshot { self.emit_progress(&info); }
    }

    fn finish(&self, id: &str, status: &str, bytes: u64, sha256: Option<String>, error: Option<String>) -> Option<TransferInfo> {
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
            if let Some(tx) = t.cancel_tx.take() { let _ = tx.send(()); }
            t.info.status = "cancelled".into();
            t.info.error = Some("Transfer cancelled.".into());
            self.emit_progress(&t.info);
            return true;
        }
        false
    }

    pub fn cancel_for_server(&self, server_id: &str) {
        let ids: Vec<String> = self.active.lock().unwrap().values()
            .filter(|t| t.info.server_id == server_id).map(|t| t.info.transfer_id.clone()).collect();
        for id in ids { let _ = self.cancel(&id); }
    }

    pub fn cancel_all(&self) {
        let ids: Vec<String> = self.active.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.cancel(&id);
        }
    }

    async fn resolve_verified(&self, server_id: &str, require_shell: bool) -> AppResult<(SshAliasBinding, String, PinnedKnownHostsLease)> {
        let profile = self.store.get_server(server_id)?;
        if !profile.access.view {
            return Err(AppError::forbidden("viewDenied", "View access is required for file transfers."));
        }
        if require_shell && !profile.access.interactive_shell {
            return Err(AppError::forbidden("shellDenied", "Interactive shell access is required to upload files."));
        }
        let (binding, target, _) = self.observations.verified_binding(server_id)?;
        let fresh = resolve_binding(&binding).await?;
        if fresh.account != target.account || fresh.endpoint() != target.endpoint {
            return Err(AppError::conflict("configurationDrift", "OpenSSH alias configuration changed."));
        }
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
        let src = validate_local_transfer_path(local_path)?;
        let dst_dir = validate_remote_commander_path(remote_dir)?;
        let meta = std::fs::metadata(&src)
            .map_err(|e| AppError::not_found("notFound", format!("Local file not found: {e}")))?;
        if !meta.is_file() {
            return Err(AppError::bad_request("notAFile", "Only regular files can be uploaded."));
        }
        if meta.len() > MAX_STREAM_BYTES {
            return Err(AppError::bad_request("fileTooLarge", "File exceeds 512 MiB transfer cap."));
        }
        let raw_name = src.file_name().and_then(|s| s.to_str()).unwrap_or("upload.bin");
        let safe_name = validate_remote_segment(raw_name)?;
        let (binding, expected_hk, lease) = self.resolve_verified(server_id, true).await?;

        let transfer_id = Uuid::new_v4().to_string();
        let dest_path = format!("{}/{}", dst_dir.trim_end_matches('/'), safe_name);
        let info = TransferInfo {
            transfer_id: transfer_id.clone(),
            server_id: server_id.into(),
            direction: "upload".into(),
            source_path: src.to_string_lossy().into_owned(),
            dest_path: dest_path.clone(),
            bytes_transferred: 0,
            total_bytes: meta.len(),
            status: "running".into(),
            sha256: None,
            error: None,
        };
        let cancel_rx = self.register(info)?;
        let res = self
            .stream_upload(&transfer_id, &binding, &expected_hk, &lease, &src, &dst_dir, &safe_name, meta.len(), overwrite, cancel_rx)
            .await;
        match res {
            Ok((bytes, sha)) => Ok(self.finish(&transfer_id, "completed", bytes, Some(sha), None).unwrap_or(TransferInfo {
                transfer_id, server_id: server_id.into(), direction: "upload".into(), source_path: src.to_string_lossy().into_owned(),
                dest_path, bytes_transferred: bytes, total_bytes: meta.len(), status: "completed".into(), sha256: None, error: None,
            })),
            Err(e) => {
                let status = if e.code == "transferCancelled" { "cancelled" } else { "failed" };
                let _ = self.finish(&transfer_id, status, 0, None, Some(e.message.clone()));
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn stream_upload(
        &self,
        transfer_id: &str,
        binding: &SshAliasBinding,
        expected_hk: &str,
        lease: &PinnedKnownHostsLease,
        src: &Path,
        dst_dir: &str,
        file_name: &str,
        total_bytes: u64,
        overwrite: bool,
        mut cancel_rx: oneshot::Receiver<()>,
    ) -> AppResult<(u64, String)> {
        let mut child = spawn_streaming_ssh(binding, lease, REMOTE_UPLOAD_PY)?;
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();

        let header = format!("{}\n", json!({ "destDir": dst_dir, "name": file_name, "size": total_bytes, "overwrite": overwrite }));
        stdin.write_all(header.as_bytes()).await.map_err(|e| AppError::unavailable("uploadFailed", format!("Stream write failed: {e}")))?;

        let mut file = tokio::fs::File::open(src).await?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut sent = 0u64;
        let mut last_emit = Instant::now();

        loop {
            tokio::select! {
                _ = &mut cancel_rx => {
                    let _ = child.kill().await;
                    return Err(AppError::conflict("transferCancelled", "File upload was cancelled."));
                }
                read_res = file.read(&mut buf) => {
                    let n = read_res?;
                    if n == 0 { break; }
                    hasher.update(&buf[..n]);
                    stdin.write_all(&buf[..n]).await.map_err(|e| AppError::unavailable("uploadFailed", format!("Upload interrupted: {e}")))?;
                    sent += n as u64;
                    if last_emit.elapsed().as_millis() >= 90 || sent == total_bytes {
                        self.update_bytes(transfer_id, sent, total_bytes, "running");
                        last_emit = Instant::now();
                    }
                }
            }
        }
        stdin.flush().await?;
        drop(stdin);
        self.update_bytes(transfer_id, sent, total_bytes, "verifying");

        let mut out_bytes = Vec::new();
        let mut err_bytes = Vec::new();
        let _ = tokio::try_join!(stdout.read_to_end(&mut out_bytes), stderr.read_to_end(&mut err_bytes))?;
        let _ = child.wait().await;

        let stderr_str = String::from_utf8_lossy(&err_bytes);
        if verified_fingerprint_from_stderr(&stderr_str).as_deref() != Some(expected_hk) {
            return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
        }
        let stdout_str = String::from_utf8_lossy(&out_bytes);
        let root: Value = serde_json::from_str(stdout_str.trim())
            .map_err(|_| AppError::unavailable("uploadFailed", "Remote upload receiver returned invalid response."))?;
        if root.get("ok").and_then(Value::as_bool) != Some(true) {
            let code = root.get("code").and_then(Value::as_str).unwrap_or("uploadFailed");
            let msg = root.get("message").and_then(Value::as_str).unwrap_or("Remote upload failed.");
            return Err(if code == "fileExists" { AppError::conflict(code, msg) } else { AppError::unavailable(code, msg) });
        }
        let remote_sha = root.get("sha256").and_then(Value::as_str).unwrap_or("");
        let local_sha = hex::encode(hasher.finalize());
        verify_sha256_match(remote_sha, &local_sha, "Uploaded file")?;
        Ok((sent, local_sha))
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
            return Err(AppError::bad_request("fileTooLarge", "Dropped file exceeds 32 MiB browser drop cap. Copy from the Local pane for files up to 512 MiB."));
        }
        let staging_dir = self.data_dir.join("upload-stage");
        std::fs::create_dir_all(&staging_dir)?;
        let tmp_file = staging_dir.join(format!("{}-{}", Uuid::new_v4(), safe_name));
        std::fs::write(&tmp_file, &bytes)?;
        let res = self.upload_local_file(server_id, &tmp_file.to_string_lossy(), remote_dir, overwrite).await;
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
        let rpath = validate_remote_commander_path(remote_path)?;
        let ldir = validate_local_transfer_path(local_dir)?;
        if !ldir.is_dir() {
            return Err(AppError::bad_request("notADirectory", "Target local directory does not exist."));
        }
        let raw_name = Path::new(&rpath).file_name().and_then(|s| s.to_str()).unwrap_or("download.bin");
        let safe_name = validate_local_entry_name(raw_name)?;
        let final_path = ldir.join(&safe_name);
        if final_path.exists() && !overwrite {
            return Err(AppError::conflict("fileExists", "Local destination file already exists."));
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
        let cancel_rx = self.register(info)?;
        let tmp_path = ldir.join(format!(".sshbay-dl-{}.tmp", Uuid::new_v4()));
        let res = self
            .stream_download(&transfer_id, &binding, &expected_hk, &lease, &rpath, &tmp_path, &final_path, cancel_rx)
            .await;
        match res {
            Ok((bytes, sha)) => Ok(self.finish(&transfer_id, "completed", bytes, Some(sha), None).unwrap_or(TransferInfo {
                transfer_id, server_id: server_id.into(), direction: "download".into(), source_path: rpath,
                dest_path: final_path.to_string_lossy().into_owned(), bytes_transferred: bytes, total_bytes: bytes,
                status: "completed".into(), sha256: None, error: None,
            })),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                let status = if e.code == "transferCancelled" { "cancelled" } else { "failed" };
                let _ = self.finish(&transfer_id, status, 0, None, Some(e.message.clone()));
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn stream_download(
        &self,
        transfer_id: &str,
        binding: &SshAliasBinding,
        expected_hk: &str,
        lease: &PinnedKnownHostsLease,
        remote_path: &str,
        tmp_path: &Path,
        final_path: &Path,
        mut cancel_rx: oneshot::Receiver<()>,
    ) -> AppResult<(u64, String)> {
        let mut child = spawn_streaming_ssh(binding, lease, REMOTE_DOWNLOAD_PY)?;
        let mut stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();

        let req_line = format!("{}\n", json!({ "path": remote_path }));
        stdin.write_all(req_line.as_bytes()).await?;
        stdin.flush().await?;
        drop(stdin);

        let stderr_task = tokio::spawn(async move {
            let mut b = Vec::new();
            let _ = stderr.read_to_end(&mut b).await;
            String::from_utf8_lossy(&b).into_owned()
        });

        let mut reader = BufReader::new(stdout);
        let mut hdr_line = String::new();
        tokio::select! {
            _ = &mut cancel_rx => {
                let _ = child.kill().await;
                return Err(AppError::conflict("transferCancelled", "File download was cancelled."));
            }
            r = reader.read_line(&mut hdr_line) => { r?; }
        }
        let hdr: Value = serde_json::from_str(hdr_line.trim())
            .map_err(|_| AppError::unavailable("downloadFailed", "Remote download stream returned invalid header."))?;
        if hdr.get("ok").and_then(Value::as_bool) != Some(true) {
            let msg = hdr.get("message").and_then(Value::as_str).unwrap_or("Remote download failed.");
            return Err(AppError::unavailable("downloadFailed", msg));
        }
        let total = hdr.get("size").and_then(Value::as_u64).unwrap_or(0);
        if total > MAX_STREAM_BYTES {
            let _ = child.kill().await;
            return Err(AppError::bad_request("fileTooLarge", "Remote file exceeds 512 MiB cap."));
        }

        let mut out_file = tokio::fs::File::create(tmp_path).await?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut rem = total;
        let mut received = 0u64;
        let mut last_emit = Instant::now();

        while rem > 0 {
            let to_read = (rem as usize).min(CHUNK_SIZE);
            tokio::select! {
                _ = &mut cancel_rx => {
                    drop(out_file);
                    let _ = child.kill().await;
                    return Err(AppError::conflict("transferCancelled", "File download was cancelled."));
                }
                r = reader.read(&mut buf[..to_read]) => {
                    let n = r?;
                    if n == 0 {
                        return Err(AppError::unavailable("downloadFailed", "Remote stream ended unexpectedly."));
                    }
                    out_file.write_all(&buf[..n]).await?;
                    hasher.update(&buf[..n]);
                    rem -= n as u64;
                    received += n as u64;
                    if last_emit.elapsed().as_millis() >= 90 || rem == 0 {
                        self.update_bytes(transfer_id, received, total, "running");
                        last_emit = Instant::now();
                    }
                }
            }
        }
        out_file.flush().await?;
        drop(out_file);
        self.update_bytes(transfer_id, received, total, "verifying");

        let mut nl = String::new();
        let _ = reader.read_line(&mut nl).await;
        let mut trailer = String::new();
        let _ = reader.read_line(&mut trailer).await;
        let _ = child.wait().await;

        let stderr_str = stderr_task.await.unwrap_or_default();
        if verified_fingerprint_from_stderr(&stderr_str).as_deref() != Some(expected_hk) {
            return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
        }
        let tr: Value = serde_json::from_str(trailer.trim())
            .map_err(|_| AppError::unavailable("downloadFailed", "Missing SHA-256 verification trailer."))?;
        let remote_sha = tr.get("sha256").and_then(Value::as_str).unwrap_or("");
        let local_sha = hex::encode(hasher.finalize());
        verify_sha256_match(remote_sha, &local_sha, "Downloaded file")?;
        std::fs::rename(tmp_path, final_path)?;
        Ok((received, local_sha))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_manager_cancels_by_server_and_all() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path().join("control.sqlite3")).unwrap());
        let (tx, _rx) = broadcast::channel(32);
        let obs = Arc::new(ObservationManager::new(dir.path().to_path_buf(), store.clone(), tx.clone()));
        let tm = TransferManager::new(dir.path().to_path_buf(), store, obs, tx);

        let rx1 = tm.register(TransferInfo {
            transfer_id: "t1".into(), server_id: "s1".into(), direction: "upload".into(),
            source_path: "a".into(), dest_path: "b".into(), bytes_transferred: 0, total_bytes: 100,
            status: "running".into(), sha256: None, error: None,
        }).unwrap();
        let _rx2 = tm.register(TransferInfo {
            transfer_id: "t2".into(), server_id: "s2".into(), direction: "download".into(),
            source_path: "c".into(), dest_path: "d".into(), bytes_transferred: 0, total_bytes: 200,
            status: "running".into(), sha256: None, error: None,
        }).unwrap();
        assert_eq!(tm.list().len(), 2);
        tm.cancel_for_server("s1");
        assert_eq!(tm.list().len(), 1);
        assert!(rx1.blocking_recv().is_ok());
        tm.cancel_all();
        assert!(tm.list().is_empty());
    }
}
