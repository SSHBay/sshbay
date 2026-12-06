//! Secondary `TransferManager` operations extracted to keep `commander_transfer.rs` < 500 LOC:
//! browser base64 byte drops, synchronous background enqueue, retry/resume, and partial abort.

use crate::acl::ensure_private_dir;
use crate::commander_local::validate_local_entry_name;
use crate::commander_local_guard::{ensure_safe_local_delete, is_local_link_or_reparse};
use crate::commander_remote::validate_remote_segment;
use crate::commander_transfer::{TransferInfo, TransferManager};
use crate::commander_types::validate_local_transfer_path;
use crate::error::{AppError, AppResult};
use crate::sftp_client::SftpClient;
use crate::sftp_path::{ensure_safe_sftp_mutate, join_sftp_path, normalize_sftp_input_path};
use crate::transfer_types::{ConflictPolicy, TransferOptions, TransferProtocol};
use base64::Engine;
use std::sync::Arc;
use uuid::Uuid;

const MAX_EXPLORER_DROP_BYTES: usize = 32 * 1024 * 1024;
const MAX_EXPLORER_DROP_B64_LEN: usize = (MAX_EXPLORER_DROP_BYTES / 3) * 4 + 8;

impl TransferManager {
    pub async fn upload_bytes_to_remote(
        &self,
        server_id: &str,
        remote_dir: &str,
        file_name: &str,
        data_base64: &str,
        overwrite: bool,
    ) -> AppResult<TransferInfo> {
        self.precheck_server_access(server_id, true)?;
        let safe_name = validate_remote_segment(file_name)?;
        let dst_dir = normalize_sftp_input_path(remote_dir)?;
        let preview_dest = join_sftp_path(&dst_dir, &safe_name);
        ensure_safe_sftp_mutate(&preview_dest, None)?;
        if data_base64.len() > MAX_EXPLORER_DROP_B64_LEN {
            return Err(AppError::bad_request(
                "fileTooLarge",
                "Dropped file exceeds 32 MiB browser drop cap. Use SSHBay Desktop drag-and-drop for unlimited streaming transfers.",
            ));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data_base64.as_bytes())
            .map_err(|_| AppError::bad_request("invalidPayload", "Invalid base64 upload payload."))?;
        if bytes.len() > MAX_EXPLORER_DROP_BYTES {
            return Err(AppError::bad_request(
                "fileTooLarge",
                "Dropped file exceeds 32 MiB browser drop cap. Use SSHBay Desktop drag-and-drop for unlimited streaming transfers.",
            ));
        }
        let staging_dir = self.data_dir.join("upload-stage");
        ensure_private_dir(&staging_dir)?;
        let tmp_file = staging_dir.join(format!("{}.tmp", Uuid::new_v4()));
        std::fs::write(&tmp_file, &bytes)?;
        let opts = TransferOptions {
            conflict_policy: if overwrite { ConflictPolicy::Overwrite } else { ConflictPolicy::Ask },
            ..Default::default()
        };
        let proto = self.effective_protocol(server_id, None);
        let transfer_id = Uuid::new_v4().to_string();
        let info = TransferInfo::new_queued(
            transfer_id,
            server_id,
            "upload",
            safe_name.clone(),
            preview_dest,
            bytes.len() as u64,
            proto.effective_label(),
        );
        let cancel_rx = match self.queue.enqueue(info.clone(), None) {
            Ok(rx) => rx,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_file);
                return Err(e);
            }
        };
        self.run_queued_upload(
            server_id, &tmp_file, &dst_dir, &safe_name, info, proto, opts, true, Some(tmp_file.clone()), cancel_rx,
        )
        .await
    }

    /// Synchronously validates inputs, permissions, and queue bounds BEFORE spawning background worker.
    pub fn enqueue_background_transfer(
        self: &Arc<Self>,
        server_id: String,
        direction: &str,
        local_path: &str,
        remote_path: &str,
        opts: TransferOptions,
    ) -> AppResult<String> {
        let mgr = self.clone();
        match direction {
            "upload" => {
                let (src, dst_dir, safe_name, info, proto, cancel_rx) =
                    self.prepare_local_upload(&server_id, local_path, remote_path, &opts)?;
                let id = info.transfer_id.clone();
                tokio::spawn(async move {
                    let _ = mgr
                        .run_queued_upload(&server_id, &src, &dst_dir, &safe_name, info, proto, opts, false, None, cancel_rx)
                        .await;
                });
                Ok(id)
            }
            "download" => {
                let (rpath, ldir, info, proto, cancel_rx) =
                    self.prepare_remote_download(&server_id, remote_path, local_path, &opts)?;
                let id = info.transfer_id.clone();
                tokio::spawn(async move {
                    let _ = mgr
                        .run_queued_download(&server_id, &rpath, &ldir, info, proto, opts, cancel_rx)
                        .await;
                });
                Ok(id)
            }
            _ => Err(AppError::bad_request("invalidDirection", "Direction must be 'upload' or 'download'.")),
        }
    }

    pub async fn retry_transfer(
        &self,
        transfer_id: &str,
        resume: bool,
        protocol_override: Option<TransferProtocol>,
    ) -> AppResult<TransferInfo> {
        let spec = self.queue.claim_retry(transfer_id, resume)?;
        let opts = TransferOptions {
            protocol_override: Some(protocol_override.unwrap_or(spec.protocol)),
            conflict_policy: spec.conflict_policy,
            resume,
            preserve_timestamps: spec.preserve_timestamps,
        };
        if spec.direction == "upload" {
            self.upload_local_with_opts(&spec.server_id, &spec.local_path, &spec.remote_path, opts).await
        } else {
            self.download_remote_with_opts(&spec.server_id, &spec.remote_path, &spec.local_path, opts).await
        }
    }

    pub async fn abort_partial_transfer(&self, transfer_id: &str) -> AppResult<bool> {
        let (spec, partial_opt) = self.queue.get_retry_spec_if_inactive(transfer_id)?;
        if let Some(partial) = partial_opt {
            if spec.direction == "download" {
                let p = validate_local_transfer_path(&partial)?;
                ensure_safe_local_delete(&p)?;
                let bname = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| AppError::bad_request("invalidPath", "Invalid local partial filename."))?;
                validate_local_entry_name(bname)?;
                if !bname.contains(".sshbay-part.") {
                    return Err(AppError::forbidden("protectedPath", "Refusing to remove a non-partial file."));
                }
                match std::fs::symlink_metadata(&p) {
                    Ok(meta) => {
                        if is_local_link_or_reparse(&meta) || !meta.is_file() {
                            return Err(AppError::forbidden("symlinkBlocked", "Refusing to delete a symlink or directory."));
                        }
                        std::fs::remove_file(&p)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            } else {
                let norm = normalize_sftp_input_path(&partial)?;
                ensure_safe_sftp_mutate(&norm, None)?;
                let bname = norm.rsplit('/').next().unwrap_or("");
                validate_remote_segment(bname)?;
                if !bname.contains(".sshbay-part.") {
                    return Err(AppError::forbidden("protectedPath", "Refusing to remove a non-partial remote file."));
                }
                let (binding, expected_hk, lease, auth_mode) = self.resolve_verified(&spec.server_id, true).await?;
                let mut client = SftpClient::connect(&self.data_dir, &binding, &expected_hk, lease, auth_mode).await?;
                match client.session.remove(&norm).await {
                    Ok(()) => {}
                    Err(e) if e.code == "notFound" => {}
                    Err(e) => {
                        let _ = client.verify_and_close().await;
                        return Err(e);
                    }
                }
                client.verify_and_close().await?;
            }
        }
        Ok(self.queue.mark_partial_aborted(transfer_id).is_some())
    }
}
