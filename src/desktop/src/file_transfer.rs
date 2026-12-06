//! Read-only remote file download to local Downloads folder with SHA-256 verification.

use crate::collector_scripts::wrap_python;
use crate::error::{AppError, AppResult};
use crate::files::validate_remote_path;
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, run_ssh};
use crate::storage::Store;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;
use subtle::ConstantTimeEq;

const MAX_DOWNLOAD_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteFileDownloadResult {
    pub remote_path: String,
    pub saved_path: String,
    pub size: u64,
    pub sha256: String,
}

pub fn sanitize_filename_segment(raw: &str, fallback: &str) -> String {
    let mut cleaned: String = raw
        .trim()
        .trim_end_matches('.')
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .take(80)
        .collect();
    cleaned = cleaned.trim_end_matches('.').to_string();
    let stem_upper = cleaned
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    let reserved = matches!(
        stem_upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    );
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || cleaned.chars().all(|c| c == '.') {
        fallback.to_string()
    } else if reserved {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

pub fn allocate_non_clobbering_path(dir: &Path, filename: &str) -> AppResult<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let safe = sanitize_filename_segment(filename, "download.bin");
    let candidate = dir.join(&safe);
    if !candidate.exists() {
        return Ok(candidate);
    }
    let path_obj = Path::new(&safe);
    let stem = path_obj.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path_obj.extension().and_then(|s| s.to_str());
    for i in 1..1000u32 {
        let name = match ext {
            Some(e) if !e.is_empty() => format!("{stem}-{i}.{e}"),
            _ => format!("{stem}-{i}"),
        };
        let next = dir.join(name);
        if !next.exists() {
            return Ok(next);
        }
    }
    Err(AppError::conflict("downloadPathBusy", "Could not allocate a unique download filename."))
}

fn write_unique_file(dir: &Path, filename: &str, bytes: &[u8]) -> AppResult<PathBuf> {
    use std::io::Write;
    std::fs::create_dir_all(dir)?;
    let safe = sanitize_filename_segment(filename, "download.bin");
    let path_obj = Path::new(&safe);
    let stem = path_obj.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path_obj.extension().and_then(|s| s.to_str());
    for i in 0..1000u32 {
        let name = if i == 0 {
            safe.clone()
        } else {
            match ext {
                Some(e) if !e.is_empty() => format!("{stem}-{i}.{e}"),
                _ => format!("{stem}-{i}"),
            }
        };
        let candidate = dir.join(name);
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(mut f) => {
                f.write_all(bytes)?;
                drop(f);
                crate::sftp_transfer::write_motw_zone_identifier(&candidate);
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(AppError::conflict("downloadPathBusy", "Could not allocate a unique download filename."))
}

pub async fn download_remote_file(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    raw_path: &str,
) -> AppResult<RemoteFileDownloadResult> {
    let profile = store.get_server(server_id)?;
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required to download files."));
    }
    let pref = crate::ssh_auth::get_server_transfer_protocol(store.db_path(), server_id).unwrap_or_default();
    if pref != crate::ssh_auth::TransferProtocolPref::LegacyScp {
        crate::asset_query::require_ssh_transfer_server(store.db_path(), server_id, "Remote file downloads")?;
        let (binding, target) = crate::commander_types::verified_fresh_transfer_binding(observations, server_id).await?;
        let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;
        let auth_mode = crate::ssh_auth::get_server_auth_mode(store.db_path(), server_id).unwrap_or_default();
        let mut client = crate::sftp_client::SftpClient::connect(data_dir, &binding, &target.host_key, lease, auth_mode).await?;
        let (remote_path, _) = crate::sftp_path::resolve_sftp_path(&mut client.session, raw_path).await?;
        let st = client.session.stat(&remote_path).await?;
        if st.is_dir() {
            let _ = client.verify_and_close().await;
            return Err(AppError::bad_request("notAFile", "Selected item is a directory, not a regular file."));
        }
        if st.size.unwrap_or(0) > MAX_DOWNLOAD_BYTES {
            let _ = client.verify_and_close().await;
            return Err(AppError::bad_request("fileTooLarge", "Quick download supports files up to 16 MiB. Copy via Commander for larger files."));
        }
        let (bytes, total, truncated) = client.session.read_bounded_bytes(&remote_path, MAX_DOWNLOAD_BYTES as usize).await?;
        client.verify_and_close().await?;
        if truncated || total > MAX_DOWNLOAD_BYTES {
            return Err(AppError::bad_request("fileTooLarge", "Quick download supports files up to 16 MiB. Copy via Commander for larger files."));
        }
        let local_sha = hex::encode(Sha256::digest(&bytes));
        let base_dir = dirs::download_dir().unwrap_or_else(|| data_dir.join("downloads"));
        let alias_dir = sanitize_filename_segment(&profile.alias, "server");
        let raw_name = remote_path.rsplit('/').next().unwrap_or("file.bin");
        let dest = write_unique_file(&base_dir.join("SSHBay-Downloads").join(alias_dir), raw_name, &bytes)?;
        return Ok(RemoteFileDownloadResult {
            remote_path,
            saved_path: dest.to_string_lossy().into_owned(),
            size: bytes.len() as u64,
            sha256: local_sha,
        });
    }
    let path = validate_remote_path(raw_path)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Remote file downloads")?;
    let (binding, target) = crate::commander_types::verified_fresh_binding(observations, server_id).await?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;

    let path_json = serde_json::to_string(&path).map_err(|e| AppError::internal(e.to_string()))?;
    let py = format!(
        r#"import base64, hashlib, json, os, stat, sys
target = os.path.realpath(json.loads(sys.stdin.read()))
h = hashlib.sha256()
chunks = []
total = 0
with open(target, 'rb') as f:
    st = os.fstat(f.fileno())
    if not stat.S_ISREG(st.st_mode):
        raise ValueError('not a regular file')
    if st.st_size > {MAX_DOWNLOAD_BYTES}:
        raise ValueError('file exceeds 16 MiB cap')
    while True:
        buf = f.read(65536)
        if not buf:
            break
        total += len(buf)
        if total > {MAX_DOWNLOAD_BYTES}:
            raise ValueError('file exceeds 16 MiB cap')
        h.update(buf)
        chunks.append(buf)
raw = b''.join(chunks)
print(json.dumps({{'path': target, 'size': len(raw), 'sha256': h.hexdigest(), 'b64': base64.b64encode(raw).decode('ascii')}}, separators=(',',':')))
"#
    );

    let out = run_ssh(&binding, Some(&lease.path), &wrap_python(&py), Some(path_json.as_bytes()), Duration::from_secs(30), 24 * 1024 * 1024).await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    if out.exit_code != 0 {
        return Err(AppError::unavailable("fileDownloadFailed", "Could not download file (must be a readable regular file <= 16 MiB)."));
    }

    let root: Value = serde_json::from_str(out.stdout.trim())
        .map_err(|_| AppError::unavailable("invalidObservation", "Invalid file transfer payload."))?;
    let remote_path = root.get("path").and_then(Value::as_str).unwrap_or(&path).to_string();
    let remote_sha = root.get("sha256").and_then(Value::as_str).ok_or_else(|| AppError::unavailable("invalidObservation", "Missing file SHA-256."))?;
    let b64 = root.get("b64").and_then(Value::as_str).ok_or_else(|| AppError::unavailable("invalidObservation", "Missing encoded payload."))?;

    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| AppError::unavailable("invalidObservation", "Corrupt base64 download payload."))?;
    let local_sha = hex::encode(Sha256::digest(&bytes));
    if remote_sha.len() != local_sha.len() || !bool::from(remote_sha.to_ascii_lowercase().as_bytes().ct_eq(local_sha.as_bytes())) {
        return Err(AppError::conflict("checksumMismatch", "Downloaded file SHA-256 verification failed."));
    }

    let base_dir = dirs::download_dir().unwrap_or_else(|| data_dir.join("downloads"));
    let alias_dir = sanitize_filename_segment(&profile.alias, "server");
    let raw_name = Path::new(&remote_path).file_name().and_then(|s| s.to_str()).unwrap_or("file.bin");
    let dest = write_unique_file(&base_dir.join("SSHBay-Downloads").join(alias_dir), raw_name, &bytes)?;

    Ok(RemoteFileDownloadResult {
        remote_path,
        saved_path: dest.to_string_lossy().into_owned(),
        size: bytes.len() as u64,
        sha256: local_sha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_sanitizer_blocks_traversal_and_special_chars() {
        assert_eq!(sanitize_filename_segment("../etc/passwd", "f"), ".._etc_passwd");
        assert_eq!(sanitize_filename_segment("..", "f"), "f");
        assert_eq!(sanitize_filename_segment(".", "f"), "f");
        assert_eq!(sanitize_filename_segment("CON.txt", "f"), "_CON.txt");
        assert_eq!(sanitize_filename_segment("NUL", "f"), "_NUL");
        assert_eq!(sanitize_filename_segment("nginx.conf.", "f"), "nginx.conf");
        assert_eq!(sanitize_filename_segment("nginx.conf", "f"), "nginx.conf");
    }

    #[test]
    fn non_clobbering_path_increments_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let first = allocate_non_clobbering_path(dir.path(), "app.log").unwrap();
        std::fs::write(&first, b"a").unwrap();
        let second = allocate_non_clobbering_path(dir.path(), "app.log").unwrap();
        assert_ne!(first, second);
        assert!(second.file_name().unwrap().to_str().unwrap().starts_with("app-1.log"));
    }
}
