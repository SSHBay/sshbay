//! Streaming OpenSSH upload & download I/O loops with per-chunk idle timeouts and SHA-256 verification.

use crate::commander_types::{
    spawn_streaming_ssh, verify_sha256_match, REMOTE_DOWNLOAD_PY, REMOTE_UPLOAD_PY,
};
use crate::error::{AppError, AppResult};
use crate::ssh::{verified_fingerprint_from_stderr, PinnedKnownHostsLease, SshAliasBinding};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;

pub const CHUNK_SIZE: usize = 64 * 1024;
pub const MAX_STREAM_BYTES: u64 = 512 * 1024 * 1024;
const CHUNK_IO_TIMEOUT: Duration = Duration::from_secs(30);

async fn io_timeout<F, T>(fut: F, label: &str) -> AppResult<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    match tokio::time::timeout(CHUNK_IO_TIMEOUT, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(AppError::unavailable("transferIoFailed", format!("{label}: {e}"))),
        Err(_) => Err(AppError::unavailable("timeout", format!("{label} timed out after 30s."))),
    }
}

/// Continuously drains OpenSSH stderr (retaining at most 64 KiB for fingerprint checks)
/// so verbose SSH/ProxyJump diagnostics never fill OS pipe buffers and deadlock transfers.
fn spawn_stderr_drain(mut stderr: tokio::process::ChildStderr) -> tokio::task::JoinHandle<String> {
    tokio::spawn(async move {
        let mut acc = Vec::new();
        let mut sbuf = [0u8; 2048];
        loop {
            match stderr.read(&mut sbuf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if acc.len() < 64 * 1024 {
                        let take = (64 * 1024 - acc.len()).min(n);
                        acc.extend_from_slice(&sbuf[..take]);
                    }
                }
            }
        }
        String::from_utf8_lossy(&acc).into_owned()
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn stream_upload<F>(
    binding: &SshAliasBinding,
    expected_hk: &str,
    lease: &PinnedKnownHostsLease,
    src: &Path,
    dst_dir: &str,
    file_name: &str,
    total_bytes: u64,
    overwrite: bool,
    mut cancel_rx: oneshot::Receiver<()>,
    on_progress: F,
) -> AppResult<(u64, String)>
where
    F: Fn(u64, u64, &str),
{
    let mut child = spawn_streaming_ssh(binding, lease, REMOTE_UPLOAD_PY)?;
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let stderr_task = spawn_stderr_drain(child.stderr.take().unwrap());

    let header = format!(
        "{}\n",
        json!({ "destDir": dst_dir, "name": file_name, "size": total_bytes, "overwrite": overwrite })
    );
    if let Err(e) = io_timeout(stdin.write_all(header.as_bytes()), "Upload header write").await {
        let _ = child.kill().await;
        return Err(e);
    }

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
            read_res = io_timeout(file.read(&mut buf), "Local file read") => {
                let n = match read_res {
                    Ok(n) => n,
                    Err(e) => { let _ = child.kill().await; return Err(e); }
                };
                if n == 0 { break; }
                hasher.update(&buf[..n]);
                if let Err(e) = io_timeout(stdin.write_all(&buf[..n]), "Upload chunk write").await {
                    let _ = child.kill().await;
                    return Err(e);
                }
                sent += n as u64;
                if last_emit.elapsed().as_millis() >= 90 || sent == total_bytes {
                    on_progress(sent, total_bytes, "running");
                    last_emit = Instant::now();
                }
            }
        }
    }
    if let Err(e) = io_timeout(stdin.flush(), "Upload stream flush").await {
        let _ = child.kill().await;
        return Err(e);
    }
    drop(stdin);
    on_progress(sent, total_bytes, "verifying");

    let mut out_bytes = Vec::new();
    let finish_io = tokio::time::timeout(CHUNK_IO_TIMEOUT, stdout.read_to_end(&mut out_bytes)).await;
    if finish_io.is_err() {
        let _ = child.kill().await;
        return Err(AppError::unavailable("timeout", "Upload verification timed out waiting for remote response."));
    }
    finish_io.unwrap()?;
    let _ = child.wait().await;

    let stderr_str = tokio::time::timeout(Duration::from_secs(5), stderr_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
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

#[allow(clippy::too_many_arguments)]
pub async fn stream_download<F>(
    binding: &SshAliasBinding,
    expected_hk: &str,
    lease: &PinnedKnownHostsLease,
    remote_path: &str,
    tmp_path: &Path,
    final_path: &Path,
    overwrite: bool,
    mut cancel_rx: oneshot::Receiver<()>,
    on_progress: F,
) -> AppResult<(u64, String)>
where
    F: Fn(u64, u64, &str),
{
    let mut child = spawn_streaming_ssh(binding, lease, REMOTE_DOWNLOAD_PY)?;
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr_task = spawn_stderr_drain(child.stderr.take().unwrap());

    let req_line = format!("{}\n", json!({ "path": remote_path }));
    if let Err(e) = io_timeout(stdin.write_all(req_line.as_bytes()), "Download request write").await {
        let _ = child.kill().await;
        return Err(e);
    }
    let _ = io_timeout(stdin.flush(), "Download request flush").await;
    drop(stdin);

    let mut reader = BufReader::new(stdout);
    let mut hdr_line = String::new();
    tokio::select! {
        _ = &mut cancel_rx => {
            let _ = child.kill().await;
            return Err(AppError::conflict("transferCancelled", "File download was cancelled."));
        }
        r = io_timeout(reader.read_line(&mut hdr_line), "Download header read") => {
            if let Err(e) = r { let _ = child.kill().await; return Err(e); }
        }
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
            r = io_timeout(reader.read(&mut buf[..to_read]), "Download chunk read") => {
                let n = match r {
                    Ok(n) => n,
                    Err(e) => { drop(out_file); let _ = child.kill().await; return Err(e); }
                };
                if n == 0 {
                    drop(out_file);
                    let _ = child.kill().await;
                    return Err(AppError::unavailable("downloadFailed", "Remote stream ended unexpectedly."));
                }
                if let Err(e) = io_timeout(out_file.write_all(&buf[..n]), "Local download write").await {
                    drop(out_file);
                    let _ = child.kill().await;
                    return Err(e);
                }
                hasher.update(&buf[..n]);
                rem -= n as u64;
                received += n as u64;
                if last_emit.elapsed().as_millis() >= 90 || rem == 0 {
                    on_progress(received, total, "running");
                    last_emit = Instant::now();
                }
            }
        }
    }
    out_file.flush().await?;
    drop(out_file);
    on_progress(received, total, "verifying");

    let mut nl = String::new();
    let _ = io_timeout(reader.read_line(&mut nl), "Download trailer newline").await;
    let mut trailer = String::new();
    if let Err(e) = io_timeout(reader.read_line(&mut trailer), "Download checksum trailer").await {
        let _ = child.kill().await;
        return Err(e);
    }
    let _ = child.wait().await;

    let stderr_str = tokio::time::timeout(Duration::from_secs(5), stderr_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    if verified_fingerprint_from_stderr(&stderr_str).as_deref() != Some(expected_hk) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    let tr: Value = serde_json::from_str(trailer.trim())
        .map_err(|_| AppError::unavailable("downloadFailed", "Missing SHA-256 verification trailer."))?;
    let remote_sha = tr.get("sha256").and_then(Value::as_str).unwrap_or("");
    let local_sha = hex::encode(hasher.finalize());
    verify_sha256_match(remote_sha, &local_sha, "Downloaded file")?;
    finalize_download_file(tmp_path, final_path, overwrite)?;
    Ok((received, local_sha))
}

pub(crate) fn finalize_download_file(tmp_path: &Path, final_path: &Path, overwrite: bool) -> AppResult<()> {
    if overwrite {
        if let Ok(meta) = std::fs::symlink_metadata(final_path) {
            if meta.is_dir() && !crate::commander_local_guard::is_local_link_or_reparse(&meta) {
                return Err(AppError::conflict("fileExists", "Cannot overwrite an existing local directory."));
            }
            if crate::commander_local_guard::is_local_link_or_reparse(&meta) {
                std::fs::remove_file(final_path).or_else(|_| std::fs::remove_dir(final_path))?;
            }
        }
        std::fs::rename(tmp_path, final_path)?;
        return Ok(());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
        use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
        let src_w: Vec<u16> = tmp_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = final_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_ALREADY_EXISTS || code == ERROR_FILE_EXISTS {
                return Err(AppError::conflict("fileExists", "Local destination file already exists."));
            }
            return Err(std::io::Error::from_raw_os_error(code as i32).into());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        match std::fs::hard_link(tmp_path, final_path) {
            Ok(()) => {
                let _ = std::fs::remove_file(tmp_path);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(AppError::conflict("fileExists", "Local destination file already exists."))
            }
            Err(e) => Err(e.into()),
        }
    }
}
