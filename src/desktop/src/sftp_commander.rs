//! SFTP-backed SSHBay Commander remote filesystem operations (`FUT-03` / `ADR-010`).
//! Works natively across Linux (with or without Python 3), Windows OpenSSH Server (`/C:/...`),
//! and macOS Remote Login without spawning remote Python scripts or shell pipelines.

use crate::commander_local::{format_hex_dump, CommanderEntry, CommanderFilePreview, CommanderFileStat};
use crate::commander_remote::{parse_chmod_octal, validate_remote_segment, CommanderRemoteDirListing};
use crate::commander_types::verified_fresh_transfer_binding;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::sftp_client::{SftpClient, SftpSession};
use crate::sftp_path::{
    ensure_safe_sftp_mutate, join_sftp_path, normalize_sftp_input_path, resolve_sftp_path,
    sftp_parent_path,
};
use crate::sftp_wire::{SftpAttrs, SSH_FXF_CREAT, SSH_FXF_READ, SSH_FXF_TRUNC, SSH_FXF_WRITE};
use crate::ssh::acquire_pinned_known_hosts;
use crate::ssh_auth::get_server_auth_mode;
use crate::storage::Store;
use crate::transfer_types::BandwidthLimiter;
use chrono::{TimeZone, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use tokio::io::{AsyncRead, AsyncWrite};

const MAX_LIST_ENTRIES: usize = 5_000;
const MAX_PREVIEW_BYTES: usize = 64 * 1024;
const MAX_STAT_SHA_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DELETE_DEPTH: usize = 32;

async fn connect_sftp_for_commander(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    require_shell: bool,
) -> AppResult<SftpClient> {
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_ssh_transfer_server(store.db_path(), server_id, "Remote Commander file operations")?;
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required to browse remote files."));
    }
    if require_shell && !profile.access.interactive_shell {
        return Err(AppError::forbidden("shellDenied", "Interactive shell access is required for remote file modifications."));
    }
    let (fresh, target) = verified_fresh_transfer_binding(observations, server_id).await?;
    let lease = acquire_pinned_known_hosts(data_dir, &fresh, &target.host_key)?;
    let auth_mode = get_server_auth_mode(store.db_path(), server_id).unwrap_or_default();
    SftpClient::connect(data_dir, &fresh, &target.host_key, lease, auth_mode).await
}

fn format_mtime(mtime: Option<u32>) -> Option<String> {
    mtime.and_then(|ts| Utc.timestamp_opt(ts as i64, 0).single()).map(|d| d.to_rfc3339())
}

pub async fn sftp_list_remote(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    raw_path: &str,
) -> AppResult<CommanderRemoteDirListing> {
    let mut client = connect_sftp_for_commander(data_dir, store, observations, server_id, false).await?;
    let home = client.session.realpath(".").await.ok().and_then(|h| normalize_sftp_input_path(&h).ok());
    let (resolved, _) = resolve_sftp_path(&mut client.session, raw_path).await?;
    let (raw_entries, truncated) = client.session.readdir_all(&resolved, MAX_LIST_ENTRIES).await?;
    client.verify_and_close().await?;

    let mut entries: Vec<CommanderEntry> = raw_entries
        .into_iter()
        .map(|e| {
            let full = join_sftp_path(&resolved, &e.filename);
            CommanderEntry {
                name: e.filename,
                path: full,
                kind: e.attrs.kind_str().into(),
                size: e.attrs.size.unwrap_or(0),
                mode: e.attrs.mode_string(),
                mode_octal: e.attrs.mode_octal(),
                owner: e.attrs.uid.map(|u| u.to_string()),
                group: e.attrs.gid.map(|g| g.to_string()),
                modified_at: format_mtime(e.attrs.mtime),
                symlink_target: None,
            }
        })
        .collect();
    entries.sort_by(|a, b| {
        let ad = a.kind == "dir";
        let bd = b.kind == "dir";
        bd.cmp(&ad).then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    Ok(CommanderRemoteDirListing {
        parent: sftp_parent_path(&resolved),
        path: resolved,
        home_dir: home,
        truncated,
        entries,
    })
}

pub async fn sftp_preview_remote(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    raw_path: &str,
) -> AppResult<CommanderFilePreview> {
    let mut client = connect_sftp_for_commander(data_dir, store, observations, server_id, false).await?;
    let (resolved, _) = resolve_sftp_path(&mut client.session, raw_path).await?;
    let (raw, size, truncated) = client.session.read_bounded_bytes(&resolved, MAX_PREVIEW_BYTES).await?;
    client.verify_and_close().await?;
    let binary = raw.contains(&0);
    let content = if binary { String::new() } else { String::from_utf8_lossy(&raw).into_owned() };
    Ok(CommanderFilePreview {
        path: resolved,
        size,
        truncated,
        binary,
        content,
        hex_preview: format_hex_dump(&raw),
    })
}

pub async fn sftp_stat_remote(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    raw_path: &str,
    include_sha256: bool,
) -> AppResult<CommanderFileStat> {
    let mut client = connect_sftp_for_commander(data_dir, store, observations, server_id, false).await?;
    let (resolved, _) = resolve_sftp_path(&mut client.session, raw_path).await?;
    let attrs = client.session.lstat(&resolved).await?;
    let symlink_target = if attrs.is_symlink() {
        client.session.readlink(&resolved).await.ok()
    } else {
        None
    };
    let sha256 = if include_sha256 && attrs.is_regular() && attrs.size.unwrap_or(0) <= MAX_STAT_SHA_BYTES {
        let handle = client.session.open(&resolved, SSH_FXF_READ, None).await?;
        let mut sink = tokio::io::sink();
        let mut hasher = Sha256::new();
        let limiter = BandwidthLimiter::new(0);
        let (_tx, mut rx) = tokio::sync::oneshot::channel();
        let res = client
            .session
            .read_stream(&handle, 0, attrs.size.unwrap_or(0), &mut sink, &mut hasher, &limiter, &mut rx, |_| {})
            .await;
        let _ = client.session.close(&handle).await;
        res?;
        Some(hex::encode(hasher.finalize()))
    } else {
        None
    };
    client.verify_and_close().await?;
    let name = resolved.rsplit('/').next().unwrap_or("").to_string();
    Ok(CommanderFileStat {
        path: resolved,
        name,
        kind: attrs.kind_str().into(),
        size: attrs.size.unwrap_or(0),
        mode: attrs.mode_string(),
        mode_octal: attrs.mode_octal(),
        owner: attrs.uid.map(|u| u.to_string()),
        group: attrs.gid.map(|g| g.to_string()),
        modified_at: format_mtime(attrs.mtime),
        symlink_target,
        sha256,
    })
}

pub async fn sftp_mkdir(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    parent: &str,
    name: &str,
) -> AppResult<String> {
    let safe_name = validate_remote_segment(name)?;
    let mut client = connect_sftp_for_commander(data_dir, store, observations, server_id, true).await?;
    let (p, _) = resolve_sftp_path(&mut client.session, parent).await?;
    let target = join_sftp_path(&p, &safe_name);
    client.session.mkdir(&target, 0o755).await?;
    client.verify_and_close().await?;
    Ok(target)
}

pub async fn sftp_rename(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    raw_path: &str,
    new_name: &str,
) -> AppResult<String> {
    let safe_name = validate_remote_segment(new_name)?;
    let mut client = connect_sftp_for_commander(data_dir, store, observations, server_id, true).await?;
    let (p, _) = resolve_sftp_path(&mut client.session, raw_path).await?;
    let home = client.session.realpath(".").await.ok().and_then(|h| normalize_sftp_input_path(&h).ok());
    ensure_safe_sftp_mutate(&p, home.as_deref())?;
    let parent = sftp_parent_path(&p).ok_or_else(|| AppError::forbidden("protectedPath", "Cannot rename a root directory."))?;
    let target = join_sftp_path(&parent, &safe_name);
    ensure_safe_sftp_mutate(&target, home.as_deref())?;
    client.session.rename_atomic(&p, &target, false).await?;
    client.verify_and_close().await?;
    Ok(target)
}

pub async fn sftp_move(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    src: &str,
    dest_dir: &str,
    overwrite: bool,
) -> AppResult<String> {
    let mut client = connect_sftp_for_commander(data_dir, store, observations, server_id, true).await?;
    let (s, _) = resolve_sftp_path(&mut client.session, src).await?;
    let (d, _) = resolve_sftp_path(&mut client.session, dest_dir).await?;
    let home = client.session.realpath(".").await.ok().and_then(|h| normalize_sftp_input_path(&h).ok());
    ensure_safe_sftp_mutate(&s, home.as_deref())?;
    let base = validate_remote_segment(s.rsplit('/').next().unwrap_or(""))?;
    let dst = join_sftp_path(&d, &base);
    if dst == s || d == s || d.starts_with(&format!("{s}/")) {
        return Err(AppError::bad_request("invalidPath", "Cannot move an item onto itself or into its own subdirectory."));
    }
    ensure_safe_sftp_mutate(&dst, home.as_deref())?;
    client.session.rename_atomic(&s, &dst, overwrite).await?;
    client.verify_and_close().await?;
    Ok(dst)
}

pub async fn sftp_copy(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    src: &str,
    dest_dir: &str,
    overwrite: bool,
) -> AppResult<String> {
    let mut client = connect_sftp_for_commander(data_dir, store, observations, server_id, true).await?;
    let (s, _) = resolve_sftp_path(&mut client.session, src).await?;
    let (d, _) = resolve_sftp_path(&mut client.session, dest_dir).await?;
    let home = client.session.realpath(".").await.ok().and_then(|h| normalize_sftp_input_path(&h).ok());
    let base = validate_remote_segment(s.rsplit('/').next().unwrap_or(""))?;
    let dst = join_sftp_path(&d, &base);
    if dst == s || d == s || d.starts_with(&format!("{s}/")) {
        return Err(AppError::bad_request("invalidPath", "Cannot copy an item onto itself or into its own subdirectory."));
    }
    ensure_safe_sftp_mutate(&dst, home.as_deref())?;
    let st = client.session.lstat(&s).await?;
    if !st.is_regular() {
        return Err(AppError::bad_request("notAFile", "Same-host SFTP copy supports regular files; copy folders locally or across panes."));
    }
    if !overwrite && client.session.lstat(&dst).await.is_ok() {
        return Err(AppError::conflict("fileExists", "Remote destination file already exists."));
    }
    let tmp = join_sftp_path(&d, &format!(".{base}.sshbay-cp.{}", uuid::Uuid::new_v4().simple()));
    let rh = client.session.open(&s, SSH_FXF_READ, None).await?;
    let wh = match client.session.open(&tmp, SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC, Some(0o600)).await {
        Ok(h) => h,
        Err(e) => {
            let _ = client.session.close(&rh).await;
            return Err(e);
        }
    };
    let copy_res = copy_sftp_handles_in_memory(&mut client.session, &rh, &wh, st.size.unwrap_or(0)).await;
    let _ = client.session.close(&rh).await;
    let _ = client.session.close(&wh).await;
    if let Err(e) = copy_res {
        let _ = client.session.remove(&tmp).await;
        return Err(e);
    }
    if let Err(e) = client.session.rename_atomic(&tmp, &dst, overwrite).await {
        let _ = client.session.remove(&tmp).await;
        return Err(e);
    }
    client.verify_and_close().await?;
    Ok(dst)
}

async fn copy_sftp_handles_in_memory<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    session: &mut SftpSession<W, R>,
    rh: &[u8],
    wh: &[u8],
    total: u64,
) -> AppResult<()> {
    use crate::sftp_wire::{
        decode_data, decode_status, read_packet, sftp_status_to_error, write_packet, WireBuf,
        SSH_FXP_DATA, SSH_FXP_READ, SSH_FXP_STATUS, SSH_FXP_WRITE, SSH_FX_EOF,
    };
    let mut off = 0u64;
    while off < total {
        let want = (total - off).min(64 * 1024) as u32;
        let rid = session.alloc_id();
        let mut rwb = WireBuf::with_capacity(24 + rh.len());
        rwb.push_u32(rid);
        rwb.push_bytes(rh);
        rwb.push_u64(off);
        rwb.push_u32(want);
        write_packet(&mut session.writer, SSH_FXP_READ, &rwb.into_inner()).await?;
        let (ty, payload) = read_packet(&mut session.reader, false).await?;
        match ty {
            SSH_FXP_DATA => {
                let (got_id, chunk) = decode_data(&payload)?;
                if got_id != rid || chunk.len() > want as usize {
                    return Err(AppError::unavailable("invalidSftpPacket", "SFTP copy read response mismatch."));
                }
                if chunk.is_empty() {
                    break;
                }
                let wid = session.alloc_id();
                let mut wwb = WireBuf::with_capacity(24 + wh.len() + chunk.len());
                wwb.push_u32(wid);
                wwb.push_bytes(wh);
                wwb.push_u64(off);
                wwb.push_bytes(&chunk);
                write_packet(&mut session.writer, SSH_FXP_WRITE, &wwb.into_inner()).await?;
                session.expect_status(wid).await?;
                off += chunk.len() as u64;
            }
            SSH_FXP_STATUS => {
                let st = decode_status(&payload)?;
                if st.req_id != rid {
                    return Err(AppError::unavailable("invalidSftpPacket", "SFTP copy status ID mismatch."));
                }
                if st.code == SSH_FX_EOF {
                    break;
                }
                return Err(sftp_status_to_error(&st));
            }
            _ => return Err(AppError::unavailable("invalidSftpPacket", "Unexpected packet during SFTP copy.")),
        }
    }
    Ok(())
}

pub async fn sftp_delete(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    raw_path: &str,
) -> AppResult<()> {
    let mut client = connect_sftp_for_commander(data_dir, store, observations, server_id, true).await?;
    let (p, _) = resolve_sftp_path(&mut client.session, raw_path).await?;
    let home = client.session.realpath(".").await.ok().and_then(|h| normalize_sftp_input_path(&h).ok());
    ensure_safe_sftp_mutate(&p, home.as_deref())?;
    delete_sftp_recursive(&mut client.session, &p, home.as_deref(), 0).await?;
    client.verify_and_close().await?;
    Ok(())
}

fn delete_sftp_recursive<'a, W: AsyncWrite + Unpin + Send, R: AsyncRead + Unpin + Send>(
    session: &'a mut SftpSession<W, R>,
    path: &'a str,
    home: Option<&'a str>,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = AppResult<()>> + Send + 'a>> {
    Box::pin(async move {
        if depth >= MAX_DELETE_DEPTH {
            return Err(AppError::bad_request("invalidPath", "Directory nesting exceeds maximum delete depth (32)."));
        }
        ensure_safe_sftp_mutate(path, home)?;
        let attrs = session.lstat(path).await?;
        if attrs.is_dir() && !attrs.is_symlink() {
            let (entries, truncated) = session.readdir_all(path, MAX_LIST_ENTRIES).await?;
            if truncated {
                return Err(AppError::bad_request("tooManyEntries", "Directory has too many entries to delete recursively."));
            }
            for entry in entries {
                let seg = validate_remote_segment(&entry.filename)?;
                let child = join_sftp_path(path, &seg);
                delete_sftp_recursive(session, &child, home, depth + 1).await?;
            }
            session.rmdir(path).await?;
        } else {
            session.remove(path).await?;
        }
        Ok(())
    })
}

pub async fn sftp_chmod(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    raw_path: &str,
    mode_octal: &str,
) -> AppResult<Value> {
    let mode = parse_chmod_octal(mode_octal)?;
    let mut client = connect_sftp_for_commander(data_dir, store, observations, server_id, true).await?;
    let (p, _) = resolve_sftp_path(&mut client.session, raw_path).await?;
    let home = client.session.realpath(".").await.ok().and_then(|h| normalize_sftp_input_path(&h).ok());
    ensure_safe_sftp_mutate(&p, home.as_deref())?;
    let pre = client.session.lstat(&p).await?;
    if pre.is_symlink() {
        let _ = client.verify_and_close().await;
        return Err(AppError::bad_request(
            "invalidPath",
            "Permissions cannot be changed directly on symlinks.",
        ));
    }
    client.session.setstat(&p, &SftpAttrs { permissions: Some(mode), ..Default::default() }).await?;
    let attrs = client.session.lstat(&p).await?;
    client.verify_and_close().await?;
    Ok(json!({ "ok": true, "mode": attrs.mode_string(), "modeOctal": format!("{mode:04o}") }))
}
