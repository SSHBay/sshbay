//! Generic async SFTP v3 session over any `AsyncWrite + AsyncRead` transport (`FUT-03`).

use crate::commander_remote::validate_remote_segment;
use crate::error::{AppError, AppResult};
use crate::sftp_wire::{
    decode_attrs_reply, decode_handle, decode_names, decode_status, decode_version, read_packet,
    sftp_status_to_error, write_packet, SftpAttrs, SftpDirEntry, WireBuf, SFTP_PROTOCOL_VERSION,
    SSH_FXP_ATTRS, SSH_FXP_CLOSE, SSH_FXP_EXTENDED, SSH_FXP_FSTAT, SSH_FXP_HANDLE, SSH_FXP_INIT,
    SSH_FXP_LSTAT, SSH_FXP_MKDIR, SSH_FXP_NAME, SSH_FXP_OPEN, SSH_FXP_OPENDIR, SSH_FXP_READDIR,
    SSH_FXP_READLINK, SSH_FXP_REALPATH, SSH_FXP_REMOVE, SSH_FXP_RENAME, SSH_FXP_RMDIR, SSH_FXP_SETSTAT, SSH_FXP_STAT,
    SSH_FXP_STATUS, SSH_FXP_VERSION, SSH_FX_EOF, SSH_FX_OK,
};
use std::collections::BTreeMap;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub struct SftpSession<W: AsyncWrite + Unpin, R: AsyncRead + Unpin> {
    pub(crate) writer: W,
    pub(crate) reader: R,
    next_id: u32,
    pub supports_posix_rename: bool,
    pub supports_fsync: bool,
    pub stream_dirty: bool,
}

impl<W: AsyncWrite + Unpin, R: AsyncRead + Unpin> SftpSession<W, R> {
    pub fn new(writer: W, reader: R) -> Self {
        Self {
            writer,
            reader,
            next_id: 1,
            supports_posix_rename: false,
            supports_fsync: false,
            stream_dirty: false,
        }
    }

    pub(crate) fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    pub async fn handshake(&mut self) -> AppResult<BTreeMap<String, String>> {
        let mut wb = WireBuf::with_capacity(4);
        wb.push_u32(SFTP_PROTOCOL_VERSION);
        write_packet(&mut self.writer, SSH_FXP_INIT, &wb.into_inner()).await?;
        let _ = self.writer.flush().await;
        let (ty, payload) = read_packet(&mut self.reader, true).await?;
        if ty != SSH_FXP_VERSION {
            return Err(AppError::unavailable(
                "invalidSftpPacket",
                format!("Expected SFTP VERSION packet, received type {ty}."),
            ));
        }
        let (ver, exts) = decode_version(&payload)?;
        if ver != SFTP_PROTOCOL_VERSION {
            return Err(AppError::unavailable(
                "invalidSftpPacket",
                format!("Unsupported SFTP protocol version {ver} (expected version {SFTP_PROTOCOL_VERSION})."),
            ));
        }
        self.supports_posix_rename = exts.contains_key("posix-rename@openssh.com");
        self.supports_fsync = exts.contains_key("fsync@openssh.com");
        Ok(exts)
    }

    pub(crate) async fn expect_status(&mut self, expected_id: u32) -> AppResult<()> {
        let (ty, payload) = read_packet(&mut self.reader, false).await?;
        if ty != SSH_FXP_STATUS {
            return Err(AppError::unavailable("invalidSftpPacket", format!("Unexpected SFTP reply type {ty}.")));
        }
        let st = decode_status(&payload)?;
        if st.req_id != expected_id {
            return Err(AppError::unavailable("invalidSftpPacket", "SFTP response request ID mismatch."));
        }
        if st.code == SSH_FX_OK { Ok(()) } else { Err(sftp_status_to_error(&st)) }
    }

    async fn expect_handle(&mut self, expected_id: u32) -> AppResult<Vec<u8>> {
        let (ty, payload) = read_packet(&mut self.reader, false).await?;
        match ty {
            SSH_FXP_HANDLE => {
                let (id, handle) = decode_handle(&payload)?;
                if id != expected_id {
                    return Err(AppError::unavailable("invalidSftpPacket", "SFTP handle request ID mismatch."));
                }
                Ok(handle)
            }
            SSH_FXP_STATUS => {
                let st = decode_status(&payload)?;
                if st.req_id != expected_id {
                    return Err(AppError::unavailable("invalidSftpPacket", "SFTP status request ID mismatch."));
                }
                Err(sftp_status_to_error(&st))
            }
            _ => Err(AppError::unavailable("invalidSftpPacket", format!("Expected SFTP HANDLE, got type {ty}."))),
        }
    }

    async fn expect_attrs(&mut self, expected_id: u32) -> AppResult<SftpAttrs> {
        let (ty, payload) = read_packet(&mut self.reader, false).await?;
        match ty {
            SSH_FXP_ATTRS => {
                let (id, attrs) = decode_attrs_reply(&payload)?;
                if id != expected_id {
                    return Err(AppError::unavailable("invalidSftpPacket", "SFTP attrs request ID mismatch."));
                }
                Ok(attrs)
            }
            SSH_FXP_STATUS => {
                let st = decode_status(&payload)?;
                if st.req_id != expected_id {
                    return Err(AppError::unavailable("invalidSftpPacket", "SFTP status request ID mismatch."));
                }
                Err(sftp_status_to_error(&st))
            }
            _ => Err(AppError::unavailable("invalidSftpPacket", format!("Expected SFTP ATTRS, got type {ty}."))),
        }
    }

    pub async fn realpath(&mut self, path: &str) -> AppResult<String> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(8 + path.len());
        wb.push_u32(id);
        wb.push_str(path);
        write_packet(&mut self.writer, SSH_FXP_REALPATH, &wb.into_inner()).await?;
        let (ty, payload) = read_packet(&mut self.reader, false).await?;
        match ty {
            SSH_FXP_NAME => {
                let (rid, entries) = decode_names(&payload)?;
                if rid != id {
                    return Err(AppError::unavailable("invalidSftpPacket", "SFTP realpath ID mismatch."));
                }
                entries
                    .into_iter()
                    .next()
                    .map(|e| e.filename)
                    .ok_or_else(|| AppError::not_found("notFound", "Remote path could not be resolved."))
            }
            SSH_FXP_STATUS => {
                let st = decode_status(&payload)?;
                if st.req_id != id {
                    return Err(AppError::unavailable("invalidSftpPacket", "SFTP realpath status ID mismatch."));
                }
                Err(sftp_status_to_error(&st))
            }
            _ => Err(AppError::unavailable("invalidSftpPacket", format!("Expected SFTP NAME, got type {ty}."))),
        }
    }

    pub async fn lstat(&mut self, path: &str) -> AppResult<SftpAttrs> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(8 + path.len());
        wb.push_u32(id);
        wb.push_str(path);
        write_packet(&mut self.writer, SSH_FXP_LSTAT, &wb.into_inner()).await?;
        self.expect_attrs(id).await
    }

    pub async fn stat(&mut self, path: &str) -> AppResult<SftpAttrs> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(8 + path.len());
        wb.push_u32(id);
        wb.push_str(path);
        write_packet(&mut self.writer, SSH_FXP_STAT, &wb.into_inner()).await?;
        self.expect_attrs(id).await
    }

    pub async fn fstat(&mut self, handle: &[u8]) -> AppResult<SftpAttrs> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(8 + handle.len());
        wb.push_u32(id);
        wb.push_bytes(handle);
        write_packet(&mut self.writer, SSH_FXP_FSTAT, &wb.into_inner()).await?;
        self.expect_attrs(id).await
    }

    pub async fn setstat(&mut self, path: &str, attrs: &SftpAttrs) -> AppResult<()> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(32 + path.len());
        wb.push_u32(id);
        wb.push_str(path);
        wb.push_attrs(attrs);
        write_packet(&mut self.writer, SSH_FXP_SETSTAT, &wb.into_inner()).await?;
        self.expect_status(id).await
    }

    pub async fn open(&mut self, path: &str, flags: u32, mode: Option<u32>) -> AppResult<Vec<u8>> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(24 + path.len());
        wb.push_u32(id);
        wb.push_str(path);
        wb.push_u32(flags);
        wb.push_attrs(&SftpAttrs { permissions: mode, ..Default::default() });
        write_packet(&mut self.writer, SSH_FXP_OPEN, &wb.into_inner()).await?;
        self.expect_handle(id).await
    }

    pub async fn close(&mut self, handle: &[u8]) -> AppResult<()> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(8 + handle.len());
        wb.push_u32(id);
        wb.push_bytes(handle);
        write_packet(&mut self.writer, SSH_FXP_CLOSE, &wb.into_inner()).await?;
        self.expect_status(id).await
    }

    pub async fn fsync(&mut self, handle: &[u8]) -> AppResult<()> {
        if !self.supports_fsync {
            return Ok(());
        }
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(32 + handle.len());
        wb.push_u32(id);
        wb.push_str("fsync@openssh.com");
        wb.push_bytes(handle);
        write_packet(&mut self.writer, SSH_FXP_EXTENDED, &wb.into_inner()).await?;
        self.expect_status(id).await
    }

    pub async fn opendir(&mut self, path: &str) -> AppResult<Vec<u8>> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(8 + path.len());
        wb.push_u32(id);
        wb.push_str(path);
        write_packet(&mut self.writer, SSH_FXP_OPENDIR, &wb.into_inner()).await?;
        self.expect_handle(id).await
    }

    pub async fn readdir_all(&mut self, path: &str, max_entries: usize) -> AppResult<(Vec<SftpDirEntry>, bool)> {
        let handle = self.opendir(path).await?;
        let mut out = Vec::new();
        let mut truncated = false;
        loop {
            let id = self.alloc_id();
            let mut wb = WireBuf::with_capacity(8 + handle.len());
            wb.push_u32(id);
            wb.push_bytes(&handle);
            write_packet(&mut self.writer, SSH_FXP_READDIR, &wb.into_inner()).await?;
            let (ty, payload) = read_packet(&mut self.reader, false).await?;
            match ty {
                SSH_FXP_NAME => {
                    let (rid, batch) = decode_names(&payload)?;
                    if rid != id {
                        let _ = self.close(&handle).await;
                        return Err(AppError::unavailable("invalidSftpPacket", "SFTP readdir ID mismatch."));
                    }
                    if batch.is_empty() {
                        break;
                    }
                    for entry in batch {
                        if entry.filename == "." || entry.filename == ".." {
                            continue;
                        }
                        if validate_remote_segment(&entry.filename).is_err() {
                            let _ = self.close(&handle).await;
                            return Err(AppError::unavailable(
                                "invalidSftpPacket",
                                "Remote SFTP server returned an unsafe directory entry name.",
                            ));
                        }
                        if out.len() >= max_entries {
                            truncated = true;
                            break;
                        }
                        out.push(entry);
                    }
                    if truncated {
                        break;
                    }
                }
                SSH_FXP_STATUS => {
                    let st = decode_status(&payload)?;
                    if st.req_id != id {
                        let _ = self.close(&handle).await;
                        return Err(AppError::unavailable("invalidSftpPacket", "SFTP readdir status ID mismatch."));
                    }
                    if st.code == SSH_FX_EOF {
                        break;
                    }
                    let _ = self.close(&handle).await;
                    return Err(sftp_status_to_error(&st));
                }
                _ => {
                    let _ = self.close(&handle).await;
                    return Err(AppError::unavailable("invalidSftpPacket", "Unexpected packet in SFTP READDIR."));
                }
            }
        }
        let _ = self.close(&handle).await;
        Ok((out, truncated))
    }

    pub async fn mkdir(&mut self, path: &str, mode: u32) -> AppResult<()> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(24 + path.len());
        wb.push_u32(id);
        wb.push_str(path);
        wb.push_attrs(&SftpAttrs { permissions: Some(mode), ..Default::default() });
        write_packet(&mut self.writer, SSH_FXP_MKDIR, &wb.into_inner()).await?;
        self.expect_status(id).await
    }

    pub async fn remove(&mut self, path: &str) -> AppResult<()> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(8 + path.len());
        wb.push_u32(id);
        wb.push_str(path);
        write_packet(&mut self.writer, SSH_FXP_REMOVE, &wb.into_inner()).await?;
        self.expect_status(id).await
    }

    pub async fn rmdir(&mut self, path: &str) -> AppResult<()> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(8 + path.len());
        wb.push_u32(id);
        wb.push_str(path);
        write_packet(&mut self.writer, SSH_FXP_RMDIR, &wb.into_inner()).await?;
        self.expect_status(id).await
    }

    pub async fn rename_atomic(&mut self, old_path: &str, new_path: &str, overwrite: bool) -> AppResult<()> {
        if !overwrite {
            if self.lstat(new_path).await.is_ok() {
                return Err(AppError::conflict("fileExists", "Remote destination file already exists."));
            }
        } else if let Ok(st) = self.lstat(new_path).await {
            if st.is_dir() {
                return Err(AppError::conflict("fileExists", "Cannot overwrite an existing remote directory."));
            }
            if !self.supports_posix_rename {
                self.remove(new_path).await?;
            }
        }
        let id = self.alloc_id();
        if overwrite && self.supports_posix_rename {
            let mut wb = WireBuf::with_capacity(40 + old_path.len() + new_path.len());
            wb.push_u32(id);
            wb.push_str("posix-rename@openssh.com");
            wb.push_str(old_path);
            wb.push_str(new_path);
            write_packet(&mut self.writer, SSH_FXP_EXTENDED, &wb.into_inner()).await?;
        } else {
            let mut wb = WireBuf::with_capacity(16 + old_path.len() + new_path.len());
            wb.push_u32(id);
            wb.push_str(old_path);
            wb.push_str(new_path);
            write_packet(&mut self.writer, SSH_FXP_RENAME, &wb.into_inner()).await?;
        }
        self.expect_status(id).await
    }

    pub async fn readlink(&mut self, path: &str) -> AppResult<String> {
        let id = self.alloc_id();
        let mut wb = WireBuf::with_capacity(8 + path.len());
        wb.push_u32(id);
        wb.push_str(path);
        write_packet(&mut self.writer, SSH_FXP_READLINK, &wb.into_inner()).await?;
        let (ty, payload) = read_packet(&mut self.reader, false).await?;
        match ty {
            SSH_FXP_NAME => {
                let (rid, names) = decode_names(&payload)?;
                if rid != id {
                    return Err(AppError::unavailable("invalidSftpPacket", "SFTP readlink ID mismatch."));
                }
                names
                    .into_iter()
                    .next()
                    .map(|n| n.filename)
                    .ok_or_else(|| AppError::unavailable("invalidSftpPacket", "SFTP readlink returned empty name."))
            }
            SSH_FXP_STATUS => {
                let st = decode_status(&payload)?;
                if st.req_id != id {
                    return Err(AppError::unavailable("invalidSftpPacket", "SFTP readlink status ID mismatch."));
                }
                Err(sftp_status_to_error(&st))
            }
            _ => Err(AppError::unavailable("invalidSftpPacket", "Unexpected packet in SFTP READLINK.")),
        }
    }
}
