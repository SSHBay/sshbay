//! Pure-Rust SFTP v3 binary packet codec (zero external SSH crates, `FUT-03` / `ADR-010`).
//! Enforces a strict 256 KiB incoming packet ceiling so malicious or banner-polluted servers
//! cannot trigger unbounded memory allocations.

use crate::error::{AppError, AppResult};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const SFTP_PROTOCOL_VERSION: u32 = 3;
pub const MAX_SFTP_PACKET_BYTES: usize = 256 * 1024;
pub const SFTP_IO_TIMEOUT: Duration = Duration::from_secs(30);

pub const SSH_FXP_INIT: u8 = 1;
pub const SSH_FXP_VERSION: u8 = 2;
pub const SSH_FXP_OPEN: u8 = 3;
pub const SSH_FXP_CLOSE: u8 = 4;
pub const SSH_FXP_READ: u8 = 5;
pub const SSH_FXP_WRITE: u8 = 6;
pub const SSH_FXP_LSTAT: u8 = 7;
pub const SSH_FXP_FSTAT: u8 = 8;
pub const SSH_FXP_SETSTAT: u8 = 9;
pub const SSH_FXP_OPENDIR: u8 = 11;
pub const SSH_FXP_READDIR: u8 = 12;
pub const SSH_FXP_REMOVE: u8 = 13;
pub const SSH_FXP_MKDIR: u8 = 14;
pub const SSH_FXP_RMDIR: u8 = 15;
pub const SSH_FXP_REALPATH: u8 = 16;
pub const SSH_FXP_STAT: u8 = 17;
pub const SSH_FXP_RENAME: u8 = 18;
pub const SSH_FXP_READLINK: u8 = 19;
pub const SSH_FXP_STATUS: u8 = 101;
pub const SSH_FXP_HANDLE: u8 = 102;
pub const SSH_FXP_DATA: u8 = 103;
pub const SSH_FXP_NAME: u8 = 104;
pub const SSH_FXP_ATTRS: u8 = 105;
pub const SSH_FXP_EXTENDED: u8 = 200;
pub const SSH_FXP_EXTENDED_REPLY: u8 = 201;

pub const SSH_FX_OK: u32 = 0;
pub const SSH_FX_EOF: u32 = 1;
pub const SSH_FX_NO_SUCH_FILE: u32 = 2;
pub const SSH_FX_PERMISSION_DENIED: u32 = 3;
pub const SSH_FX_FAILURE: u32 = 4;
pub const SSH_FX_BAD_MESSAGE: u32 = 5;
pub const SSH_FX_NO_CONNECTION: u32 = 6;
pub const SSH_FX_CONNECTION_LOST: u32 = 7;
pub const SSH_FX_OP_UNSUPPORTED: u32 = 8;

pub const SSH_FXF_READ: u32 = 0x0000_0001;
pub const SSH_FXF_WRITE: u32 = 0x0000_0002;
pub const SSH_FXF_CREAT: u32 = 0x0000_0008;
pub const SSH_FXF_TRUNC: u32 = 0x0000_0010;
pub const SSH_FXF_EXCL: u32 = 0x0000_0020;

pub const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
pub const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
pub const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
pub const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;
pub const SSH_FILEXFER_ATTR_EXTENDED: u32 = 0x8000_0000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SftpAttrs {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

impl SftpAttrs {
    pub fn file_type(&self) -> u32 {
        self.permissions.unwrap_or(0) & 0o170000
    }

    pub fn is_dir(&self) -> bool {
        self.file_type() == 0o040000
    }

    pub fn is_symlink(&self) -> bool {
        self.file_type() == 0o120000
    }

    pub fn is_regular(&self) -> bool {
        let ft = self.file_type();
        ft == 0o100000 || ft == 0
    }

    pub fn kind_str(&self) -> &'static str {
        if self.is_dir() {
            "dir"
        } else if self.is_symlink() {
            "link"
        } else {
            "file"
        }
    }

    pub fn mode_octal(&self) -> Option<String> {
        self.permissions.map(|m| format!("{:04o}", m & 0o7777))
    }

    pub fn mode_string(&self) -> String {
        let Some(m) = self.permissions else {
            return String::new();
        };
        let lead = match m & 0o170000 {
            0o040000 => 'd',
            0o120000 => 'l',
            _ => '-',
        };
        let mut s = String::with_capacity(10);
        s.push(lead);
        for shift in [6, 3, 0] {
            let bits = (m >> shift) & 7;
            s.push(if bits & 4 != 0 { 'r' } else { '-' });
            s.push(if bits & 2 != 0 { 'w' } else { '-' });
            s.push(if bits & 1 != 0 { 'x' } else { '-' });
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpDirEntry {
    pub filename: String,
    pub longname: String,
    pub attrs: SftpAttrs,
}

#[derive(Debug, Clone)]
pub struct SftpStatus {
    pub req_id: u32,
    pub code: u32,
    pub message: String,
}

pub struct WireBuf {
    buf: Vec<u8>,
}

impl WireBuf {
    pub fn with_capacity(cap: usize) -> Self {
        Self { buf: Vec::with_capacity(cap) }
    }

    pub fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn push_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn push_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn push_bytes(&mut self, data: &[u8]) {
        self.push_u32(data.len() as u32);
        self.buf.extend_from_slice(data);
    }

    pub fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    pub fn push_attrs(&mut self, attrs: &SftpAttrs) {
        let mut flags = 0u32;
        if attrs.size.is_some() { flags |= SSH_FILEXFER_ATTR_SIZE; }
        if attrs.uid.is_some() && attrs.gid.is_some() { flags |= SSH_FILEXFER_ATTR_UIDGID; }
        if attrs.permissions.is_some() { flags |= SSH_FILEXFER_ATTR_PERMISSIONS; }
        if attrs.atime.is_some() || attrs.mtime.is_some() { flags |= SSH_FILEXFER_ATTR_ACMODTIME; }
        self.push_u32(flags);
        if let Some(sz) = attrs.size { self.push_u64(sz); }
        if let (Some(u), Some(g)) = (attrs.uid, attrs.gid) {
            self.push_u32(u);
            self.push_u32(g);
        }
        if let Some(p) = attrs.permissions { self.push_u32(p); }
        if attrs.atime.is_some() || attrs.mtime.is_some() {
            let m = attrs.mtime.unwrap_or(0);
            self.push_u32(attrs.atime.unwrap_or(m));
            self.push_u32(m);
        }
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

pub struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn read_u32(&mut self) -> AppResult<u32> {
        if self.remaining() < 4 {
            return Err(AppError::unavailable("invalidSftpPacket", "Truncated SFTP u32 field."));
        }
        let val = u32::from_be_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(val)
    }

    pub fn read_u64(&mut self) -> AppResult<u64> {
        if self.remaining() < 8 {
            return Err(AppError::unavailable("invalidSftpPacket", "Truncated SFTP u64 field."));
        }
        let val = u64::from_be_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(val)
    }

    pub fn read_bytes(&mut self) -> AppResult<&'a [u8]> {
        let len = self.read_u32()? as usize;
        if len > self.remaining() {
            return Err(AppError::unavailable("invalidSftpPacket", "Truncated SFTP byte slice."));
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    pub fn read_string(&mut self) -> AppResult<String> {
        Ok(String::from_utf8_lossy(self.read_bytes()?).into_owned())
    }

    pub fn read_attrs(&mut self) -> AppResult<SftpAttrs> {
        let flags = self.read_u32()?;
        let mut attrs = SftpAttrs::default();
        if flags & SSH_FILEXFER_ATTR_SIZE != 0 {
            attrs.size = Some(self.read_u64()?);
        }
        if flags & SSH_FILEXFER_ATTR_UIDGID != 0 {
            attrs.uid = Some(self.read_u32()?);
            attrs.gid = Some(self.read_u32()?);
        }
        if flags & SSH_FILEXFER_ATTR_PERMISSIONS != 0 {
            attrs.permissions = Some(self.read_u32()?);
        }
        if flags & SSH_FILEXFER_ATTR_ACMODTIME != 0 {
            attrs.atime = Some(self.read_u32()?);
            attrs.mtime = Some(self.read_u32()?);
        }
        if flags & SSH_FILEXFER_ATTR_EXTENDED != 0 {
            let count = self.read_u32()?;
            if count > 64 {
                return Err(AppError::unavailable(
                    "invalidSftpPacket",
                    "SFTP extended attribute count exceeds 64-entry safety bound.",
                ));
            }
            for _ in 0..count {
                let _ = self.read_bytes()?;
                let _ = self.read_bytes()?;
            }
        }
        Ok(attrs)
    }
}

pub async fn write_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pkt_type: u8,
    payload: &[u8],
) -> AppResult<()> {
    let total_len = payload
        .len()
        .checked_add(1)
        .filter(|&n| n <= MAX_SFTP_PACKET_BYTES)
        .ok_or_else(|| AppError::bad_request("invalidSftpPacket", "Outgoing SFTP packet exceeds size cap."))?;
    let mut frame = Vec::with_capacity(4 + total_len);
    frame.extend_from_slice(&(total_len as u32).to_be_bytes());
    frame.push(pkt_type);
    frame.extend_from_slice(payload);
    match tokio::time::timeout(SFTP_IO_TIMEOUT, writer.write_all(&frame)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(AppError::unavailable("transferIoFailed", format!("SFTP write failed: {e}"))),
        Err(_) => Err(AppError::unavailable("timeout", "SFTP packet write timed out after 30s.")),
    }
}

pub async fn read_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    expecting_version: bool,
) -> AppResult<(u8, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    match tokio::time::timeout(SFTP_IO_TIMEOUT, reader.read_exact(&mut len_buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(AppError::unavailable("sftpStreamClosed", "SFTP stream closed unexpectedly."));
        }
        Ok(Err(e)) => return Err(AppError::unavailable("transferIoFailed", format!("SFTP read failed: {e}"))),
        Err(_) => return Err(AppError::unavailable("timeout", "SFTP packet read timed out after 30s.")),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_SFTP_PACKET_BYTES {
        if expecting_version {
            return Err(AppError::unavailable(
                "sftpBannerPollution",
                "Remote shell startup script printed text before SFTP handshake (packet header exceeded 256 KiB).",
            ));
        }
        return Err(AppError::unavailable(
            "invalidSftpPacket",
            format!("Incoming SFTP packet length ({len}) exceeds 256 KiB security bound."),
        ));
    }
    let mut body = vec![0u8; len];
    match tokio::time::timeout(SFTP_IO_TIMEOUT, reader.read_exact(&mut body)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(AppError::unavailable("transferIoFailed", format!("SFTP body read failed: {e}"))),
        Err(_) => return Err(AppError::unavailable("timeout", "SFTP packet body read timed out after 30s.")),
    }
    let pkt_type = body[0];
    Ok((pkt_type, body[1..].to_vec()))
}

pub fn decode_version(payload: &[u8]) -> AppResult<(u32, BTreeMap<String, String>)> {
    let mut r = WireReader::new(payload);
    let version = r.read_u32()?;
    let mut exts = BTreeMap::new();
    while r.remaining() >= 8 && exts.len() < 64 {
        let name = r.read_string()?;
        let data = r.read_string()?;
        exts.insert(name, data);
    }
    Ok((version, exts))
}

pub fn decode_status(payload: &[u8]) -> AppResult<SftpStatus> {
    let mut r = WireReader::new(payload);
    let req_id = r.read_u32()?;
    let code = r.read_u32()?;
    let message = if r.remaining() >= 4 {
        r.read_string().unwrap_or_default()
    } else {
        String::new()
    };
    Ok(SftpStatus { req_id, code, message })
}

pub fn decode_handle(payload: &[u8]) -> AppResult<(u32, Vec<u8>)> {
    let mut r = WireReader::new(payload);
    let req_id = r.read_u32()?;
    let handle = r.read_bytes()?.to_vec();
    if handle.is_empty() || handle.len() > 256 {
        return Err(AppError::unavailable("invalidSftpPacket", "Invalid SFTP handle length."));
    }
    Ok((req_id, handle))
}

pub fn decode_data(payload: &[u8]) -> AppResult<(u32, Vec<u8>)> {
    let mut r = WireReader::new(payload);
    let req_id = r.read_u32()?;
    let data = r.read_bytes()?.to_vec();
    Ok((req_id, data))
}

pub fn decode_names(payload: &[u8]) -> AppResult<(u32, Vec<SftpDirEntry>)> {
    let mut r = WireReader::new(payload);
    let req_id = r.read_u32()?;
    let count = r.read_u32()? as usize;
    if count > 4096 {
        return Err(AppError::unavailable("invalidSftpPacket", "SFTP NAME packet entry count exceeds bound."));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let filename = r.read_string()?;
        let longname = r.read_string()?;
        let attrs = r.read_attrs()?;
        out.push(SftpDirEntry { filename, longname, attrs });
    }
    Ok((req_id, out))
}

pub fn decode_attrs_reply(payload: &[u8]) -> AppResult<(u32, SftpAttrs)> {
    let mut r = WireReader::new(payload);
    let req_id = r.read_u32()?;
    let attrs = r.read_attrs()?;
    Ok((req_id, attrs))
}

pub fn sftp_status_to_error(status: &SftpStatus) -> AppError {
    let detail = if status.message.trim().is_empty() {
        format!("SFTP error code {}", status.code)
    } else {
        status.message.trim().chars().take(200).collect()
    };
    match status.code {
        SSH_FX_NO_SUCH_FILE => AppError::not_found("notFound", format!("Remote path not found: {detail}")),
        SSH_FX_PERMISSION_DENIED => {
            AppError::forbidden("permissionDenied", format!("Remote permission denied: {detail}"))
        }
        SSH_FX_OP_UNSUPPORTED => {
            AppError::bad_request("unsupportedOperation", format!("Remote SFTP server does not support operation: {detail}"))
        }
        _ => AppError::unavailable("transferIoFailed", format!("Remote SFTP operation failed: {detail}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn packet_roundtrip_and_256kib_banner_bound_enforced() {
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        let mut wb = WireBuf::with_capacity(64);
        wb.push_u32(3);
        wb.push_str("posix-rename@openssh.com");
        wb.push_str("1");
        write_packet(&mut tx, SSH_FXP_VERSION, &wb.into_inner()).await.unwrap();
        let (ty, payload) = read_packet(&mut rx, true).await.unwrap();
        assert_eq!(ty, SSH_FXP_VERSION);
        let (ver, exts) = decode_version(&payload).unwrap();
        assert_eq!(ver, 3);
        assert_eq!(exts.get("posix-rename@openssh.com").map(String::as_str), Some("1"));

        // ASCII shell banner ("Welcome...") decodes as > 256 KiB big-endian length -> sftpBannerPollution.
        let (mut tx2, mut rx2) = tokio::io::duplex(64);
        tx2.write_all(b"Welcome to Ubuntu 24.04\n").await.unwrap();
        let err = read_packet(&mut rx2, true).await.unwrap_err();
        assert_eq!(err.code, "sftpBannerPollution");

        // Post-handshake oversized length -> invalidSftpPacket.
        let (mut tx3, mut rx3) = tokio::io::duplex(64);
        tx3.write_all(&((MAX_SFTP_PACKET_BYTES as u32) + 1).to_be_bytes()).await.unwrap();
        let err3 = read_packet(&mut rx3, false).await.unwrap_err();
        assert_eq!(err3.code, "invalidSftpPacket");
    }

    #[test]
    fn attrs_encoding_roundtrip_and_status_mapping() {
        let attrs = SftpAttrs {
            size: Some(4096),
            uid: Some(1000),
            gid: Some(1000),
            permissions: Some(0o100644),
            atime: Some(1700000000),
            mtime: Some(1700000100),
        };
        let mut wb = WireBuf::with_capacity(64);
        wb.push_u32(7);
        wb.push_attrs(&attrs);
        let (req_id, decoded) = decode_attrs_reply(&wb.into_inner()).unwrap();
        assert_eq!(req_id, 7);
        assert_eq!(decoded, attrs);
        assert_eq!(decoded.mode_string(), "-rw-r--r--");
        assert_eq!(decoded.mode_octal().as_deref(), Some("0644"));
        assert_eq!(sftp_status_to_error(&SftpStatus { req_id: 1, code: SSH_FX_NO_SUCH_FILE, message: "missing".into() }).code, "notFound");
        assert_eq!(sftp_status_to_error(&SftpStatus { req_id: 1, code: SSH_FX_PERMISSION_DENIED, message: "denied".into() }).code, "permissionDenied");
    }
}
