//! Pipelined sliding-window SFTP v3 streaming I/O with short-read gap recovery and
//! bounded RAM usage (`<= 16 * 32 KiB` in-flight, zero 512 MiB file cap).

use crate::error::{AppError, AppResult};
use crate::sftp_session::SftpSession;
use crate::sftp_wire::{
    decode_data, decode_status, read_packet, sftp_status_to_error, write_packet, WireBuf,
    SSH_FXF_READ, SSH_FXP_DATA, SSH_FXP_READ, SSH_FXP_STATUS, SSH_FXP_WRITE, SSH_FX_EOF,
};
use crate::transfer_types::{BandwidthLimiter, CancelReason};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;

pub const SFTP_CHUNK_SIZE: usize = 32 * 1024;
const PIPELINE_WINDOW: usize = 16;

pub(crate) fn cancel_reason_to_err(reason: Result<CancelReason, oneshot::error::RecvError>, direction: &str) -> AppError {
    match reason {
        Ok(CancelReason::LockInterrupt) => AppError::conflict(
            "sessionInterrupted",
            "Transfer interrupted because Windows locked or suspended.",
        ),
        _ => AppError::conflict("transferCancelled", format!("File {direction} was cancelled.")),
    }
}

pub(crate) fn check_cancel(cancel_rx: &mut oneshot::Receiver<CancelReason>, direction: &str) -> AppResult<()> {
    match cancel_rx.try_recv() {
        Ok(reason) => Err(cancel_reason_to_err(Ok(reason), direction)),
        Err(oneshot::error::TryRecvError::Closed) => {
            Err(AppError::conflict("transferCancelled", format!("File {direction} was cancelled.")))
        }
        Err(oneshot::error::TryRecvError::Empty) => Ok(()),
    }
}

impl<W: AsyncWrite + Unpin, R: AsyncRead + Unpin> SftpSession<W, R> {
    /// Pipelined sliding-window upload streaming from `reader` into remote `handle`.
    #[allow(clippy::too_many_arguments)]
    pub async fn write_stream<SR, F>(
        &mut self,
        handle: &[u8],
        start_offset: u64,
        total_bytes: u64,
        reader: &mut SR,
        hasher: &mut Sha256,
        limiter: &BandwidthLimiter,
        cancel_rx: &mut oneshot::Receiver<CancelReason>,
        mut on_progress: F,
    ) -> AppResult<u64>
    where
        SR: AsyncRead + Unpin,
        F: FnMut(u64),
    {
        let mut offset = start_offset;
        let mut acked = start_offset;
        let mut in_flight: VecDeque<(u32, usize)> = VecDeque::with_capacity(PIPELINE_WINDOW);
        let mut buf = vec![0u8; SFTP_CHUNK_SIZE];
        let mut eof = false;
        let mut last_emit = Instant::now();

        while !eof || !in_flight.is_empty() {
            while !eof && in_flight.len() < PIPELINE_WINDOW {
                if let Err(err) = check_cancel(cancel_rx, "upload") {
                    let _ = self.drain_write_acks(&mut in_flight).await;
                    return Err(err);
                }
                let n = match reader.read(&mut buf).await {
                    Ok(n) => n,
                    Err(e) => {
                        let _ = self.drain_write_acks(&mut in_flight).await;
                        return Err(e.into());
                    }
                };
                if n == 0 {
                    eof = true;
                    break;
                }
                limiter.acquire(n).await;
                hasher.update(&buf[..n]);
                let id = self.alloc_id();
                let mut wb = WireBuf::with_capacity(24 + handle.len() + n);
                wb.push_u32(id);
                wb.push_bytes(handle);
                wb.push_u64(offset);
                wb.push_bytes(&buf[..n]);
                if let Err(e) = write_packet(&mut self.writer, SSH_FXP_WRITE, &wb.into_inner()).await {
                    self.stream_dirty = true;
                    return Err(e);
                }
                offset += n as u64;
                in_flight.push_back((id, n));
            }
            if let Some((expected_id, chunk_len)) = in_flight.pop_front() {
                let res = tokio::select! {
                    reason = &mut *cancel_rx => {
                        self.stream_dirty = true;
                        return Err(cancel_reason_to_err(reason, "upload"));
                    }
                    st_res = self.expect_status(expected_id) => st_res,
                };
                if let Err(e) = res {
                    let _ = self.drain_write_acks(&mut in_flight).await;
                    return Err(e);
                }
                acked += chunk_len as u64;
                if last_emit.elapsed().as_millis() >= 90 || acked >= total_bytes {
                    on_progress(acked);
                    last_emit = Instant::now();
                }
            }
        }
        Ok(acked)
    }

    async fn drain_write_acks(&mut self, in_flight: &mut VecDeque<(u32, usize)>) -> AppResult<()> {
        let deadline = Instant::now() + Duration::from_secs(3);
        while let Some((expected_id, _)) = in_flight.pop_front() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                self.stream_dirty = true;
                break;
            }
            match tokio::time::timeout(rem, self.expect_status(expected_id)).await {
                Ok(Ok(())) | Ok(Err(_)) => {}
                Err(_) => {
                    self.stream_dirty = true;
                    break;
                }
            }
        }
        Ok(())
    }

    /// Pipelined sliding-window download streaming from remote `handle` into local `writer`.
    /// Handles SFTP v3 mid-file short reads cleanly by draining stale pipelined packets and
    /// resuming from exact `written` offset so no byte gap can ever occur.
    #[allow(clippy::too_many_arguments)]
    pub async fn read_stream<SW, F>(
        &mut self,
        handle: &[u8],
        start_offset: u64,
        total_bytes: u64,
        writer: &mut SW,
        hasher: &mut Sha256,
        limiter: &BandwidthLimiter,
        cancel_rx: &mut oneshot::Receiver<CancelReason>,
        mut on_progress: F,
    ) -> AppResult<u64>
    where
        SW: AsyncWrite + Unpin,
        F: FnMut(u64),
    {
        if total_bytes == 0 || start_offset >= total_bytes {
            writer.flush().await?;
            on_progress(start_offset.min(total_bytes));
            return Ok(start_offset.min(total_bytes));
        }

        let mut req_offset = start_offset;
        let mut written = start_offset;
        let mut in_flight: VecDeque<(u32, u64, usize)> = VecDeque::with_capacity(PIPELINE_WINDOW);
        let mut last_emit = Instant::now();

        loop {
            while req_offset < total_bytes && in_flight.len() < PIPELINE_WINDOW {
                if let Err(err) = check_cancel(cancel_rx, "download") {
                    self.stream_dirty = !in_flight.is_empty();
                    return Err(err);
                }
                let want = (total_bytes - req_offset).min(SFTP_CHUNK_SIZE as u64) as usize;
                let id = self.alloc_id();
                let mut wb = WireBuf::with_capacity(24 + handle.len());
                wb.push_u32(id);
                wb.push_bytes(handle);
                wb.push_u64(req_offset);
                wb.push_u32(want as u32);
                write_packet(&mut self.writer, SSH_FXP_READ, &wb.into_inner()).await?;
                in_flight.push_back((id, req_offset, want));
                req_offset += want as u64;
            }

            let Some((expected_id, _off, expected_len)) = in_flight.pop_front() else {
                break;
            };
            let pkt = tokio::select! {
                reason = &mut *cancel_rx => {
                    self.stream_dirty = true;
                    return Err(cancel_reason_to_err(reason, "download"));
                }
                res = read_packet(&mut self.reader, false) => res?,
            };
            match pkt.0 {
                SSH_FXP_DATA => {
                    let (rid, data) = decode_data(&pkt.1)?;
                    if rid != expected_id {
                        return Err(AppError::unavailable("invalidSftpPacket", "SFTP read response ID mismatch."));
                    }
                    if data.len() > expected_len {
                        return Err(AppError::unavailable(
                            "invalidSftpPacket",
                            "SFTP server returned more bytes than requested.",
                        ));
                    }
                    if data.is_empty() {
                        self.drain_discard(in_flight.len(), cancel_rx).await?;
                        in_flight.clear();
                        break;
                    }
                    let take = data.len().min((total_bytes - written).min(usize::MAX as u64) as usize);
                    limiter.acquire(take).await;
                    if let Err(e) = writer.write_all(&data[..take]).await {
                        self.stream_dirty = !in_flight.is_empty();
                        return Err(e.into());
                    }
                    hasher.update(&data[..take]);
                    written += take as u64;

                    if written >= total_bytes {
                        self.drain_discard(in_flight.len(), cancel_rx).await?;
                        in_flight.clear();
                        on_progress(written);
                        break;
                    }
                    if data.len() < expected_len {
                        self.drain_discard(in_flight.len(), cancel_rx).await?;
                        in_flight.clear();
                        req_offset = written;
                    }
                    if last_emit.elapsed().as_millis() >= 90 {
                        on_progress(written);
                        last_emit = Instant::now();
                    }
                }
                SSH_FXP_STATUS => {
                    let st = decode_status(&pkt.1)?;
                    if st.req_id != expected_id {
                        return Err(AppError::unavailable("invalidSftpPacket", "SFTP read status ID mismatch."));
                    }
                    if st.code == SSH_FX_EOF {
                        self.drain_discard(in_flight.len(), cancel_rx).await?;
                        in_flight.clear();
                        on_progress(written);
                        break;
                    }
                    self.stream_dirty = !in_flight.is_empty();
                    return Err(sftp_status_to_error(&st));
                }
                other => {
                    return Err(AppError::unavailable("invalidSftpPacket", format!("Unexpected SFTP READ reply {other}.")));
                }
            }
        }
        writer.flush().await?;
        Ok(written)
    }

    async fn drain_discard(
        &mut self,
        count: usize,
        cancel_rx: &mut oneshot::Receiver<CancelReason>,
    ) -> AppResult<()> {
        for _ in 0..count {
            tokio::select! {
                reason = &mut *cancel_rx => {
                    self.stream_dirty = true;
                    return Err(cancel_reason_to_err(reason, "download"));
                }
                res = read_packet(&mut self.reader, false) => {
                    res?;
                }
            }
        }
        Ok(())
    }

    /// Reads an exact byte range `[start, start + len)` from an open remote handle and returns its SHA-256.
    pub async fn read_range_sha256(&mut self, handle: &[u8], start: u64, len: u64) -> AppResult<Option<[u8; 32]>> {
        let mut hasher = Sha256::new();
        let mut off = start;
        let end = start.saturating_add(len);
        while off < end {
            let want = (end - off).min(SFTP_CHUNK_SIZE as u64) as u32;
            let id = self.alloc_id();
            let mut wb = WireBuf::with_capacity(24 + handle.len());
            wb.push_u32(id);
            wb.push_bytes(handle);
            wb.push_u64(off);
            wb.push_u32(want);
            write_packet(&mut self.writer, SSH_FXP_READ, &wb.into_inner()).await?;
            let (ty, payload) = read_packet(&mut self.reader, false).await?;
            match ty {
                SSH_FXP_DATA => {
                    let (rid, chunk) = decode_data(&payload)?;
                    if rid != id || chunk.len() > want as usize {
                        return Err(AppError::unavailable("invalidSftpPacket", "Invalid SFTP resume verification packet."));
                    }
                    if chunk.is_empty() {
                        return Ok(None);
                    }
                    hasher.update(&chunk);
                    off += chunk.len() as u64;
                }
                SSH_FXP_STATUS => {
                    let st = decode_status(&payload)?;
                    if st.req_id != id {
                        return Err(AppError::unavailable("invalidSftpPacket", "SFTP resume status ID mismatch."));
                    }
                    if st.code == SSH_FX_EOF {
                        return Ok(None);
                    }
                    return Err(sftp_status_to_error(&st));
                }
                _ => return Err(AppError::unavailable("invalidSftpPacket", "Unexpected packet during resume check.")),
            }
        }
        Ok(Some(hasher.finalize().into()))
    }

    pub async fn read_bounded_bytes(&mut self, path: &str, max_bytes: usize) -> AppResult<(Vec<u8>, u64, bool)> {
        let st = self.stat(path).await?;
        if st.is_dir() {
            return Err(AppError::bad_request("notAFile", "Selected item is a directory, not a regular file."));
        }
        let total = st.size.unwrap_or(0);
        let handle = self.open(path, SSH_FXF_READ, None).await?;
        let mut out = Vec::with_capacity(total.min(max_bytes as u64) as usize);
        let mut offset = 0u64;
        while out.len() < max_bytes {
            let want = (max_bytes - out.len()).min(SFTP_CHUNK_SIZE) as u32;
            let id = self.alloc_id();
            let mut wb = WireBuf::with_capacity(24 + handle.len());
            wb.push_u32(id);
            wb.push_bytes(&handle);
            wb.push_u64(offset);
            wb.push_u32(want);
            write_packet(&mut self.writer, SSH_FXP_READ, &wb.into_inner()).await?;
            let (ty, payload) = read_packet(&mut self.reader, false).await?;
            match ty {
                SSH_FXP_DATA => {
                    let (rid, chunk) = decode_data(&payload)?;
                    if rid != id {
                        let _ = self.close(&handle).await;
                        return Err(AppError::unavailable("invalidSftpPacket", "SFTP bounded read ID mismatch."));
                    }
                    if chunk.is_empty() {
                        break;
                    }
                    let take = chunk.len().min(max_bytes - out.len());
                    offset += take as u64;
                    out.extend_from_slice(&chunk[..take]);
                }
                SSH_FXP_STATUS => {
                    let s = decode_status(&payload)?;
                    if s.req_id != id {
                        let _ = self.close(&handle).await;
                        return Err(AppError::unavailable("invalidSftpPacket", "SFTP bounded read status ID mismatch."));
                    }
                    if s.code == SSH_FX_EOF {
                        break;
                    }
                    let _ = self.close(&handle).await;
                    return Err(sftp_status_to_error(&s));
                }
                other => {
                    let _ = self.close(&handle).await;
                    return Err(AppError::unavailable("invalidSftpPacket", format!("Unexpected SFTP READ reply {other}.")));
                }
            }
        }
        let _ = self.close(&handle).await;
        let truncated = total > out.len() as u64;
        Ok((out, total, truncated))
    }
}
