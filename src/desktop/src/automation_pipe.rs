//! Local Automation IPC transport (`LocalAutomationTransport` trait seam + Windows Named Pipe
//! framed NDJSON server with tracked connection draining, write timeouts, and hot-spin-free shutdown).

use crate::automation_crypto::{
    canonical_json_bytes, compute_client_request_mac, compute_server_challenge_mac,
    compute_server_response_mac, generate_nonce_hex, validate_nonce_hex, verify_mac_hex,
};
use crate::automation_pipe_pair::handle_pair_handshake;
use crate::automation_types::{
    ClientKind, ClientWireFrame, ServerWireFrame, AUTOMATION_PROTOCOL_VERSION,
};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;

pub const MAX_REQUEST_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_FRAME_BYTES: usize = 1024 * 1024;
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);
pub(crate) const CLI_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const MCP_IDLE_TIMEOUT: Duration = Duration::from_secs(1800);
const MAX_CONCURRENT_PIPE_CONNS: usize = 32;

/// Platform transport seam so Unix Domain Sockets (Milestone 7) can reuse the same handshake & framing.
pub trait LocalAutomationTransport: Send + Sync {
    fn transport_kind(&self) -> &'static str;
    fn endpoint_address(&self) -> String;
}

pub struct NamedPipeTransport {
    pipe_name: String,
}

impl NamedPipeTransport {
    pub fn new(pipe_name: String) -> Self {
        Self { pipe_name }
    }
}

impl LocalAutomationTransport for NamedPipeTransport {
    fn transport_kind(&self) -> &'static str { "windows_named_pipe" }
    fn endpoint_address(&self) -> String { self.pipe_name.clone() }
}

pub(crate) async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> AppResult<Option<String>> {
    let mut buf = Vec::new();
    let res = tokio::time::timeout(timeout, async {
        loop {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                if buf.is_empty() {
                    return Ok::<Option<Vec<u8>>, AppError>(None);
                }
                return Err(AppError::bad_request("invalidFrame", "Unexpected EOF before newline delimiter."));
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                if buf.len() + pos + 1 > max_bytes {
                    return Err(AppError::bad_request("frameTooLarge", "IPC frame exceeded size limit."));
                }
                buf.extend_from_slice(&chunk[..pos]);
                reader.consume(pos + 1);
                return Ok(Some(buf));
            }
            if buf.len() + chunk.len() > max_bytes {
                return Err(AppError::bad_request("frameTooLarge", "IPC frame exceeded size limit."));
            }
            let take = chunk.len();
            buf.extend_from_slice(chunk);
            reader.consume(take);
        }
    })
    .await
    .map_err(|_| AppError::unavailable("timeout", "Timed out waiting for local automation IPC frame."))??;
    let Some(mut bytes) = res else { return Ok(None); };
    if bytes.last() == Some(&b'\r') { bytes.pop(); }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| AppError::bad_request("invalidFrame", "IPC frame was not valid UTF-8."))
}

pub(crate) async fn write_frame<W: AsyncWriteExt + Unpin, T: serde::Serialize>(
    writer: &mut W,
    frame: &T,
    max_bytes: usize,
) -> AppResult<()> {
    let mut line = serde_json::to_vec(frame)
        .map_err(|e| AppError::internal(format!("Could not serialize IPC frame: {e}")))?;
    line.push(b'\n');
    if line.len() > max_bytes {
        return Err(AppError::internal("IPC response exceeded maximum frame size."));
    }
    tokio::time::timeout(REQUEST_TIMEOUT, async {
        writer.write_all(&line).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| AppError::unavailable("timeout", "Timed out writing local automation IPC frame."))??;
    Ok(())
}

pub(crate) async fn watch_signalled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

pub struct PipeServerHandle {
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
    conn_tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl PipeServerHandle {
    pub fn is_finished(&self) -> bool {
        self.task.lock().unwrap().as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(ref h) = *self.task.lock().unwrap() {
            h.abort();
        }
        let mut conns = self.conn_tasks.lock().unwrap();
        for h in conns.drain(..) {
            h.abort();
        }
    }

    pub async fn stop_and_wait(self) {
        let _ = self.shutdown_tx.send(true);
        let accept_task = self.task.lock().unwrap().take();
        if let Some(ref h) = accept_task {
            h.abort();
        }
        let conns: Vec<JoinHandle<()>> = self.conn_tasks.lock().unwrap().drain(..).collect();
        for h in &conns {
            h.abort();
        }
        for h in conns {
            let _ = h.await;
        }
        if let Some(h) = accept_task {
            let _ = h.await;
        }
    }
}

impl Drop for PipeServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(windows)]
pub fn start_named_pipe_server(state: Arc<AppState>, pipe_name: String) -> AppResult<PipeServerHandle> {
    use crate::automation_pipe_win::create_private_named_pipe_server;

    let first_pipe = create_private_named_pipe_server(&pipe_name, true)?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PIPE_CONNS));
    let conn_tasks: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let conn_tasks_loop = conn_tasks.clone();

    let task = tokio::spawn(async move {
        let mut current = first_pipe;
        loop {
            let connect_res = tokio::select! {
                _ = watch_signalled(&mut shutdown_rx) => break,
                res = current.connect() => res,
            };
            if connect_res.is_err() {
                if *shutdown_rx.borrow() { break; }
                // Create replacement handle BEFORE dropping `current` so kernel pipe count never hits 0.
                match create_private_named_pipe_server(&pipe_name, false) {
                    Ok(replacement) => {
                        drop(current);
                        current = replacement;
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    Err(_) => {
                        drop(current);
                        tokio::time::sleep(Duration::from_millis(75)).await;
                        let first_inst = conn_tasks_loop
                            .lock()
                            .unwrap()
                            .iter()
                            .all(JoinHandle::is_finished);
                        match create_private_named_pipe_server(&pipe_name, first_inst) {
                            Ok(p) => { current = p; continue; }
                            Err(e) => {
                                state.automation.set_last_error(Some(e.message));
                                break;
                            }
                        }
                    }
                }
            }
            let connected = current;
            if let Ok(permit) = sem.clone().try_acquire_owned() {
                let st = state.clone();
                let pname = pipe_name.clone();
                let conn_shutdown = shutdown_rx.clone();
                let h = tokio::spawn(async move {
                    let _permit = permit;
                    handle_pipe_connection(st, pname, connected, conn_shutdown).await;
                });
                let mut guard = conn_tasks_loop.lock().unwrap();
                guard.retain(|t| !t.is_finished());
                guard.push(h);
            } else {
                drop(connected);
            }
            let mut next_pipe = None;
            for attempt in 0..3 {
                match create_private_named_pipe_server(&pipe_name, false) {
                    Ok(p) => { next_pipe = Some(p); break; }
                    Err(e) => {
                        if attempt == 2 {
                            state.automation.set_last_error(Some(e.message));
                        } else {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
            match next_pipe {
                Some(p) => current = p,
                None => break,
            }
        }
    });

    Ok(PipeServerHandle { shutdown_tx, task: Mutex::new(Some(task)), conn_tasks })
}

#[cfg(not(windows))]
pub fn start_named_pipe_server(_state: Arc<AppState>, _pipe_name: String) -> AppResult<PipeServerHandle> {
    Err(AppError::unavailable("pipeUnavailable", "Windows Named Pipe automation server is only supported on Windows."))
}

#[cfg(windows)]
async fn handle_pipe_connection(
    state: Arc<AppState>,
    pipe_name: String,
    stream: tokio::net::windows::named_pipe::NamedPipeServer,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    let first_line = tokio::select! {
        _ = watch_signalled(&mut shutdown_rx) => return,
        res = read_bounded_line(&mut reader, MAX_REQUEST_FRAME_BYTES, HANDSHAKE_TIMEOUT) => match res {
            Ok(Some(line)) => line,
            Ok(None) => return,
            Err(err) => {
                let _ = write_frame(&mut write_half, &ServerWireFrame::Error { error: err }, MAX_RESPONSE_FRAME_BYTES).await;
                return;
            }
        }
    };
    let frame: ClientWireFrame = match serde_json::from_str(&first_line) {
        Ok(f) => f,
        Err(_) => {
            let _ = write_frame(&mut write_half, &ServerWireFrame::Error { error: AppError::bad_request("invalidFrame", "Malformed handshake frame.") }, MAX_RESPONSE_FRAME_BYTES).await;
            return;
        }
    };
    if let Err(err) = state.automation.ensure_accepting_connections() {
        let _ = write_frame(&mut write_half, &ServerWireFrame::Error { error: err }, MAX_RESPONSE_FRAME_BYTES).await;
        return;
    }
    match frame {
        ClientWireFrame::PairHello { protocol_version, client_kind, client_slug, client_nonce_hex } => {
            handle_pair_handshake(state, &pipe_name, &mut reader, &mut write_half, &mut shutdown_rx, protocol_version, client_kind, &client_slug, &client_nonce_hex).await;
        }
        ClientWireFrame::Hello { protocol_version, client_kind, client_slug, client_nonce_hex } => {
            handle_auth_session(state, &pipe_name, &mut reader, &mut write_half, &mut shutdown_rx, protocol_version, client_kind, &client_slug, &client_nonce_hex).await;
        }
        _ => {
            let _ = write_frame(&mut write_half, &ServerWireFrame::Error { error: AppError::bad_request("invalidHandshake", "Expected hello or pair_hello frame.") }, MAX_RESPONSE_FRAME_BYTES).await;
        }
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
async fn handle_auth_session<R: AsyncBufReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    state: Arc<AppState>,
    pipe_name: &str,
    reader: &mut R,
    writer: &mut W,
    shutdown_rx: &mut watch::Receiver<bool>,
    protocol_version: u8,
    kind: ClientKind,
    slug: &str,
    client_nonce_hex: &str,
) {
    if protocol_version != AUTOMATION_PROTOCOL_VERSION {
        let _ = write_frame(writer, &ServerWireFrame::Error { error: AppError::bad_request("unsupportedProtocol", "Unsupported automation protocol version.") }, MAX_RESPONSE_FRAME_BYTES).await;
        return;
    }
    if let Err(err) = state.automation.check_auth_failure_budget() {
        let _ = write_frame(writer, &ServerWireFrame::Error { error: err }, MAX_RESPONSE_FRAME_BYTES).await;
        return;
    }
    let client_nonce = match validate_nonce_hex(client_nonce_hex) {
        Ok(n) => n,
        Err(e) => {
            let _ = write_frame(writer, &ServerWireFrame::Error { error: e }, MAX_RESPONSE_FRAME_BYTES).await;
            return;
        }
    };
    let store_bg = state.automation.store().clone();
    let slug_owned = slug.to_string();
    let lookup = tokio::task::spawn_blocking(move || store_bg.find_active_client_with_key(kind, &slug_owned))
        .await
        .unwrap_or_else(|e| Err(AppError::internal(format!("Client key lookup failed: {e}"))));
    let (record, key) = match lookup {
        Ok(pair) => pair,
        Err(e) => {
            state.automation.record_auth_failure();
            state.automation.record_auth_event(None, Some(slug), Some(kind), "auth.hello", "denied", Some(&e.code));
            let _ = write_frame(writer, &ServerWireFrame::Error { error: e }, MAX_RESPONSE_FRAME_BYTES).await;
            return;
        }
    };
    // Register active session BEFORE reading epoch and sending challenge to prevent lock/revocation race.
    let (session_id, mut abort_rx) = state.automation.register_active_session(&record.id, kind);
    if let Err(err) = state.automation.ensure_accepting_connections() {
        state.automation.unregister_active_session(session_id);
        let _ = write_frame(writer, &ServerWireFrame::Error { error: err }, MAX_RESPONSE_FRAME_BYTES).await;
        return;
    }
    let epoch = state.automation.lifecycle_epoch();
    let server_nonce_hex = generate_nonce_hex();
    let Ok(server_nonce) = validate_nonce_hex(&server_nonce_hex) else {
        state.automation.unregister_active_session(session_id);
        return;
    };
    let server_mac = compute_server_challenge_mac(&key, pipe_name, kind, &record.slug, &client_nonce, &server_nonce, epoch);
    if write_frame(
        writer,
        &ServerWireFrame::Challenge {
            protocol_version: AUTOMATION_PROTOCOL_VERSION,
            server_nonce_hex,
            server_mac_hex: hex::encode(server_mac),
            lifecycle_epoch: epoch,
        },
        MAX_RESPONSE_FRAME_BYTES,
    )
    .await
    .is_err()
    {
        state.automation.unregister_active_session(session_id);
        return;
    }

    let idle_timeout = if kind == ClientKind::Mcp { MCP_IDLE_TIMEOUT } else { CLI_IDLE_TIMEOUT };
    let mut last_seq: u64 = 0;

    loop {
        let next_line = tokio::select! {
            _ = watch_signalled(shutdown_rx) => break,
            _ = watch_signalled(&mut abort_rx) => break,
            res = read_bounded_line(reader, MAX_REQUEST_FRAME_BYTES, idle_timeout) => res,
        };
        let line = match next_line {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(err) => {
                let _ = write_frame(writer, &ServerWireFrame::Error { error: err }, MAX_RESPONSE_FRAME_BYTES).await;
                break;
            }
        };
        let parsed_req = match serde_json::from_str::<ClientWireFrame>(&line) {
            Ok(f) => f,
            Err(_) => {
                let _ = write_frame(writer, &ServerWireFrame::Error { error: AppError::bad_request("invalidFrame", "Malformed request frame.") }, MAX_RESPONSE_FRAME_BYTES).await;
                break;
            }
        };
        let ClientWireFrame::Request { seq, capability, args, client_mac_hex } = parsed_req else {
            let _ = write_frame(writer, &ServerWireFrame::Error { error: AppError::bad_request("invalidFrame", "Expected request frame.") }, MAX_RESPONSE_FRAME_BYTES).await;
            break;
        };
        if seq <= last_seq {
            let _ = write_frame(writer, &ServerWireFrame::Error { error: AppError::new(401, "authFailed", "Replayed or out-of-order request sequence number.") }, MAX_RESPONSE_FRAME_BYTES).await;
            break;
        }
        let Ok(args_bytes) = canonical_json_bytes(&args) else { break; };
        let expected_mac = compute_client_request_mac(&key, pipe_name, kind, &record.slug, &client_nonce, &server_nonce, seq, &capability, &args_bytes);
        if !verify_mac_hex(&expected_mac, &client_mac_hex) {
            state.automation.record_auth_failure();
            state.automation.record_auth_event(Some(&record.id), Some(&record.slug), Some(kind), &capability, "denied", Some("authFailed"));
            let _ = write_frame(writer, &ServerWireFrame::Error { error: AppError::new(401, "authFailed", "Request authentication signature is invalid.") }, MAX_RESPONSE_FRAME_BYTES).await;
            break;
        }
        last_seq = seq;

        let dispatch_fut = state.automation.authorize_and_dispatch(state.clone(), &record.id, epoch, seq, &capability, args);
        let (outcome, aborted) = tokio::select! {
            _ = watch_signalled(shutdown_rx) => (Err(AppError::new(401, "sessionInvalidated", "SSHBay Desktop is shutting down.")), true),
            _ = watch_signalled(&mut abort_rx) => (Err(AppError::new(401, "sessionInvalidated", "Automation session was terminated due to revocation, lock, or shutdown.")), true),
            res = dispatch_fut => (res, false),
        };

        let (ok, payload, error, body_val) = match outcome {
            Ok(val) => (true, Some(val.clone()), None, val),
            Err(err) => {
                let err_val = serde_json::to_value(&err).unwrap_or(Value::Null);
                (false, None, Some(err), err_val)
            }
        };
        let Ok(body_bytes) = canonical_json_bytes(&body_val) else { break; };
        let response_mac = compute_server_response_mac(&key, pipe_name, kind, &record.slug, &client_nonce, &server_nonce, seq, ok, &body_bytes);
        let resp_frame = ServerWireFrame::Response { seq, ok, payload, error, response_mac_hex: hex::encode(response_mac) };
        if aborted {
            // Bounded best-effort write of `sessionInvalidated` without racing against already-set abort_rx.
            let _ = tokio::time::timeout(Duration::from_millis(250), write_frame(writer, &resp_frame, MAX_RESPONSE_FRAME_BYTES)).await;
            break;
        }
        let write_res = tokio::select! {
            _ = watch_signalled(shutdown_rx) => break,
            _ = watch_signalled(&mut abort_rx) => break,
            r = write_frame(writer, &resp_frame, MAX_RESPONSE_FRAME_BYTES) => r,
        };
        if write_res.is_err() || *abort_rx.borrow() {
            break;
        }
    }

    state.automation.unregister_active_session(session_id);
}
