//! HTTP & WebSocket connection handling, security guards, and static asset serving for Web Access.

use crate::web_server::{AssetFn, DispatchFn};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, watch};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

struct PrefixedStream {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: TcpStream,
}

impl tokio::io::AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let slice = &self.prefix.get_ref()[pos..];
        if !slice.is_empty() {
            let take = slice.len().min(buf.remaining());
            buf.put_slice(&slice[..take]);
            self.prefix.set_position((pos + take) as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixedStream {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const MAX_HEAD: usize = 32 * 1024;
const MAX_BODY: usize = 2 * 1024 * 1024;
const MAX_FAILURES: u32 = 20;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct AuthLimiter {
    entries: HashMap<IpAddr, (u32, Instant)>,
}

impl AuthLimiter {
    pub fn new() -> Self {
        Self { entries: HashMap::new() }
    }

    pub fn is_blocked(&mut self, ip: IpAddr) -> bool {
        if let Some((count, start)) = self.entries.get(&ip) {
            if start.elapsed() > FAILURE_WINDOW {
                self.entries.remove(&ip);
                return false;
            }
            return *count >= MAX_FAILURES;
        }
        false
    }

    pub fn record_failure(&mut self, ip: IpAddr) {
        if self.entries.len() >= 1024 {
            self.entries.retain(|_, (_, s)| s.elapsed() <= FAILURE_WINDOW);
        }
        let entry = self.entries.entry(ip).or_insert((0, Instant::now()));
        if entry.1.elapsed() > FAILURE_WINDOW {
            *entry = (1, Instant::now());
        } else {
            entry.0 = entry.0.saturating_add(1);
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn is_loopback_host(host: &str, port: u16) -> bool {
    let host = host.trim();
    host.eq_ignore_ascii_case(&format!("127.0.0.1:{port}"))
        || host.eq_ignore_ascii_case(&format!("localhost:{port}"))
        || host.eq_ignore_ascii_case(&format!("[::1]:{port}"))
}

fn is_same_origin(origin: Option<&str>, port: u16) -> bool {
    match origin {
        None => true,
        Some(orig) => {
            orig.eq_ignore_ascii_case(&format!("http://127.0.0.1:{port}"))
                || orig.eq_ignore_ascii_case(&format!("http://localhost:{port}"))
                || orig.eq_ignore_ascii_case(&format!("http://[::1]:{port}"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_connection(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    port: u16,
    web_root: PathBuf,
    asset_loader: Option<AssetFn>,
    token: Arc<Mutex<String>>,
    mut token_rev_rx: watch::Receiver<u64>,
    clients: Arc<AtomicUsize>,
    events_tx: broadcast::Sender<(String, Value)>,
    dispatch: DispatchFn,
    limiter: Arc<Mutex<AuthLimiter>>,
    mut stop_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(pos + 4);
            }
            if buf.len() >= MAX_HEAD {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "header too large"));
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "head timeout"))??;

    let head_str = std::str::from_utf8(&buf[..head_end]).unwrap_or("");
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let req_parts: Vec<&str> = req_line.split_whitespace().collect();
    if req_parts.len() != 3 || !matches!(req_parts[2], "HTTP/1.1" | "HTTP/1.0") {
        return write_json(&mut stream, 400, r#"{"code":"malformedRequest"}"#, port).await;
    }
    let method = req_parts[0];
    let path = req_parts[1].split('?').next().unwrap_or("/");

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = line.split_once(':') else {
            return write_json(&mut stream, 400, r#"{"code":"malformedHeader"}"#, port).await;
        };
        if raw_k.is_empty() || raw_k.chars().any(char::is_whitespace) {
            return write_json(&mut stream, 400, r#"{"code":"malformedHeader"}"#, port).await;
        }
        let key = raw_k.to_ascii_lowercase();
        if key == "transfer-encoding" {
            return write_json(&mut stream, 400, r#"{"code":"unsupportedTransferEncoding"}"#, port).await;
        }
        if matches!(key.as_str(), "host" | "content-length") && headers.contains_key(&key) {
            return write_json(&mut stream, 400, r#"{"code":"duplicateHeader"}"#, port).await;
        }
        headers.insert(key, raw_v.trim().to_string());
    }

    if !is_loopback_host(headers.get("host").map(String::as_str).unwrap_or(""), port) {
        return write_json(&mut stream, 403, r#"{"code":"invalidHost"}"#, port).await;
    }

    if method == "GET"
        && path == "/api/events"
        && headers.get("upgrade").map(|v| v.eq_ignore_ascii_case("websocket")).unwrap_or(false)
    {
        if !is_same_origin(headers.get("origin").map(String::as_str), port) {
            return write_json(&mut stream, 403, r#"{"code":"invalidOrigin"}"#, port).await;
        }
        if limiter.lock().unwrap().is_blocked(peer_ip) {
            return write_json(&mut stream, 429, r#"{"code":"rateLimited"}"#, port).await;
        }
        let Some(ws_key) = headers.get("sec-websocket-key") else {
            return write_json(&mut stream, 400, r#"{"code":"missingWsKey"}"#, port).await;
        };
        let accept = derive_accept_key(ws_key.as_bytes());
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).await?;
        let trailing = buf[head_end..].to_vec();
        let ws_cfg = WebSocketConfig::default()
            .max_message_size(Some(64 * 1024))
            .max_frame_size(Some(64 * 1024));
        let prefixed = PrefixedStream { prefix: std::io::Cursor::new(trailing), inner: stream };
        let mut ws = WebSocketStream::from_raw_socket(prefixed, Role::Server, Some(ws_cfg)).await;
        let auth_ok = tokio::time::timeout(Duration::from_secs(10), async {
            if let Some(Ok(Message::Text(text))) = ws.next().await {
                if let Ok(val) = serde_json::from_str::<Value>(&text) {
                    if val.get("type").and_then(Value::as_str) == Some("auth") {
                        let supplied = val.get("token").and_then(Value::as_str).unwrap_or("");
                        let expected = token.lock().unwrap().clone();
                        return constant_time_eq(supplied, &expected);
                    }
                }
            }
            false
        })
        .await
        .unwrap_or(false);

        if !auth_ok {
            limiter.lock().unwrap().record_failure(peer_ip);
            let _ = ws.send(Message::Text(r#"{"type":"unauthorized"}"#.into())).await;
            let _ = ws.close(None).await;
            return Ok(());
        }
        clients.fetch_add(1, Ordering::Relaxed);
        let mut rx = events_tx.subscribe();
        let initial_rev = *token_rev_rx.borrow_and_update();
        let _ = ws.send(Message::Text(r#"{"type":"ready"}"#.into())).await;
        loop {
            tokio::select! {
                _ = stop_rx.changed() => { if *stop_rx.borrow() { break; } }
                _ = token_rev_rx.changed() => {
                    if *token_rev_rx.borrow() != initial_rev {
                        let _ = ws.send(Message::Text(r#"{"type":"unauthorized"}"#.into())).await;
                        break;
                    }
                }
                ev = rx.recv() => {
                    match ev {
                        Ok((name, mut payload)) => {
                            if name == "web-access-changed" {
                                if let Some(obj) = payload.as_object_mut() {
                                    obj.insert("token".into(), Value::Null);
                                    obj.insert("url".into(), Value::Null);
                                }
                            }
                            let msg = serde_json::json!({ "type": "event", "event": name, "payload": payload }).to_string();
                            if ws.send(Message::Text(msg.into())).await.is_err() { break; }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                incoming = ws.next() => {
                    match incoming {
                        Some(Ok(Message::Ping(p))) => { let _ = ws.send(Message::Pong(p)).await; }
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                        _ => {}
                    }
                }
            }
        }
        clients.fetch_sub(1, Ordering::Relaxed);
        let _ = ws.close(None).await;
        return Ok(());
    }

    if method == "POST" && path == "/api/invoke" {
        if !is_same_origin(headers.get("origin").map(String::as_str), port) {
            return write_json(&mut stream, 403, r#"{"code":"invalidOrigin"}"#, port).await;
        }
        if limiter.lock().unwrap().is_blocked(peer_ip) {
            return write_json(&mut stream, 429, r#"{"code":"rateLimited"}"#, port).await;
        }
        let supplied = headers
            .get("x-sshbay-token")
            .or_else(|| headers.get("x-hostward-token"))
            .or_else(|| headers.get("x-vps-token"))
            .map(String::as_str)
            .or_else(|| headers.get("authorization").and_then(|v| v.strip_prefix("Bearer ")))
            .unwrap_or("");
        let expected = token.lock().unwrap().clone();
        if !constant_time_eq(supplied, &expected) {
            limiter.lock().unwrap().record_failure(peer_ip);
            return write_json(&mut stream, 401, r#"{"code":"unauthorized"}"#, port).await;
        }

        let content_len: usize = match headers.get("content-length") {
            None => 0,
            Some(raw) => match raw.parse::<usize>() {
                Ok(n) if n <= MAX_BODY => n,
                Ok(_) => return write_json(&mut stream, 413, r#"{"code":"bodyTooLarge"}"#, port).await,
                Err(_) => return write_json(&mut stream, 400, r#"{"code":"invalidContentLength"}"#, port).await,
            },
        };
        let mut body = buf[head_end..].to_vec();
        let read_body = tokio::time::timeout(Duration::from_secs(15), async {
            while body.len() < content_len {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "shutdown"));
                        }
                    }
                    res = stream.read(&mut tmp) => {
                        let n = res?;
                        if n == 0 { break; }
                        body.extend_from_slice(&tmp[..n]);
                    }
                }
            }
            Ok::<(), std::io::Error>(())
        })
        .await;
        if read_body.is_err() {
            return write_json(&mut stream, 408, r#"{"code":"bodyTimeout"}"#, port).await;
        }
        read_body.unwrap()?;
        if body.len() < content_len {
            return write_json(&mut stream, 400, r#"{"code":"incompleteBody"}"#, port).await;
        }
        body.truncate(content_len);

        #[derive(Deserialize)]
        struct InvokeBody { cmd: String, #[serde(default)] args: Value }
        let Ok(req) = serde_json::from_slice::<InvokeBody>(&body) else {
            return write_json(&mut stream, 400, r#"{"code":"invalidJson"}"#, port).await;
        };
        if req.cmd.len() > 128 {
            return write_json(&mut stream, 400, r#"{"code":"invalidCommand"}"#, port).await;
        }
        if matches!(
            req.cmd.as_str(),
            "detach_tool_pane"
                | "focus_detached_pane"
                | "dock_tool_pane"
                | "install_app_update"
                | "commander_list_local"
                | "commander_preview_local"
                | "commander_stat_local"
                | "commander_local_mkdir"
                | "commander_local_rename"
                | "commander_local_copy"
                | "commander_local_move"
                | "commander_local_delete"
                | "commander_upload"
                | "commander_download"
                | "download_remote_file"
                | "launch_rdp_session"
                | "focus_rdp_session"
                | "open_windows_credman"
                | "browse_ssh_key_file"
                | "ssh_agent_add_key"
                | "send_wake_on_lan"
                | "discover_putty_sessions"
                | "scan_local_ssh_keys"
                | "set_web_access"
                | "rotate_web_access_token"
                | "open_web_access_in_browser"
                | "open_external_link"
        ) {
            return write_json(
                &mut stream,
                403,
                r#"{"code":"desktopOnlyCommand","message":"Desktop-only operation is blocked in browser Web Access."}"#,
                port,
            )
            .await;
        }
        return match dispatch(req.cmd, req.args).await {
            Ok(val) => write_json(&mut stream, 200, &serde_json::to_string(&val).unwrap_or_else(|_| "null".into()), port).await,
            Err(err) => {
                let status = if err.status == 0 { 400 } else { err.status };
                write_json(&mut stream, status, &serde_json::to_string(&err).unwrap_or_else(|_| r#"{"code":"internalError"}"#.into()), port).await
            }
        };
    }

    if method == "GET" {
        return serve_static(&mut stream, &web_root, asset_loader.as_ref(), path, port).await;
    }
    write_json(&mut stream, 404, r#"{"code":"notFound"}"#, port).await
}

async fn serve_static(
    stream: &mut TcpStream,
    web_root: &Path,
    asset_loader: Option<&AssetFn>,
    path: &str,
    port: u16,
) -> std::io::Result<()> {
    let rel = if path == "/" || path == "/index.html" {
        "index.html"
    } else if path == "/favicon.svg" {
        "favicon.svg"
    } else if let Some(asset) = path.strip_prefix("/assets/") {
        if asset.len() > 160
            || asset.contains("..")
            || !asset.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return write_text(stream, 404, "text/plain", b"Not found", port).await;
        }
        &path[1..]
    } else {
        return write_text(stream, 404, "text/plain", b"Not found", port).await;
    };

    let bytes = if let Some(loader) = asset_loader {
        match loader(rel) {
            Some(b) => b,
            None => match std::fs::read(web_root.join(rel)) {
                Ok(b) => b,
                Err(_) => return write_text(stream, 404, "text/plain", b"Frontend bundle missing", port).await,
            },
        }
    } else {
        match std::fs::read(web_root.join(rel)) {
            Ok(b) => b,
            Err(_) => return write_text(stream, 404, "text/plain", b"Frontend bundle missing", port).await,
        }
    };
    let mime = match Path::new(rel).extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("woff2") => "font/woff2",
        _ => return write_text(stream, 404, "text/plain", b"Unsupported asset", port).await,
    };
    write_text(stream, 200, mime, &bytes, port).await
}

async fn write_json(stream: &mut TcpStream, status: u16, body: &str, port: u16) -> std::io::Result<()> {
    write_text(stream, status, "application/json; charset=utf-8", body.as_bytes(), port).await
}

async fn write_text(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8], port: u16) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden",
        404 => "Not Found", 409 => "Conflict", 413 => "Payload Too Large",
        429 => "Too Many Requests", 503 => "Service Unavailable", _ => "Error",
    };
    let csp = format!(
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws://127.0.0.1:{port} ws://localhost:{port}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"
    );
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: {csp}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}
