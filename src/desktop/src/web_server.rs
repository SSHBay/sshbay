//! PandaCode-style optional local Web Access manager (`Serve in browser`).
//! Off by default; persists config atomically and binds strictly to 127.0.0.1.

use crate::acl::write_atomic;
use crate::error::{AppError, AppResult};
use crate::web_http::{handle_connection, AuthLimiter};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch, Semaphore};

pub const DEFAULT_PORT: u16 = 47_323;
const CONFIG_FILE: &str = "web-server.json";
const MAX_CONNECTIONS: usize = 128;

pub type DispatchFn = Arc<
    dyn Fn(String, Value) -> Pin<Box<dyn Future<Output = AppResult<Value>> + Send>> + Send + Sync,
>;
pub type AssetFn = Arc<dyn Fn(&str) -> Option<Vec<u8>> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebServerConfig {
    pub enabled: bool,
    pub port: u16,
}

impl Default for WebServerConfig {
    fn default() -> Self {
        Self { enabled: false, port: DEFAULT_PORT }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebAccessStatus {
    pub enabled: bool,
    pub running: bool,
    pub configured_port: u16,
    pub active_port: Option<u16>,
    pub bind_address: String,
    pub url: Option<String>,
    pub token: Option<String>,
    pub connected_clients: usize,
    pub last_error: Option<String>,
}

struct RunningServer {
    port: u16,
    token: Arc<Mutex<String>>,
    token_rev_tx: watch::Sender<u64>,
    limiter: Arc<Mutex<AuthLimiter>>,
    clients: Arc<AtomicUsize>,
    stop_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

struct ManagerState {
    config: WebServerConfig,
    running: Option<RunningServer>,
    last_error: Option<String>,
}

pub struct WebAccessManager {
    data_dir: PathBuf,
    web_root: PathBuf,
    asset_loader: Option<AssetFn>,
    events_tx: broadcast::Sender<(String, Value)>,
    state: Mutex<ManagerState>,
    apply_lock: tokio::sync::Mutex<()>,
}

impl WebAccessManager {
    pub fn new(
        data_dir: PathBuf,
        web_root: PathBuf,
        asset_loader: Option<AssetFn>,
        events_tx: broadcast::Sender<(String, Value)>,
    ) -> Self {
        let config = load_config(&data_dir);
        Self {
            data_dir,
            web_root,
            asset_loader,
            events_tx,
            state: Mutex::new(ManagerState { config, running: None, last_error: None }),
            apply_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub async fn start_if_enabled(self: &Arc<Self>, dispatch: DispatchFn) {
        let cfg = self.state.lock().unwrap().config;
        if cfg.enabled {
            let _ = self.apply(true, cfg.port, dispatch).await;
        }
    }

    pub fn status(&self) -> WebAccessStatus {
        let guard = self.state.lock().unwrap();
        let (running, active_port, url, token, clients) = if let Some(ref srv) = guard.running {
            let tok = srv.token.lock().unwrap().clone();
            (
                true,
                Some(srv.port),
                Some(format!("http://127.0.0.1:{}/#token={}", srv.port, tok)),
                Some(tok),
                srv.clients.load(Ordering::Relaxed),
            )
        } else {
            (false, None, None, None, 0)
        };
        WebAccessStatus {
            enabled: guard.config.enabled,
            running,
            configured_port: guard.config.port,
            active_port,
            bind_address: "127.0.0.1".into(),
            url,
            token,
            connected_clients: clients,
            last_error: guard.last_error.clone(),
        }
    }

    pub async fn apply(
        self: &Arc<Self>,
        enabled: bool,
        port: u16,
        dispatch: DispatchFn,
    ) -> AppResult<WebAccessStatus> {
        if enabled && port != 0 && port < 1024 {
            return Err(AppError::bad_request("invalidWebPort", "Web Access port must be 0 (auto) or between 1024 and 65535."));
        }
        let _apply_guard = self.apply_lock.lock().await;
        let cfg = WebServerConfig { enabled, port };
        save_config(&self.data_dir, cfg)?;
        if let Some(prev) = self.stop_inner() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), prev).await;
        }
        {
            let mut guard = self.state.lock().unwrap();
            guard.config = cfg;
            guard.last_error = None;
        }
        if enabled {
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let listener = match TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(err) => {
                    let msg = format!("Could not bind 127.0.0.1:{port}: {err}");
                    let mut guard = self.state.lock().unwrap();
                    guard.config.enabled = false;
                    guard.last_error = Some(msg.clone());
                    let _ = save_config(&self.data_dir, guard.config);
                    return Err(AppError::conflict("webPortUnavailable", msg));
                }
            };
            let actual_port = listener.local_addr()?.port();
            let token = Arc::new(Mutex::new(generate_token()));
            let (token_rev_tx, token_rev_rx) = watch::channel(0u64);
            let limiter = Arc::new(Mutex::new(AuthLimiter::new()));
            let clients = Arc::new(AtomicUsize::new(0));
            let (stop_tx, stop_rx) = watch::channel(false);
            let web_root = self.web_root.clone();
            let asset_loader = self.asset_loader.clone();
            let events_tx = self.events_tx.clone();
            let token_task = token.clone();
            let limiter_task = limiter.clone();
            let clients_task = clients.clone();

            let handle = tokio::spawn(async move {
                serve_loop(listener, actual_port, web_root, asset_loader, token_task, token_rev_rx, limiter_task, clients_task, events_tx, dispatch, stop_rx).await;
            });

            self.state.lock().unwrap().running = Some(RunningServer {
                port: actual_port,
                token,
                token_rev_tx,
                limiter,
                clients,
                stop_tx,
                handle,
            });
        }
        let status = self.status();
        let _ = self.events_tx.send(("web-access-changed".into(), serde_json::to_value(&status).unwrap_or(Value::Null)));
        Ok(status)
    }

    pub fn rotate_token(&self) -> AppResult<WebAccessStatus> {
        {
            let guard = self.state.lock().unwrap();
            if let Some(ref srv) = guard.running {
                *srv.token.lock().unwrap() = generate_token();
                srv.limiter.lock().unwrap().clear();
                let next = srv.token_rev_tx.borrow().wrapping_add(1);
                let _ = srv.token_rev_tx.send(next);
            } else {
                return Err(AppError::bad_request("webAccessDisabled", "Web access is currently off."));
            }
        }
        let status = self.status();
        let _ = self.events_tx.send(("web-access-changed".into(), serde_json::to_value(&status).unwrap_or(Value::Null)));
        Ok(status)
    }

    pub fn stop(&self) {
        let _ = self.stop_inner();
    }

    pub async fn stop_and_wait(&self, timeout: std::time::Duration) {
        let _apply_guard = self.apply_lock.lock().await;
        if let Some(mut handle) = self.stop_inner() {
            if tokio::time::timeout(timeout, &mut handle).await.is_err() {
                handle.abort();
                let _ = handle.await;
            }
        }
    }

    fn stop_inner(&self) -> Option<tokio::task::JoinHandle<()>> {
        if let Some(srv) = self.state.lock().unwrap().running.take() {
            srv.stop_tx.send_replace(true);
            return Some(srv.handle);
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_loop(
    listener: TcpListener,
    port: u16,
    web_root: PathBuf,
    asset_loader: Option<AssetFn>,
    token: Arc<Mutex<String>>,
    token_rev_rx: watch::Receiver<u64>,
    limiter: Arc<Mutex<AuthLimiter>>,
    clients: Arc<AtomicUsize>,
    events_tx: broadcast::Sender<(String, Value)>,
    dispatch: DispatchFn,
    mut stop_rx: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut active_conns: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    loop {
        tokio::select! {
            _ = stop_rx.changed() => { if *stop_rx.borrow() { break; } }
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { continue };
                let Ok(permit) = sem.clone().try_acquire_owned() else { continue };
                active_conns.retain(|h| !h.is_finished());
                let (web_root, asset_loader, token, token_rev_conn, clients, events_tx, dispatch, limiter, stop_conn) = (
                    web_root.clone(), asset_loader.clone(), token.clone(), token_rev_rx.clone(), clients.clone(), events_tx.clone(),
                    dispatch.clone(), limiter.clone(), stop_rx.clone()
                );
                let h = tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_connection(
                        stream, peer.ip(), port, web_root, asset_loader, token, token_rev_conn, clients, events_tx, dispatch, limiter, stop_conn,
                    ).await;
                });
                active_conns.push(h);
            }
        }
    }
    drop(listener);
    let drain_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    for mut h in active_conns {
        let rem = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() || tokio::time::timeout(rem, &mut h).await.is_err() {
            h.abort();
            let _ = h.await;
        }
    }
}

fn load_config(dir: &Path) -> WebServerConfig {
    std::fs::read(dir.join(CONFIG_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_config(dir: &Path, cfg: WebServerConfig) -> AppResult<()> {
    let bytes = serde_json::to_vec_pretty(&cfg)
        .map_err(|e| AppError::internal(format!("Config serialization failed: {e}")))?;
    write_atomic(&dir.join(CONFIG_FILE), &bytes)
}

fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn web_server_enforces_token_host_origin_and_serves_commands() {
        let dir = tempfile::tempdir().unwrap();
        let web = dir.path().join("web");
        std::fs::create_dir_all(&web).unwrap();
        std::fs::write(web.join("index.html"), "<!doctype html><title>ok</title>").unwrap();
        let (tx, _) = broadcast::channel(16);
        let mgr = Arc::new(WebAccessManager::new(dir.path().to_path_buf(), web, None, tx));
        let dispatch: DispatchFn = Arc::new(|cmd, _args| {
            Box::pin(async move { Ok(serde_json::json!({ "echo": cmd })) })
        });
        assert!(!mgr.status().enabled);
        let status = mgr.apply(true, 0, dispatch.clone()).await.unwrap();
        let port = status.active_port.unwrap();
        let tok = status.token.unwrap();

        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 401"));

        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n").await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"));

        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nX-VPS-Token: {tok}\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"));

        let body = r#"{"cmd":"ping","args":{}}"#;
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-VPS-Token: {tok}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200") && resp.contains(r#""echo":"ping""#));

        for desktop_cmd in [
            "detach_tool_pane",
            "focus_detached_pane",
            "dock_tool_pane",
            "commander_download",
            "commander_upload",
            "commander_list_local",
            "commander_preview_local",
            "launch_rdp_session",
            "check_windows_credman_target",
            "open_helper_powershell_console",
            "get_openssh_config_sync_status",
            "preview_openssh_config_sync",
            "apply_openssh_config_sync",
            "remove_openssh_config_sync",
            "set_web_access",
            "restore_schema_backup",
            "delete_schema_backup",
            "confirm_recovery_exit",
            "automation_get_status",
            "automation_set_config",
            "automation_start_pairing",
            "automation_issue_script_token",
            "automation_revoke_client",
        ] {
            let dbody = format!(r#"{{"cmd":"{desktop_cmd}","args":{{}}}}"#);
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(format!("POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-SSHBay-Token: {tok}\r\nContent-Length: {}\r\n\r\n{dbody}", dbody.len()).as_bytes()).await.unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 403") && resp.contains("desktopOnlyCommand"), "expected 403 for {desktop_cmd}, got {resp}");
        }

        // Smuggling / malformed HTTP requests must return 400.
        for bad_req in [
            format!("POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nX-SSHBay-Token: {tok}\r\n\r\n0\r\n\r\n"),
            format!("POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\nX-SSHBay-Token: {tok}\r\n\r\n"),
            format!("POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nBad Header: x\r\n\r\n"),
            format!("POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-SSHBay-Token: {tok}\r\nContent-Length: 99999999999999999999999\r\n\r\n"),
        ] {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(bad_req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 400"), "expected 400, got {resp}");
        }

        let rotated = mgr.rotate_token().unwrap();
        assert_ne!(rotated.token.unwrap(), tok);
        mgr.stop();
    }
}
