//! Managed local SSH port-forwarding tunnels (`ssh -N -L 127.0.0.1:<local>:<remoteHost>:<remotePort>`).
//! Always binds strictly to 127.0.0.1 with pinned known_hosts and terminates cleanly on disconnect/exit.

use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, is_valid_host, resolve_binding, ssh_executable, REQUIRED_OPTIONS};
use crate::storage::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::process::Command;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

const MAX_TUNNELS: usize = 16;

fn default_bind_host() -> String {
    "127.0.0.1".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelInfo {
    pub id: String,
    pub server_id: String,
    pub display_name: String,
    pub alias: String,
    #[serde(default = "default_bind_host")]
    pub bind_host: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub mode: String,
    pub label: String,
    pub active: bool,
}

pub fn normalize_tunnel_mode(raw: &str) -> AppResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "local" => Ok("local"),
        "remote" => Ok("remote"),
        "dynamic" => Ok("dynamic"),
        _ => Err(AppError::bad_request(
            "invalidTunnelMode",
            "Tunnel mode must be local (-L), remote (-R), or dynamic (-D).",
        )),
    }
}

pub fn format_tunnel_arg(mode: &str, local_port: u16, remote_host: &str, remote_port: u16) -> (&'static str, String) {
    format_tunnel_arg_on_bind(mode, "127.0.0.1", local_port, remote_host, remote_port)
}

pub fn format_tunnel_arg_on_bind(
    mode: &str,
    bind_host: &str,
    local_port: u16,
    remote_host: &str,
    remote_port: u16,
) -> (&'static str, String) {
    let bind = if crate::rdp_credman::is_allowed_tunnel_loopback(bind_host) {
        bind_host.trim()
    } else {
        "127.0.0.1"
    };
    let host_part = if remote_host.contains(':') && !remote_host.starts_with('[') {
        format!("[{remote_host}]")
    } else {
        remote_host.to_string()
    };
    match mode {
        "remote" => ("-R", format!("127.0.0.1:{remote_port}:{host_part}:{local_port}")),
        "dynamic" => ("-D", format!("{bind}:{local_port}")),
        _ => ("-L", format!("{bind}:{local_port}:{host_part}:{remote_port}")),
    }
}

#[cfg(test)]
fn check_local_port_free(port: u16) -> AppResult<()> {
    check_local_port_free_on("127.0.0.1", port)
}

fn check_local_port_free_on(bind_host: &str, port: u16) -> AppResult<()> {
    let listener = std::net::TcpListener::bind((bind_host, port)).map_err(|e| {
        AppError::conflict(
            "portBusy",
            format!("Local port {bind_host}:{port} is already in use ({e}). Pick another port."),
        )
    })?;
    drop(listener);
    Ok(())
}

struct ActiveTunnel {
    info: TunnelInfo,
    kill_tx: Option<oneshot::Sender<()>>,
}

pub struct TunnelManager {
    data_dir: PathBuf,
    store: Arc<Store>,
    observations: Arc<ObservationManager>,
    events_tx: broadcast::Sender<(String, Value)>,
    tunnels: Arc<Mutex<HashMap<String, ActiveTunnel>>>,
    teardown_epoch: Mutex<Arc<AtomicU64>>,
}

impl TunnelManager {
    pub fn new(
        data_dir: PathBuf,
        store: Arc<Store>,
        observations: Arc<ObservationManager>,
        events_tx: broadcast::Sender<(String, Value)>,
    ) -> Self {
        Self {
            data_dir,
            store,
            observations,
            events_tx,
            tunnels: Arc::new(Mutex::new(HashMap::new())),
            teardown_epoch: Mutex::new(Arc::new(AtomicU64::new(0))),
        }
    }

    pub fn set_teardown_epoch(&self, epoch: Arc<AtomicU64>) {
        *self.teardown_epoch.lock().unwrap() = epoch;
    }

    fn current_epoch(&self) -> u64 {
        self.teardown_epoch.lock().unwrap().load(Ordering::SeqCst)
    }

    pub fn list(&self, server_id: Option<&str>) -> Vec<TunnelInfo> {
        let guard = self.tunnels.lock().unwrap();
        guard
            .values()
            .filter(|t| server_id.is_none_or(|sid| t.info.server_id == sid))
            .map(|t| t.info.clone())
            .collect()
    }

    pub fn is_active(&self, tunnel_id: &str) -> bool {
        self.tunnels.lock().unwrap().contains_key(tunnel_id)
    }

    pub async fn start(
        &self,
        server_id: &str,
        local_port: u16,
        remote_host: &str,
        remote_port: u16,
        label: &str,
        mode: &str,
    ) -> AppResult<TunnelInfo> {
        self.start_on_bind(server_id, "127.0.0.1", local_port, remote_host, remote_port, label, mode).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_on_bind(
        &self,
        server_id: &str,
        bind_host: &str,
        local_port: u16,
        remote_host: &str,
        remote_port: u16,
        label: &str,
        mode: &str,
    ) -> AppResult<TunnelInfo> {
        let bind_host = bind_host.trim();
        if !crate::rdp_credman::is_allowed_tunnel_loopback(bind_host) {
            return Err(AppError::forbidden(
                "unsafeTunnelBind",
                "SSHBay tunnels may bind only to 127.0.0.1 or a dedicated 127.0.x.y loopback IP.",
            ));
        }
        let mode = normalize_tunnel_mode(mode)?;
        if mode == "remote" {
            if local_port == 0 {
                return Err(AppError::bad_request("invalidPort", "Local target port must be between 1 and 65535."));
            }
            if remote_port < 1024 {
                return Err(AppError::bad_request("invalidPort", "Remote bind port must be between 1024 and 65535."));
            }
        } else {
            if local_port < 1024 {
                return Err(AppError::bad_request("invalidPort", "Local tunnel port must be between 1024 and 65535."));
            }
            if mode == "local" && remote_port == 0 {
                return Err(AppError::bad_request("invalidPort", "Remote port must be between 1 and 65535."));
            }
        }
        let clean_host = if mode == "dynamic" {
            "socks5".to_string()
        } else {
            let trimmed = remote_host.trim();
            if trimmed.is_empty() || !is_valid_host(trimmed) {
                return Err(AppError::bad_request("invalidHost", "Enter a valid host (e.g. 127.0.0.1)."));
            }
            if mode == "remote" && trimmed != "127.0.0.1" && !trimmed.eq_ignore_ascii_case("localhost") {
                return Err(AppError::forbidden("unsafeTunnelTarget", "Reverse (-R) tunnels may only forward to local loopback (127.0.0.1 or localhost)."));
            }
            trimmed.to_string()
        };
        let clean_rport = if mode == "dynamic" { 0 } else { remote_port };
        let label = label.trim().chars().take(60).collect::<String>();
        let start_epoch = self.current_epoch();
        let profile = self.store.get_server(server_id)?;
        if !profile.access.view {
            return Err(AppError::forbidden("viewDenied", "View access is required to create SSH tunnels."));
        }
        if (mode == "remote" || mode == "dynamic") && !profile.access.interactive_shell {
            return Err(AppError::forbidden(
                "shellDenied",
                "Enable interactive shell permission before opening remote (-R) or SOCKS5 (-D) tunnels.",
            ));
        }
        {
            let guard = self.tunnels.lock().unwrap();
            if guard.len() >= MAX_TUNNELS {
                return Err(AppError::conflict("tunnelQuota", "Maximum concurrent SSH tunnels reached (16)."));
            }
            if mode != "remote" && guard.values().any(|t| t.info.mode != "remote" && t.info.bind_host == bind_host && t.info.local_port == local_port) {
                return Err(AppError::conflict("portInUse", format!("Local endpoint {bind_host}:{local_port} is already used by an active tunnel.")));
            }
        }
        if mode != "remote" {
            check_local_port_free_on(bind_host, local_port)?;
        }

        let (binding, target, _) = self.observations.verified_binding(server_id)?;
        let fresh = resolve_binding(&binding).await?;
        if fresh.account != target.account || fresh.endpoint() != target.endpoint {
            return Err(AppError::conflict("configurationDrift", "OpenSSH alias configuration changed."));
        }
        let lease = acquire_pinned_known_hosts(&self.data_dir, &fresh, &target.host_key)?;
        let ssh = ssh_executable()?;

        let mut cmd = Command::new(ssh);
        for opt in tunnel_required_options() {
            cmd.arg("-o").arg(opt);
        }
        let kh = lease.path.to_string_lossy().replace('\\', "/");
        cmd.arg("-o").arg(format!("UserKnownHostsFile=\"{kh}\""));
        cmd.arg("-o").arg("GlobalKnownHostsFile=none");
        cmd.arg("-o").arg("ExitOnForwardFailure=yes");
        cmd.arg("-o").arg("ServerAliveInterval=15");
        cmd.arg("-o").arg("ServerAliveCountMax=2");
        let (flag, spec) = format_tunnel_arg_on_bind(mode, bind_host, local_port, &clean_host, clean_rport);
        cmd.arg("-N");
        cmd.arg(flag).arg(&spec);
        let mut target_args = Vec::new();
        fresh.push_target_args_with_lease(&mut target_args, Some(&lease.path))?;
        cmd.args(target_args);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .env_remove("SSH_ASKPASS")
            .env_remove("SSH_SK_PROVIDER")
            .env_remove("OPENSSH_STDIO_MODE")
            .env("SSH_ASKPASS_REQUIRE", "never");

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not start SSH tunnel process."))?;
        crate::job_object::assign_child_to_job(child.id());

        // Continuously drain stderr so the OS pipe buffer can never fill and deadlock long-lived tunnels.
        if let Some(mut stderr) = child.stderr.take() {
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut sink = [0u8; 1024];
                while let Ok(n) = stderr.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }

        // Give ssh 600ms to fail fast if the local port is already bound or auth fails.
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        if let Ok(Some(status)) = child.try_wait() {
            return Err(AppError::unavailable(
                "tunnelFailed",
                format!("SSH tunnel exited immediately (code {}). Verify {bind_host}:{local_port} is free.", status.code().unwrap_or(-1)),
            ));
        }

        let id = Uuid::new_v4().to_string();
        let effective_bind = if mode == "remote" { "127.0.0.1" } else { bind_host };
        let auto_label = match mode {
            "dynamic" => format!("SOCKS5 {effective_bind}:{local_port}"),
            "remote" => format!("Remote 127.0.0.1:{clean_rport} -> {clean_host}:{local_port}"),
            _ => format!("{effective_bind}:{local_port} -> {clean_host}:{clean_rport}"),
        };
        let info = TunnelInfo {
            id: id.clone(),
            server_id: profile.id.clone(),
            display_name: profile.display_name,
            alias: profile.alias,
            bind_host: effective_bind.to_string(),
            local_port,
            remote_host: clean_host,
            remote_port: clean_rport,
            mode: mode.to_string(),
            label: if label.is_empty() { auto_label } else { label },
            active: true,
        };
        let (kill_tx, kill_rx) = oneshot::channel();
        {
            let mut guard = self.tunnels.lock().unwrap();
            let needs_shell = mode == "remote" || mode == "dynamic";
            let latest_ok = self.current_epoch() == start_epoch
                && self
                    .store
                    .get_server(server_id)
                    .is_ok_and(|p| p.access.view && (!needs_shell || p.access.interactive_shell));
            if !latest_ok {
                let _ = child.start_kill();
                return Err(AppError::conflict(
                    "sessionInterrupted",
                    "SSH tunnel cancelled because workspace locked or server permissions changed.",
                ));
            }
            if guard.len() >= MAX_TUNNELS {
                let _ = child.start_kill();
                return Err(AppError::conflict("tunnelQuota", "Maximum concurrent SSH tunnels reached (16)."));
            }
            if mode != "remote" && guard.values().any(|t| t.info.mode != "remote" && t.info.bind_host == bind_host && t.info.local_port == local_port) {
                let _ = child.start_kill();
                return Err(AppError::conflict("portInUse", format!("Local endpoint {bind_host}:{local_port} is already used by an active tunnel.")));
            }
            guard.insert(
                id.clone(),
                ActiveTunnel { info: info.clone(), kill_tx: Some(kill_tx) },
            );
        }
        let tunnels_ref = self.tunnels.clone();
        let events_ref = self.events_tx.clone();
        let sid_ref = profile.id;
        let id_ref = id;
        tokio::spawn(async move {
            let _lease = lease;
            tokio::select! {
                _ = kill_rx => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                }
                _ = child.wait() => {
                    if tunnels_ref.lock().unwrap().remove(&id_ref).is_some() {
                        let _ = events_ref.send(("tunnels-changed".into(), json!({ "serverId": sid_ref })));
                    }
                }
            }
        });
        let _ = self.events_tx.send(("tunnels-changed".into(), json!({ "serverId": server_id })));
        Ok(info)
    }

    pub fn stop(&self, tunnel_id: &str) -> AppResult<()> {
        if let Some(mut t) = self.tunnels.lock().unwrap().remove(tunnel_id) {
            let sid = t.info.server_id.clone();
            if let Some(tx) = t.kill_tx.take() {
                let _ = tx.send(());
            }
            let _ = self.events_tx.send(("tunnels-changed".into(), json!({ "serverId": sid })));
        }
        Ok(())
    }

    pub fn stop_for_server(&self, server_id: &str) {
        let ids: Vec<String> = self
            .tunnels
            .lock()
            .unwrap()
            .values()
            .filter(|t| t.info.server_id == server_id)
            .map(|t| t.info.id.clone())
            .collect();
        for id in ids {
            let _ = self.stop(&id);
        }
    }

    pub fn stop_non_local_for_server(&self, server_id: &str) {
        let ids: Vec<String> = self
            .tunnels
            .lock()
            .unwrap()
            .values()
            .filter(|t| t.info.server_id == server_id && t.info.mode != "local")
            .map(|t| t.info.id.clone())
            .collect();
        for id in ids {
            let _ = self.stop(&id);
        }
    }

    pub fn stop_all(&self) {
        let ids: Vec<String> = self.tunnels.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.stop(&id);
        }
    }
}

fn tunnel_required_options() -> impl Iterator<Item = &'static str> {
    // OpenSSH rejects `-o SessionType=default` combined with `-N` (`exit 255`), and
    // `ClearAllForwardings=yes` would disable the requested `-L`/`-R`/`-D` forward.
    REQUIRED_OPTIONS
        .iter()
        .copied()
        .filter(|opt| !matches!(*opt, "ClearAllForwardings=yes" | "SessionType=default"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_options_omit_session_type_default_and_clear_all_forwardings() {
        let opts: Vec<&str> = tunnel_required_options().collect();
        assert!(!opts.contains(&"SessionType=default"));
        assert!(!opts.contains(&"ClearAllForwardings=yes"));
        assert!(opts.contains(&"BatchMode=yes"));
        assert!(opts.contains(&"StrictHostKeyChecking=yes"));
    }

    #[test]
    fn tunnel_modes_and_loopback_specs_are_validated() {
        assert_eq!(normalize_tunnel_mode("").unwrap(), "local");
        assert_eq!(normalize_tunnel_mode("REMOTE").unwrap(), "remote");
        assert_eq!(normalize_tunnel_mode("dynamic").unwrap(), "dynamic");
        assert!(normalize_tunnel_mode("socks4").is_err());

        assert_eq!(
            format_tunnel_arg("local", 15432, "127.0.0.1", 5432),
            ("-L", "127.0.0.1:15432:127.0.0.1:5432".into())
        );
        assert_eq!(
            format_tunnel_arg("remote", 3000, "127.0.0.1", 18080),
            ("-R", "127.0.0.1:18080:127.0.0.1:3000".into())
        );
        assert_eq!(
            format_tunnel_arg("dynamic", 1080, "socks5", 0),
            ("-D", "127.0.0.1:1080".into())
        );
        assert_eq!(
            format_tunnel_arg_on_bind("local", "127.0.42.19", 13389, "127.0.0.1", 3389),
            ("-L", "127.0.42.19:13389:127.0.0.1:3389".into())
        );
        assert_eq!(
            format_tunnel_arg_on_bind("local", "0.0.0.0", 13389, "127.0.0.1", 3389),
            ("-L", "127.0.0.1:13389:127.0.0.1:3389".into())
        );
    }

    #[test]
    fn local_port_preflight_detects_occupied_loopback_port() {
        let bound = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = bound.local_addr().unwrap().port();
        let err = check_local_port_free(port).unwrap_err();
        assert_eq!(err.code, "portBusy");
        drop(bound);
        check_local_port_free(port).unwrap();
    }
}
