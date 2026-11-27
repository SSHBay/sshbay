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
use std::sync::{Arc, Mutex};
use tokio::process::Command;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

const MAX_TUNNELS: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelInfo {
    pub id: String,
    pub server_id: String,
    pub display_name: String,
    pub alias: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub label: String,
    pub active: bool,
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
        }
    }

    pub fn list(&self, server_id: Option<&str>) -> Vec<TunnelInfo> {
        let guard = self.tunnels.lock().unwrap();
        guard
            .values()
            .filter(|t| server_id.is_none_or(|sid| t.info.server_id == sid))
            .map(|t| t.info.clone())
            .collect()
    }

    pub async fn start(
        &self,
        server_id: &str,
        local_port: u16,
        remote_host: &str,
        remote_port: u16,
        label: &str,
    ) -> AppResult<TunnelInfo> {
        if local_port < 1024 {
            return Err(AppError::bad_request("invalidPort", "Local tunnel port must be between 1024 and 65535."));
        }
        if remote_port == 0 {
            return Err(AppError::bad_request("invalidPort", "Remote port must be between 1 and 65535."));
        }
        let remote_host = remote_host.trim();
        if remote_host.is_empty() || !is_valid_host(remote_host) {
            return Err(AppError::bad_request("invalidHost", "Enter a valid remote host (e.g. 127.0.0.1)."));
        }
        let label = label.trim().chars().take(60).collect::<String>();
        let profile = self.store.get_server(server_id)?;
        if !profile.access.view {
            return Err(AppError::forbidden("viewDenied", "View access is required to create SSH tunnels."));
        }
        {
            let guard = self.tunnels.lock().unwrap();
            if guard.len() >= MAX_TUNNELS {
                return Err(AppError::conflict("tunnelQuota", "Maximum concurrent SSH tunnels reached (16)."));
            }
            if guard.values().any(|t| t.info.local_port == local_port) {
                return Err(AppError::conflict("portInUse", format!("Local port {local_port} is already used by an active tunnel.")));
            }
        }

        let (binding, target, _) = self.observations.verified_binding(server_id)?;
        let fresh = resolve_binding(&binding).await?;
        if fresh.account != target.account || fresh.endpoint() != target.endpoint {
            return Err(AppError::conflict("configurationDrift", "OpenSSH alias configuration changed."));
        }
        let lease = acquire_pinned_known_hosts(&self.data_dir, &fresh, &target.host_key)?;
        let ssh = ssh_executable()?;

        let mut cmd = Command::new(ssh);
        for opt in REQUIRED_OPTIONS {
            if *opt == "ClearAllForwardings=yes" {
                continue;
            }
            cmd.arg("-o").arg(opt);
        }
        let kh = lease.path.to_string_lossy().replace('\\', "/");
        cmd.arg("-o").arg(format!("UserKnownHostsFile=\"{kh}\""));
        cmd.arg("-o").arg("GlobalKnownHostsFile=none");
        cmd.arg("-o").arg("ExitOnForwardFailure=yes");
        cmd.arg("-o").arg("ServerAliveInterval=15");
        cmd.arg("-o").arg("ServerAliveCountMax=2");
        cmd.arg("-N");
        cmd.arg("-L").arg(format!("127.0.0.1:{local_port}:{remote_host}:{remote_port}"));
        let mut target_args = Vec::new();
        fresh.push_target_args(&mut target_args);
        cmd.args(target_args);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .env_remove("SSH_ASKPASS")
            .env_remove("SSH_SK_PROVIDER")
            .env("SSH_ASKPASS_REQUIRE", "never");

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not start SSH tunnel process."))?;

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
                format!("SSH tunnel exited immediately (code {}). Verify port {local_port} is free.", status.code().unwrap_or(-1)),
            ));
        }

        let id = Uuid::new_v4().to_string();
        let info = TunnelInfo {
            id: id.clone(),
            server_id: profile.id.clone(),
            display_name: profile.display_name,
            alias: profile.alias,
            local_port,
            remote_host: remote_host.to_string(),
            remote_port,
            label: if label.is_empty() { format!("127.0.0.1:{local_port} -> {remote_host}:{remote_port}") } else { label },
            active: true,
        };
        let (kill_tx, kill_rx) = oneshot::channel();
        self.tunnels.lock().unwrap().insert(
            id.clone(),
            ActiveTunnel { info: info.clone(), kill_tx: Some(kill_tx) },
        );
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

    pub fn stop_all(&self) {
        let ids: Vec<String> = self.tunnels.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.stop(&id);
        }
    }
}
