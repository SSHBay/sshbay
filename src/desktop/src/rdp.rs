//! Native RDP launcher & 1-click RDP-over-SSH tunnel (-L) session manager (OS-13).
//! Orchestrates pinned OpenSSH -L tunnels, launches `%SystemRoot%\System32\mstsc.exe` with
//! ephemeral user-DACL `.rdp` files, records Activity Log entries, and cleans up on exit or Windows lock.

use crate::action_types::{ChangeOperation, OperationEvent};
use crate::error::{AppError, AppResult};
use crate::extensions::{ExtensionContext, ExtensionRegistry, RdpAuditEvent};
use crate::identity_store::IdentityStore;
use crate::observations::ObservationManager;
use crate::rdp_file::{
    build_hardened_rdp_content_with_extra, describe_end_reason, focus_process_window,
    pick_free_loopback_port, resolve_mstsc_executable, sweep_ephemeral_rdp_dir,
    write_ephemeral_rdp_file,
};
use crate::rdp_store::{RdpProfile, RdpStore};
use crate::snippets::WorkspacePrefs;
use crate::storage::{ServerProfile, Store};
use crate::tunnels::TunnelManager;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::process::Command;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpSessionInfo {
    pub session_id: String,
    pub profile_id: String,
    pub profile_name: String,
    pub bastion_server_id: Option<String>,
    pub bastion_name: Option<String>,
    pub connect_address: String,
    pub target_host: String,
    pub target_port: u16,
    pub local_port: Option<u16>,
    pub tunnel_id: Option<String>,
    pub pid: Option<u32>,
    pub started_at: String,
}

struct ActiveRdpSession {
    info: RdpSessionInfo,
    kill_tx: Option<oneshot::Sender<&'static str>>,
}

fn build_rdp_operation(
    session_id: &str,
    profile: &RdpProfile,
    bastion: Option<&ServerProfile>,
    connect_address: &str,
    detail: String,
) -> ChangeOperation {
    let now = Utc::now().to_rfc3339();
    ChangeOperation {
        id: format!("rdp-{session_id}"),
        plan_id: format!("rdp-plan-{session_id}"),
        server_id: bastion.map(|b| b.id.clone()).unwrap_or_else(|| "__direct_rdp__".into()),
        generation: bastion.map(|b| b.generation).unwrap_or(1),
        policy_revision: bastion.map(|b| b.policy_revision).unwrap_or(1),
        display_name: bastion.map(|b| b.display_name.clone()).unwrap_or_else(|| profile.name.clone()),
        alias: bastion.map(|b| b.alias.clone()).unwrap_or_else(|| "direct-rdp".into()),
        endpoint: connect_address.to_string(),
        account: profile.username.clone().unwrap_or_else(|| "CredSSP".into()),
        host_key: bastion
            .and_then(|b| b.target.as_ref().map(|t| t.host_key.clone()))
            .unwrap_or_else(|| "strict-nla-tls".into()),
        kind: "rdpSession".into(),
        targets: vec![format!("{} ({}:{})", profile.name, profile.target_host, profile.target_port)],
        status: "running".into(),
        updated_at: now.clone(),
        events: vec![OperationEvent { status: "running".into(), occurred_at: now, detail }],
    }
}

fn persist_op(store: &Store, events_tx: &broadcast::Sender<(String, Value)>, op: &ChangeOperation) {
    if let Ok(payload) = serde_json::to_string(op) {
        let _ = store.save_operation(&op.id, &op.plan_id, &op.server_id, &op.status, &payload);
        let _ = events_tx.send(("operation-changed".into(), json!({ "serverId": op.server_id })));
    }
}

struct LaunchGuard {
    set: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl Drop for LaunchGuard {
    fn drop(&mut self) {
        self.set.lock().unwrap().remove(&self.key);
    }
}

type RdpHooks = (Arc<IdentityStore>, Arc<ExtensionRegistry>, Arc<WorkspacePrefs>);

pub struct RdpManager {
    data_dir: PathBuf,
    store: Arc<Store>,
    rdp_store: Arc<RdpStore>,
    observations: Arc<ObservationManager>,
    tunnels: Arc<TunnelManager>,
    events_tx: broadcast::Sender<(String, Value)>,
    sessions: Arc<Mutex<HashMap<String, ActiveRdpSession>>>,
    launching: Arc<Mutex<HashSet<String>>>,
    teardown_epoch: Mutex<Arc<AtomicU64>>,
    hooks: Mutex<Option<RdpHooks>>,
    tasks: Mutex<Option<Arc<crate::storage_backup::TaskTracker>>>,
}

impl RdpManager {
    pub fn new(
        data_dir: PathBuf,
        store: Arc<Store>,
        rdp_store: Arc<RdpStore>,
        observations: Arc<ObservationManager>,
        tunnels: Arc<TunnelManager>,
        events_tx: broadcast::Sender<(String, Value)>,
    ) -> Self {
        sweep_ephemeral_rdp_dir(&data_dir);
        Self {
            data_dir,
            store,
            rdp_store,
            observations,
            tunnels,
            events_tx,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            launching: Arc::new(Mutex::new(HashSet::new())),
            teardown_epoch: Mutex::new(Arc::new(AtomicU64::new(0))),
            hooks: Mutex::new(None),
            tasks: Mutex::new(None),
        }
    }

    pub fn set_tasks(&self, tasks: Arc<crate::storage_backup::TaskTracker>) {
        *self.tasks.lock().unwrap() = Some(tasks);
    }

    pub fn set_hooks(
        &self,
        identities: Arc<IdentityStore>,
        extensions: Arc<ExtensionRegistry>,
        prefs: Arc<WorkspacePrefs>,
    ) {
        *self.hooks.lock().unwrap() = Some((identities, extensions, prefs));
    }

    pub fn set_teardown_epoch(&self, epoch: Arc<AtomicU64>) {
        *self.teardown_epoch.lock().unwrap() = epoch;
    }

    fn current_epoch(&self) -> u64 {
        self.teardown_epoch.lock().unwrap().load(Ordering::SeqCst)
    }

    pub fn list_sessions(&self) -> Vec<RdpSessionInfo> {
        let mut list: Vec<RdpSessionInfo> = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .map(|s| s.info.clone())
            .collect();
        list.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        list
    }

    pub async fn launch(&self, profile_id: &str) -> AppResult<RdpSessionInfo> {
        let epoch = self.current_epoch();
        if let Some(existing) = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .find(|s| s.info.profile_id == profile_id)
            .map(|s| s.info.clone())
        {
            if let Some(pid) = existing.pid {
                let _ = focus_process_window(pid);
            }
            return Ok(existing);
        }
        if !self.launching.lock().unwrap().insert(profile_id.to_string()) {
            return Err(AppError::conflict("rdpLaunchInProgress", "This RDP profile is already launching."));
        }
        let _launch_guard = LaunchGuard { set: self.launching.clone(), key: profile_id.to_string() };

        let mut profile = self.rdp_store.get_profile(profile_id)?;
        crate::asset_query::check_rdp_launch_allowed(self.store.db_path(), profile_id)?;
        let hooks = self.hooks.lock().unwrap().clone();
        if let (Some(ref id_ref), Some((ref id_store, _, _))) = (&profile.identity_profile_id, &hooks) {
            if let Ok(ident) = id_store.get(id_ref) {
                if ident.kind == "rdp" {
                    if profile.username.is_none() { profile.username = ident.username; }
                    if profile.domain.is_none() { profile.domain = ident.domain; }
                    if ident.auth_mode == "restrictedAdmin" { profile.restricted_admin = true; }
                    if ident.auth_mode == "smartcard" { profile.smartcards = true; }
                }
            }
        }
        let mstsc = resolve_mstsc_executable()?;
        let mut ev_rx = self.events_tx.subscribe();

        let (connect_host, connect_port, local_port, tunnel_id, bastion_profile) =
            if let Some(ref sid) = profile.bastion_server_id {
                let bastion = self.store.get_server(sid)?;
                if self.observations.verified_binding(sid).is_err() {
                    self.observations.connect(sid, bastion.generation).await?;
                }
                let port = if profile.local_port == 0 {
                    pick_free_loopback_port()?
                } else {
                    profile.local_port
                };
                let tun = self
                    .tunnels
                    .start(
                        sid,
                        port,
                        &profile.target_host,
                        profile.target_port,
                        &format!("RDP: {}", profile.name),
                        "local",
                    )
                    .await?;
                ("127.0.0.1".to_string(), port, Some(port), Some(tun.id), Some(bastion))
            } else {
                (profile.target_host.clone(), profile.target_port, None, None, None)
            };

        let session_id = Uuid::new_v4().to_string();
        let (ext_ctx, augment) = match &hooks {
            Some((_, ext, prefs)) => {
                let mut ctx = ExtensionContext::new(self.data_dir.clone(), self.store.clone(), prefs.clone(), self.events_tx.clone());
                if let Some(tasks) = self.tasks.lock().unwrap().clone() {
                    ctx = ctx.with_tasks(tasks);
                }
                let aug = ext.augment_rdp_launch(&ctx, &profile);
                (Some((ctx, ext.clone())), aug)
            }
            None => (None, Default::default()),
        };
        let content = match build_hardened_rdp_content_with_extra(&profile, &connect_host, connect_port, &augment.extra_directives) {
            Ok(c) => c,
            Err(e) => {
                if let Some(ref tid) = tunnel_id {
                    let _ = self.tunnels.stop(tid);
                }
                return Err(e);
            }
        };
        let rdp_path = match write_ephemeral_rdp_file(&self.data_dir, &session_id, &content) {
            Ok(p) => p,
            Err(e) => {
                if let Some(ref tid) = tunnel_id {
                    let _ = self.tunnels.stop(tid);
                }
                return Err(e);
            }
        };

        let mut cmd = Command::new(&mstsc);
        cmd.arg(&rdp_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_file(&rdp_path);
                if let Some(ref tid) = tunnel_id {
                    let _ = self.tunnels.stop(tid);
                }
                return Err(AppError::unavailable(
                    "rdpLaunchFailed",
                    format!("Could not launch native Remote Desktop (mstsc.exe): {e}"),
                ));
            }
        };
        crate::job_object::assign_child_to_job(child.id());
        if self.current_epoch() != epoch {
            let _ = child.start_kill();
            let _ = std::fs::remove_file(&rdp_path);
            if let Some(ref tid) = tunnel_id {
                let _ = self.tunnels.stop(tid);
            }
            return Err(AppError::conflict("sessionInterrupted", "Session was cancelled by lock, suspend, or shutdown."));
        }

        let connect_address = format!("{connect_host}:{connect_port}");
        let started_at = Utc::now().to_rfc3339();
        let info = RdpSessionInfo {
            session_id: session_id.clone(),
            profile_id: profile.id.clone(),
            profile_name: profile.name.clone(),
            bastion_server_id: profile.bastion_server_id.clone(),
            bastion_name: bastion_profile.as_ref().map(|b| b.display_name.clone()),
            connect_address: connect_address.clone(),
            target_host: profile.target_host.clone(),
            target_port: profile.target_port,
            local_port,
            tunnel_id: tunnel_id.clone(),
            pid: child.id(),
            started_at,
        };

        let start_detail = match (&bastion_profile, local_port) {
            (Some(b), Some(lp)) => format!(
                "Started native RDP over pinned SSH -L tunnel via {} (127.0.0.1:{lp} -> {}:{}, strict NLA/TLS).",
                b.alias, profile.target_host, profile.target_port
            ),
            _ => format!(
                "Started direct native RDP session to {}:{} (strict NLA/TLS, zero stored passwords).",
                profile.target_host, profile.target_port
            ),
        };
        let mut op = build_rdp_operation(&session_id, &profile, bastion_profile.as_ref(), &connect_address, start_detail);
        persist_op(&self.store, &self.events_tx, &op);
        if let Some((ctx, ext)) = ext_ctx {
            ext.notify_rdp_session_started(ctx, RdpAuditEvent {
                session_id: session_id.clone(),
                profile_id: profile.id.clone(),
                profile_name: profile.name.clone(),
                target_host: profile.target_host.clone(),
                target_port: profile.target_port,
                bastion_alias: bastion_profile.as_ref().map(|b| b.alias.clone()),
                gateway_hostname: augment.gateway_label,
                username: profile.username.clone(),
                auth_level: profile.auth_level,
                drive_redirection: profile.drive_redirection,
                started_at: info.started_at.clone(),
            });
        }

        let (kill_tx, kill_rx) = oneshot::channel::<&'static str>();
        {
            let mut guard = self.sessions.lock().unwrap();
            if self.current_epoch() != epoch {
                drop(guard);
                let _ = child.start_kill();
                let _ = std::fs::remove_file(&rdp_path);
                if let Some(ref tid) = tunnel_id {
                    let _ = self.tunnels.stop(tid);
                }
                return Err(AppError::conflict("sessionInterrupted", "Session was cancelled by lock, suspend, or shutdown."));
            }
            guard.insert(session_id.clone(), ActiveRdpSession { info: info.clone(), kill_tx: Some(kill_tx) });
        }
        let _ = self.events_tx.send(("rdp-sessions-changed".into(), json!({ "sessionId": session_id })));

        let rdp_path_early = rdp_path.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            let _ = std::fs::remove_file(&rdp_path_early);
        });

        let sessions_ref = self.sessions.clone();
        let tunnels_ref = self.tunnels.clone();
        let store_ref = self.store.clone();
        let events_ref = self.events_tx.clone();
        let sid_ref = session_id;
        let tasks_ref = self.tasks.lock().unwrap().clone();
        let cleanup_handle = tokio::spawn(async move {
            let reason = tokio::select! {
                res = kill_rx => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    res.unwrap_or("disconnected")
                }
                _ = child.wait() => "window-closed",
                _ = async {
                    if let Some(ref tid) = tunnel_id {
                        if !tunnels_ref.is_active(tid) {
                            return;
                        }
                        loop {
                            match ev_rx.recv().await {
                                Ok((ev, _)) if ev == "tunnels-changed" && !tunnels_ref.is_active(tid) => break,
                                Err(broadcast::error::RecvError::Lagged(_)) if !tunnels_ref.is_active(tid) => break,
                                Err(broadcast::error::RecvError::Closed) => break,
                                _ => continue,
                            }
                        }
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    "tunnel-closed"
                }
            };
            let _ = std::fs::remove_file(&rdp_path);
            let had_tunnel = tunnel_id.is_some();
            if let Some(ref tid) = tunnel_id {
                let _ = tunnels_ref.stop(tid);
            }
            sessions_ref.lock().unwrap().remove(&sid_ref);
            let now = Utc::now().to_rfc3339();
            let final_status = if reason == "tunnel-closed" { "failed" } else { "succeeded" };
            let suffix = if had_tunnel {
                "ephemeral .rdp removed and SSH tunnel closed."
            } else {
                "ephemeral .rdp removed."
            };
            op.status = final_status.into();
            op.updated_at = now.clone();
            op.events.push(OperationEvent {
                status: final_status.into(),
                occurred_at: now,
                detail: format!("{}; {suffix}", describe_end_reason(reason)),
            });
            persist_op(&store_ref, &events_ref, &op);
            let _ = events_ref.send(("rdp-sessions-changed".into(), json!({ "sessionId": sid_ref })));
        });
        if let Some(tracker) = tasks_ref {
            tracker.track_handle(cleanup_handle);
        }

        Ok(info)
    }

    pub fn focus(&self, session_id: &str) -> AppResult<bool> {
        let pid = self
            .sessions
            .lock()
            .unwrap()
            .get(session_id)
            .ok_or_else(|| AppError::not_found("rdpSessionNotFound", "Active RDP session not found."))?
            .info
            .pid;
        Ok(pid.is_some_and(focus_process_window))
    }

    pub fn disconnect(&self, session_id: &str, reason: &'static str) -> AppResult<bool> {
        if let Some(mut sess) = self.sessions.lock().unwrap().remove(session_id) {
            if let Some(tx) = sess.kill_tx.take() {
                let _ = tx.send(reason);
            }
            let _ = self.events_tx.send(("rdp-sessions-changed".into(), json!({ "sessionId": session_id })));
            return Ok(true);
        }
        Ok(false)
    }

    pub fn stop_for_server(&self, server_id: &str) {
        let ids: Vec<String> = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.info.bastion_server_id.as_deref() == Some(server_id))
            .map(|s| s.info.session_id.clone())
            .collect();
        for id in ids {
            let _ = self.disconnect(&id, "server-disconnected");
        }
    }

    pub fn stop_for_profile(&self, profile_id: &str) {
        let ids: Vec<String> = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.info.profile_id == profile_id)
            .map(|s| s.info.session_id.clone())
            .collect();
        for id in ids {
            let _ = self.disconnect(&id, "disconnected");
        }
    }

    pub fn stop_all(&self, reason: &'static str) {
        let ids: Vec<String> = self.sessions.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.disconnect(&id, reason);
        }
        sweep_ephemeral_rdp_dir(&self.data_dir);
    }
}
