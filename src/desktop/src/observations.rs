//! Per-server live observation manager: polling loops, sparkline buffers,
//! SQLite 1-minute rollup recording, and on-demand / post-action refresh.

use crate::asset_query::{get_server_os_family, require_linux_server};
use crate::collector_fence::{capture_ssh_collector_fence, CollectorFence};
use crate::collectors::{collect_workload_logs, WorkloadLogs};
use crate::error::{AppError, AppResult};
use crate::observations_poll::{poll_loop, probe_target_for_os};
pub use crate::observations_types::{
    ConnectionState, LiveServerSnapshot, RdpTeardownHook, SampleHook,
};
pub(crate) use crate::observations_types::{install_live_session, push_ring, LiveSession};
use crate::ssh::{acquire_pinned_known_hosts, resolve_profile_with_identity, SshAliasBinding};
use crate::storage::{ServerProfile, Store, VerifiedTarget};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, Notify};
use tokio::task::JoinHandle;
use uuid::Uuid;

pub struct ObservationManager {
    pub(crate) data_dir: PathBuf,
    pub(crate) store: Arc<Store>,
    pub(crate) events_tx: broadcast::Sender<(String, Value)>,
    pub(crate) sessions: Arc<Mutex<HashMap<String, LiveSession>>>,
    diagnostics: Arc<Mutex<HashMap<String, ConnectionState>>>,
    pub(crate) sample_hook: Mutex<Option<SampleHook>>,
    rdp_teardown_hook: Mutex<Option<RdpTeardownHook>>,
    teardown_epoch: Mutex<Arc<AtomicU64>>,
    next_session_rev: AtomicU64,
}

impl ObservationManager {
    pub fn new(data_dir: PathBuf, store: Arc<Store>, events_tx: broadcast::Sender<(String, Value)>) -> Self {
        Self {
            data_dir,
            store,
            events_tx,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            diagnostics: Arc::new(Mutex::new(HashMap::new())),
            sample_hook: Mutex::new(None),
            rdp_teardown_hook: Mutex::new(None),
            teardown_epoch: Mutex::new(Arc::new(AtomicU64::new(0))),
            next_session_rev: AtomicU64::new(1),
        }
    }

    pub fn set_teardown_epoch(&self, epoch: Arc<AtomicU64>) { *self.teardown_epoch.lock().unwrap() = epoch; }
    fn current_epoch(&self) -> u64 { self.teardown_epoch.lock().unwrap().load(Ordering::SeqCst) }

    pub fn set_sample_hook(&self, hook: SampleHook) {
        *self.sample_hook.lock().unwrap() = Some(hook);
    }

    pub fn set_rdp_teardown_hook(&self, hook: RdpTeardownHook) {
        *self.rdp_teardown_hook.lock().unwrap() = Some(hook);
    }

    pub fn connection_state(&self, server_id: &str) -> ConnectionState {
        if let Some(sess) = self.sessions.lock().unwrap().get(server_id) {
            return sess.connection.clone();
        }
        self.diagnostics
            .lock()
            .unwrap()
            .get(server_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn snapshot(&self, profile: ServerProfile) -> LiveServerSnapshot {
        let guard = self.sessions.lock().unwrap();
        if let Some(sess) = guard.get(&profile.id) {
            LiveServerSnapshot {
                profile,
                connection: sess.connection.clone(),
                metrics: sess.metrics.clone(),
                workloads: sess.workloads.clone(),
                updates: sess.updates.clone(),
                cpu_history: sess.cpu_history.iter().copied().collect(),
                memory_history: sess.memory_history.iter().copied().collect(),
                disk_history: sess.disk_history.iter().copied().collect(),
                errors: sess.errors.clone(),
            }
        } else {
            drop(guard);
            let conn = self.connection_state(&profile.id);
            LiveServerSnapshot {
                profile,
                connection: conn,
                metrics: None,
                workloads: None,
                updates: None,
                cpu_history: vec![],
                memory_history: vec![],
                disk_history: vec![],
                errors: HashMap::new(),
            }
        }
    }

    pub fn verified_binding(&self, server_id: &str) -> AppResult<(SshAliasBinding, VerifiedTarget, String)> {
        let guard = self.sessions.lock().unwrap();
        let sess = guard
            .get(server_id)
            .ok_or_else(|| AppError::unavailable("serverNotConnected", "Connect this server first."))?;
        let rev = sess.connection.revision.clone().unwrap_or_default();
        Ok((sess.binding.clone(), sess.target.clone(), rev))
    }

    /// Binding, target and the fence this session connected under, for collectors that write results back.
    pub fn verified_session(&self, server_id: &str) -> AppResult<(SshAliasBinding, VerifiedTarget, CollectorFence)> {
        let guard = self.sessions.lock().unwrap();
        let sess = guard
            .get(server_id)
            .ok_or_else(|| AppError::unavailable("serverNotConnected", "Connect this server first."))?;
        Ok((sess.binding.clone(), sess.target.clone(), sess.fence.clone()))
    }

    pub fn session_revision_matches(&self, server_id: &str, expected_rev: u64) -> bool {
        self.sessions
            .lock()
            .unwrap()
            .get(server_id)
            .is_some_and(|s| s.session_rev == expected_rev)
    }

    pub async fn connect(self: &Arc<Self>, server_id: &str, generation: i64) -> AppResult<LiveServerSnapshot> {
        let profile = self.store.get_server(server_id)?;
        if profile.generation != generation {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
        }
        if !profile.access.view {
            return Err(AppError::forbidden("viewDenied", "View access is disabled for this server."));
        }
        let epoch = self.current_epoch();
        self.disconnect(server_id);
        let attempt_id = Uuid::new_v4().to_string();
        {
            let mut diag = self.diagnostics.lock().unwrap();
            diag.insert(
                server_id.to_string(),
                ConnectionState {
                    state: "connecting".into(),
                    revision: Some(attempt_id.clone()),
                    ..Default::default()
                },
            );
        }
        self.emit_change(server_id);

        let session_rev = self.next_session_rev.fetch_add(1, Ordering::SeqCst);
        let pre_fence = match capture_ssh_collector_fence(self.store.db_path(), server_id, session_rev) {
            Ok(f) => f,
            Err(err) => {
                self.record_failure_if_current(server_id, &attempt_id, &err);
                return Err(err);
            }
        };
        let (current_os, needs_os_meta) = crate::asset_store::AssetStore::open(self.store.db_path())
            .and_then(|s| s.get_asset_for_server(server_id))
            .map(|a| {
                let needs_meta = crate::observations_types::needs_os_metadata(&a.os_source, a.os_distro.as_deref());
                (a.os_family, needs_meta)
            })
            .unwrap_or_else(|_| (get_server_os_family(self.store.db_path(), server_id).unwrap_or_else(|_| "unknown".into()), false));

        let binding = match resolve_profile_with_identity(&profile, self.store.db_path()).await {
            Ok(b) => b,
            Err(err) => {
                self.record_failure_if_current(server_id, &attempt_id, &err);
                return Err(err);
            }
        };

        let auth_mode = crate::ssh_auth::get_server_auth_mode(self.store.db_path(), server_id).unwrap_or_default();
        let (probe_lease, _, _) = match crate::ssh_trust_store::acquire_known_endpoint_lease(&self.data_dir, &binding) {
            Ok(v) => v,
            Err(err) => {
                self.record_failure_if_current(server_id, &attempt_id, &err);
                return Err(err);
            }
        };

        let (target, probed_os, effective_os, linux_python_available) = match probe_target_for_os(
            &binding,
            Some(&probe_lease.path),
            auth_mode,
            &current_os,
            needs_os_meta,
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                self.record_failure_if_current(server_id, &attempt_id, &err);
                return Err(err);
            }
        };
        let all_kh = crate::ssh_trust_store::all_known_hosts_for_binding(&self.data_dir, &binding);
        if crate::ssh_hostkey::collect_revoked_fingerprints(&all_kh).contains(&target.host_key) {
            let err = AppError::forbidden(
                "hostKeyRevoked",
                "The presented SSH host key is marked @revoked in known_hosts.",
            );
            self.record_failure_if_current(server_id, &attempt_id, &err);
            return Err(err);
        }

        // Abort if disconnect() or another connect() superseded this attempt while probing.
        {
            let diag = self.diagnostics.lock().unwrap();
            let still_current = diag
                .get(server_id)
                .and_then(|c| c.revision.as_deref())
                == Some(attempt_id.as_str());
            if !still_current {
                return Err(AppError::conflict("connectCancelled", "Connection attempt was cancelled."));
            }
        }

        // CollectorFence Site 1: verify full pre-probe fence atomically and capture live_fence in same txn.
        let (updated_profile, identity_changed, clone_collision, affected_rdp, live_fence) = match self
            .store
            .bind_or_check_target_with_fence(server_id, Some(&pre_fence), &target, probed_os.as_ref())
        {
            Ok(v) => v,
            Err(err) => {
                self.record_failure_if_current(server_id, &attempt_id, &err);
                return Err(err);
            }
        };
        if identity_changed {
            if let Some(hook) = self.rdp_teardown_hook.lock().unwrap().clone() {
                for rid in &affected_rdp {
                    hook(rid);
                }
            }
            let err = AppError::conflict(
                "identityChangedReconnectRequired",
                "Verified host identity changed. Profile generation and identity epoch were incremented; review and reconnect.",
            );
            self.record_failure_if_current(server_id, &attempt_id, &err);
            return Err(err);
        }

        let post_asset_conflicting = crate::asset_store::AssetStore::open(self.store.db_path())
            .and_then(|s| s.get_asset_for_server(server_id))
            .is_ok_and(|a| a.os_source == "conflicting");
        let can_poll_linux = effective_os == "linux" && linux_python_available && !post_asset_conflicting;
        let revision = Uuid::new_v4().to_string();
        let (diagnostic, diagnostic_detail) = if post_asset_conflicting {
            (
                Some("assetIdentityConflict".into()),
                Some(
                    "Connected over SSH, but this asset has conflicting host or OS identities. Terminal and Tunnels remain available; Linux collectors are skipped until resolved in Unified Assets."
                        .into(),
                ),
            )
        } else if effective_os != "linux" {
            (
                Some("unsupportedPlatform".into()),
                Some(format!(
                    "Connected over SSH ({effective_os}). Terminal, SSH Tunnels, and Bastion forwarding are active; Linux collectors are skipped."
                )),
            )
        } else if !linux_python_available {
            (
                Some("pythonUnavailable".into()),
                Some(
                    "Connected over SSH (minimal Linux without /usr/bin/python3). Terminal, SSH Tunnels, and Bastion forwarding are active; Python telemetry collectors are skipped."
                        .into(),
                ),
            )
        } else if clone_collision {
            (
                Some("cloneMachineIdCollision".into()),
                Some("Another managed asset reports the same machine ID. Review assets manually; SSHBay will not auto-merge.".into()),
            )
        } else {
            (None, None)
        };
        let conn = ConnectionState {
            state: "connected".into(),
            revision: Some(revision.clone()),
            host_key: Some(target.host_key.clone()),
            account: Some(target.account.clone()),
            endpoint: Some(target.endpoint.clone()),
            diagnostic,
            diagnostic_detail,
            clone_collision,
        };
        let wake_metrics = Arc::new(Notify::new());
        let wake_workloads = Arc::new(Notify::new());
        let wake_updates = Arc::new(Notify::new());

        let gen = updated_profile.generation;
        let poller_args = (binding.clone(), target.clone(), wake_metrics.clone(), wake_workloads.clone(), wake_updates.clone());
        let (mgr, sid) = (self.clone(), server_id.to_string());
        let session_fence = live_fence.clone();
        let spawn_poller = move || {
            can_poll_linux.then(move || {
                let (b, t, wm, ww, wu) = poller_args;
                tokio::spawn(async move { poll_loop(mgr, sid, live_fence, b, t, wm, ww, wu).await })
            })
        };

        let mut cpu_history = VecDeque::with_capacity(24);
        let mut memory_history = VecDeque::with_capacity(24);
        let mut disk_history = VecDeque::with_capacity(24);
        if can_poll_linux {
            if let Ok(rows) = self.store.read_metric_history(server_id, gen) {
                for row in rows.into_iter().rev().take(24).collect::<Vec<_>>().into_iter().rev() {
                    push_ring(&mut cpu_history, row.cpu);
                    push_ring(&mut memory_history, row.memory);
                    push_ring(&mut disk_history, row.disk);
                }
            }
        }

        {
            let mut diag = self.diagnostics.lock().unwrap();
            if self.current_epoch() != epoch
                || diag.get(server_id).and_then(|c| c.revision.as_deref()) != Some(attempt_id.as_str())
            {
                return Err(AppError::conflict("connectCancelled", "Connection attempt was cancelled."));
            }
            diag.remove(server_id);
            let session = LiveSession {
                session_rev,
                fence: session_fence,
                binding,
                target,
                connection: conn,
                metrics: None,
                workloads: None,
                updates: None,
                cpu_history,
                memory_history,
                disk_history,
                errors: HashMap::new(),
                wake_metrics,
                wake_workloads,
                wake_updates,
                task: None,
            };
            install_live_session(&self.sessions, server_id, session, spawn_poller);
        }
        self.emit_change(server_id);
        Ok(self.snapshot(updated_profile))
    }

    pub fn disconnect(&self, server_id: &str) {
        if let Some(mut sess) = self.sessions.lock().unwrap().remove(server_id) {
            if let Some(handle) = sess.task.take() {
                handle.abort();
            }
        }
        self.diagnostics.lock().unwrap().remove(server_id);
        self.emit_change(server_id);
    }

    pub fn disconnect_if_revision(&self, server_id: &str, expected_rev: u64) {
        let removed = {
            let mut guard = self.sessions.lock().unwrap();
            if guard.get(server_id).is_some_and(|s| s.session_rev == expected_rev) {
                guard.remove(server_id)
            } else {
                None
            }
        };
        if let Some(mut sess) = removed {
            if let Some(handle) = sess.task.take() {
                handle.abort();
            }
            self.diagnostics.lock().unwrap().remove(server_id);
            self.emit_change(server_id);
        }
    }

    pub fn disconnect_all(&self) {
        let _ = self.disconnect_all_handles();
    }

    pub fn disconnect_all_handles(&self) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::new();
        let mut ids: Vec<String> = self.sessions.lock().unwrap().keys().cloned().collect();
        for id in self.diagnostics.lock().unwrap().keys() {
            if !ids.contains(id) { ids.push(id.clone()); }
        }
        for id in ids {
            if let Some(mut sess) = self.sessions.lock().unwrap().remove(&id) {
                if let Some(handle) = sess.task.take() {
                    handle.abort();
                    handles.push(handle);
                }
            }
            self.diagnostics.lock().unwrap().remove(&id);
            self.emit_change(&id);
        }
        handles
    }

    /// Triggers an immediate refresh of metrics, workloads, and/or updates (Fix #6 + post-action refresh).
    pub fn trigger_refresh(&self, server_id: &str, metrics: bool, workloads: bool, updates: bool) {
        if let Some(sess) = self.sessions.lock().unwrap().get(server_id) {
            if metrics {
                sess.wake_metrics.notify_one();
            }
            if workloads {
                sess.wake_workloads.notify_one();
            }
            if updates {
                sess.wake_updates.notify_one();
            }
        }
    }

    pub async fn read_workload_logs(
        &self,
        server_id: &str,
        kind: &str,
        target_id: &str,
        max_lines: u16,
    ) -> AppResult<WorkloadLogs> {
        let profile = self.store.get_server(server_id)?;
        if !profile.access.view {
            return Err(AppError::forbidden("viewDenied", "View permission is required to read logs."));
        }
        require_linux_server(self.store.db_path(), server_id, "Workload logs")?;
        let (binding, target) = crate::commander_types::verified_fresh_binding(self, server_id).await?;
        let lease = acquire_pinned_known_hosts(&self.data_dir, &binding, &target.host_key)?;
        collect_workload_logs(&binding, &lease.path, &target.host_key, kind, target_id, max_lines).await
    }

    fn record_failure_if_current(&self, server_id: &str, attempt_id: &str, err: &AppError) {
        let mut diag = self.diagnostics.lock().unwrap();
        if diag.get(server_id).and_then(|c| c.revision.as_deref()) != Some(attempt_id) {
            return;
        }
        diag.insert(
            server_id.to_string(),
            ConnectionState {
                state: "unavailable".into(),
                diagnostic: Some(err.code.clone()),
                diagnostic_detail: Some(err.message.clone()),
                ..Default::default()
            },
        );
        drop(diag);
        self.emit_change(server_id);
    }

    pub(crate) fn emit_change(&self, server_id: &str) {
        let _ = self
            .events_tx
            .send(("snapshot-changed".into(), json!({ "serverId": server_id })));
    }
}
