//! Per-server live observation manager: polling loops, sparkline buffers,
//! SQLite 1-minute rollup recording, and on-demand / post-action refresh.

use crate::collectors::{
    collect_workload_logs, probe_host, MetricsSample, UpdatesSample, WorkloadLogs, WorkloadsSample,
};
use crate::error::{AppError, AppResult};
use crate::extensions::MetricAlertEvent;
use crate::observations_poll::poll_loop;
use crate::ssh::{acquire_pinned_known_hosts, resolve_profile_with_identity, SshAliasBinding};
use crate::storage::{ServerProfile, Store, VerifiedTarget};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, Notify};
use tokio::task::JoinHandle;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionState {
    pub state: String,
    pub revision: Option<String>,
    pub host_key: Option<String>,
    pub account: Option<String>,
    pub endpoint: Option<String>,
    pub diagnostic: Option<String>,
    pub diagnostic_detail: Option<String>,
}

impl Default for ConnectionState {
    fn default() -> Self {
        Self {
            state: "disconnected".into(),
            revision: None,
            host_key: None,
            account: None,
            endpoint: None,
            diagnostic: None,
            diagnostic_detail: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveServerSnapshot {
    pub profile: ServerProfile,
    pub connection: ConnectionState,
    pub metrics: Option<MetricsSample>,
    pub workloads: Option<WorkloadsSample>,
    pub updates: Option<UpdatesSample>,
    pub cpu_history: Vec<Option<f64>>,
    pub memory_history: Vec<Option<f64>>,
    pub disk_history: Vec<Option<f64>>,
    pub errors: HashMap<String, String>,
}

pub(crate) struct LiveSession {
    pub(crate) binding: SshAliasBinding,
    pub(crate) target: VerifiedTarget,
    pub(crate) connection: ConnectionState,
    pub(crate) metrics: Option<MetricsSample>,
    pub(crate) workloads: Option<WorkloadsSample>,
    pub(crate) updates: Option<UpdatesSample>,
    pub(crate) cpu_history: VecDeque<Option<f64>>,
    pub(crate) memory_history: VecDeque<Option<f64>>,
    pub(crate) disk_history: VecDeque<Option<f64>>,
    pub(crate) errors: HashMap<String, String>,
    pub(crate) wake_updates: Arc<Notify>,
    pub(crate) wake_workloads: Arc<Notify>,
    pub(crate) wake_metrics: Arc<Notify>,
    pub(crate) task: Option<JoinHandle<()>>,
}

pub type SampleHook = Arc<dyn Fn(MetricAlertEvent) + Send + Sync>;

pub struct ObservationManager {
    pub(crate) data_dir: PathBuf,
    pub(crate) store: Arc<Store>,
    pub(crate) events_tx: broadcast::Sender<(String, Value)>,
    pub(crate) sessions: Arc<Mutex<HashMap<String, LiveSession>>>,
    diagnostics: Arc<Mutex<HashMap<String, ConnectionState>>>,
    pub(crate) sample_hook: Mutex<Option<SampleHook>>,
    teardown_epoch: Mutex<Arc<AtomicU64>>,
}

impl ObservationManager {
    pub fn new(data_dir: PathBuf, store: Arc<Store>, events_tx: broadcast::Sender<(String, Value)>) -> Self {
        Self { data_dir, store, events_tx, sessions: Arc::new(Mutex::new(HashMap::new())), diagnostics: Arc::new(Mutex::new(HashMap::new())), sample_hook: Mutex::new(None), teardown_epoch: Mutex::new(Arc::new(AtomicU64::new(0))) }
    }

    pub fn set_teardown_epoch(&self, epoch: Arc<AtomicU64>) { *self.teardown_epoch.lock().unwrap() = epoch; }
    fn current_epoch(&self) -> u64 { self.teardown_epoch.lock().unwrap().load(Ordering::SeqCst) }

    pub fn set_sample_hook(&self, hook: SampleHook) {
        *self.sample_hook.lock().unwrap() = Some(hook);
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

        let binding = match resolve_profile_with_identity(&profile, self.store.db_path()).await {
            Ok(b) => b,
            Err(err) => {
                self.record_failure_if_current(server_id, &attempt_id, &err);
                return Err(err);
            }
        };
        let identity = match probe_host(&binding, None).await {
            Ok(id) => id,
            Err(err) => {
                self.record_failure_if_current(server_id, &attempt_id, &err);
                return Err(err);
            }
        };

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

        let target = VerifiedTarget {
            host_key: identity.host_key.clone(),
            machine_id: identity.machine_id.clone(),
            account: identity.account.clone(),
            endpoint: binding.endpoint(),
        };
        let (updated_profile, identity_changed) = self.store.bind_or_check_target(server_id, &target)?;
        if identity_changed {
            let err = AppError::conflict(
                "identityChangedReconnectRequired",
                "Verified host identity changed. Profile generation was incremented; review and reconnect.",
            );
            self.record_failure_if_current(server_id, &attempt_id, &err);
            return Err(err);
        }

        let revision = Uuid::new_v4().to_string();
        let conn = ConnectionState {
            state: "connected".into(),
            revision: Some(revision.clone()),
            host_key: Some(target.host_key.clone()),
            account: Some(target.account.clone()),
            endpoint: Some(target.endpoint.clone()),
            diagnostic: None,
            diagnostic_detail: None,
        };
        let wake_metrics = Arc::new(Notify::new());
        let wake_workloads = Arc::new(Notify::new());
        let wake_updates = Arc::new(Notify::new());

        let mgr = self.clone();
        let sid = server_id.to_string();
        let gen = updated_profile.generation;
        let b_clone = binding.clone();
        let t_clone = target.clone();
        let wm = wake_metrics.clone();
        let ww = wake_workloads.clone();
        let wu = wake_updates.clone();

        let task = tokio::spawn(async move {
            poll_loop(mgr, sid, gen, b_clone, t_clone, wm, ww, wu).await;
        });

        let mut cpu_history = VecDeque::with_capacity(24);
        let mut memory_history = VecDeque::with_capacity(24);
        let mut disk_history = VecDeque::with_capacity(24);
        if let Ok(rows) = self.store.read_metric_history(server_id, gen) {
            for row in rows.into_iter().rev().take(24).collect::<Vec<_>>().into_iter().rev() {
                push_ring(&mut cpu_history, row.cpu);
                push_ring(&mut memory_history, row.memory);
                push_ring(&mut disk_history, row.disk);
            }
        }

        {
            let mut diag = self.diagnostics.lock().unwrap();
            if self.current_epoch() != epoch
                || diag.get(server_id).and_then(|c| c.revision.as_deref()) != Some(attempt_id.as_str())
            {
                task.abort();
                return Err(AppError::conflict("connectCancelled", "Connection attempt was cancelled."));
            }
            diag.remove(server_id);
            let mut guard = self.sessions.lock().unwrap();
            if let Some(mut prev) = guard.insert(
                server_id.to_string(),
                LiveSession {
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
                    task: Some(task),
                },
            ) {
                if let Some(handle) = prev.task.take() {
                    handle.abort();
                }
            }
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

    pub fn disconnect_all(&self) {
        let mut ids: Vec<String> = self.sessions.lock().unwrap().keys().cloned().collect();
        for id in self.diagnostics.lock().unwrap().keys() {
            if !ids.contains(id) { ids.push(id.clone()); }
        }
        for id in ids {
            self.disconnect(&id);
        }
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

pub(crate) fn push_ring(buf: &mut VecDeque<Option<f64>>, value: Option<f64>) {
    if buf.len() >= 24 {
        buf.pop_front();
    }
    buf.push_back(value);
}
