//! Per-server live observation manager: polling loops, sparkline buffers,
//! SQLite 1-minute rollup recording, and on-demand / post-action refresh.

use crate::collectors::{
    collect_metrics, collect_updates, collect_workload_logs, collect_workloads, probe_host,
    MetricsSample, UpdatesSample, WorkloadLogs, WorkloadsSample,
};
use crate::error::{AppError, AppResult};
use crate::extensions::MetricAlertEvent;
use crate::ssh::{acquire_pinned_known_hosts, resolve_profile, SshAliasBinding};
use crate::storage::{ServerProfile, Store, VerifiedTarget};
use chrono::{Timelike, Utc};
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

struct LiveSession {
    binding: SshAliasBinding,
    target: VerifiedTarget,
    connection: ConnectionState,
    metrics: Option<MetricsSample>,
    workloads: Option<WorkloadsSample>,
    updates: Option<UpdatesSample>,
    cpu_history: VecDeque<Option<f64>>,
    memory_history: VecDeque<Option<f64>>,
    disk_history: VecDeque<Option<f64>>,
    errors: HashMap<String, String>,
    wake_updates: Arc<Notify>,
    wake_workloads: Arc<Notify>,
    wake_metrics: Arc<Notify>,
    task: Option<JoinHandle<()>>,
}

pub type SampleHook = Arc<dyn Fn(MetricAlertEvent) + Send + Sync>;

pub struct ObservationManager {
    data_dir: PathBuf,
    store: Arc<Store>,
    events_tx: broadcast::Sender<(String, Value)>,
    sessions: Arc<Mutex<HashMap<String, LiveSession>>>,
    diagnostics: Arc<Mutex<HashMap<String, ConnectionState>>>,
    sample_hook: Mutex<Option<SampleHook>>,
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

        let binding = match resolve_profile(&profile).await {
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

    fn emit_change(&self, server_id: &str) {
        let _ = self
            .events_tx
            .send(("snapshot-changed".into(), json!({ "serverId": server_id })));
    }
}

#[allow(clippy::too_many_arguments)]
async fn poll_loop(
    mgr: Arc<ObservationManager>,
    server_id: String,
    generation: i64,
    binding: SshAliasBinding,
    target: VerifiedTarget,
    wake_metrics: Arc<Notify>,
    wake_workloads: Arc<Notify>,
    wake_updates: Arc<Notify>,
) {
    let mut next_metrics = tokio::time::Instant::now();
    let mut next_workloads = tokio::time::Instant::now();
    let mut next_updates = tokio::time::Instant::now();

    loop {
        let now = tokio::time::Instant::now();

        if now >= next_metrics {
            next_metrics = now + std::time::Duration::from_secs(10);
            let Some(lease) = lease_or_handle(&mgr, &server_id, &binding, &target.host_key, "metrics") else {
                if !mgr.sessions.lock().unwrap().contains_key(&server_id) { return; }
                continue;
            };
            match collect_metrics(&binding, Some(&lease.path)).await {
                Ok(sample) if sample.identity.machine_id == target.machine_id && sample.identity.host_key == target.host_key => {
                    let bucket = Utc::now().with_second(0).and_then(|d| d.with_nanosecond(0)).unwrap_or_else(Utc::now).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                    let _ = mgr.store.record_metric_minute(&server_id, generation, &sample.identity.boot_id, &bucket,
                        sample.cpu_percent, sample.memory_percent, sample.disk_percent, sample.uptime_seconds.map(|u| u as f64));
                    if let Some(hook) = mgr.sample_hook.lock().unwrap().clone() {
                        let name = mgr.store.get_server(&server_id).map(|p| p.display_name).unwrap_or_else(|_| binding.alias.clone());
                        hook(MetricAlertEvent { server_id: server_id.clone(), display_name: name, alias: binding.alias.clone(), cpu: sample.cpu_percent, memory: sample.memory_percent, disk: sample.disk_percent, observed_at: sample.identity.observed_at.clone() });
                    }
                    if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                        push_ring(&mut sess.cpu_history, sample.cpu_percent);
                        push_ring(&mut sess.memory_history, sample.memory_percent);
                        push_ring(&mut sess.disk_history, sample.disk_percent);
                        sess.metrics = Some(sample);
                        sess.errors.remove("metrics");
                    }
                    mgr.emit_change(&server_id);
                }
                Ok(_) => { mgr.disconnect(&server_id); return; }
                Err(err) => {
                    if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) { sess.errors.insert("metrics".into(), err.code); }
                    next_metrics = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
                    mgr.emit_change(&server_id);
                }
            }
        }

        if tokio::time::Instant::now() >= next_workloads {
            next_workloads = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            if let Some(lease) = lease_or_handle(&mgr, &server_id, &binding, &target.host_key, "workloads") {
                match collect_workloads(&binding, Some(&lease.path)).await {
                    Ok(sample) if sample.identity.machine_id == target.machine_id && sample.identity.host_key == target.host_key => {
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                            sess.workloads = Some(sample);
                            sess.errors.remove("workloads");
                        }
                        mgr.emit_change(&server_id);
                    }
                    Ok(_) => { mgr.disconnect(&server_id); return; }
                    Err(err) => {
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) { sess.errors.insert("workloads".into(), err.code); }
                        mgr.emit_change(&server_id);
                    }
                }
            } else if !mgr.sessions.lock().unwrap().contains_key(&server_id) { return; }
        }

        if tokio::time::Instant::now() >= next_updates {
            next_updates = tokio::time::Instant::now() + std::time::Duration::from_secs(600);
            if let Some(lease) = lease_or_handle(&mgr, &server_id, &binding, &target.host_key, "updates") {
                match collect_updates(&binding, Some(&lease.path)).await {
                    Ok(sample) if sample.identity.machine_id == target.machine_id && sample.identity.host_key == target.host_key => {
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) {
                            sess.updates = Some(sample);
                            sess.errors.remove("updates");
                        }
                        mgr.emit_change(&server_id);
                    }
                    Ok(_) => { mgr.disconnect(&server_id); return; }
                    Err(err) => {
                        if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(&server_id) { sess.errors.insert("updates".into(), err.code); }
                        next_updates = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
                        mgr.emit_change(&server_id);
                    }
                }
            } else if !mgr.sessions.lock().unwrap().contains_key(&server_id) { return; }
        }

        let earliest = next_metrics.min(next_workloads).min(next_updates);
        tokio::select! {
            _ = tokio::time::sleep_until(earliest) => {}
            _ = wake_metrics.notified() => { next_metrics = tokio::time::Instant::now(); }
            _ = wake_workloads.notified() => { next_workloads = tokio::time::Instant::now(); }
            _ = wake_updates.notified() => { next_updates = tokio::time::Instant::now(); }
        }
    }
}

fn lease_or_handle(mgr: &ObservationManager, server_id: &str, binding: &SshAliasBinding, host_key: &str, area: &str) -> Option<crate::ssh::PinnedKnownHostsLease> {
    match acquire_pinned_known_hosts(&mgr.data_dir, binding, host_key) {
        Ok(lease) => Some(lease),
        Err(err) => {
            if err.code == "hostTrustRequired" {
                mgr.disconnect(server_id);
            } else {
                if let Some(sess) = mgr.sessions.lock().unwrap().get_mut(server_id) {
                    sess.errors.insert(area.into(), err.code);
                }
                mgr.emit_change(server_id);
            }
            None
        }
    }
}

fn push_ring(buf: &mut VecDeque<Option<f64>>, value: Option<f64>) {
    if buf.len() >= 24 { buf.pop_front(); }
    buf.push_back(value);
}
