//! Shared types and ring-buffer helpers for `ObservationManager`.

use crate::collector_fence::CollectorFence;
use crate::collectors::{MetricsSample, UpdatesSample, WorkloadsSample};
use crate::error::AppResult;
use crate::extensions::MetricAlertEvent;
use crate::observations::ObservationManager;
use crate::ssh::SshAliasBinding;
use crate::storage::{ServerProfile, VerifiedTarget};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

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
    #[serde(default)]
    pub clone_collision: bool,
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
            clone_collision: false,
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
    pub(crate) session_rev: u64,
    /// Fence captured when this session bound its target; late collector writes are checked against it.
    pub(crate) fence: CollectorFence,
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
pub type RdpTeardownHook = Arc<dyn Fn(&str) + Send + Sync>;

pub(crate) fn push_ring(buf: &mut VecDeque<Option<f64>>, value: Option<f64>) {
    if buf.len() >= 24 {
        buf.pop_front();
    }
    buf.push_back(value);
}

/// Inserts `session`, replacing (and aborting) any previous session for `server_id`, then spawns
/// its poller while the sessions lock is still held. The poller's first revision check therefore
/// always finds the session it belongs to instead of exiting before the insert.
pub(crate) fn install_live_session(
    sessions: &Mutex<HashMap<String, LiveSession>>,
    server_id: &str,
    session: LiveSession,
    spawn_poller: impl FnOnce() -> Option<JoinHandle<()>>,
) {
    let mut guard = sessions.lock().unwrap();
    if let Some(mut prev) = guard.insert(server_id.to_string(), session) {
        if let Some(handle) = prev.task.take() {
            handle.abort();
        }
    }
    let task = spawn_poller();
    if let Some(sess) = guard.get_mut(server_id) {
        sess.task = task;
    }
}

/// Whether a Linux connect should collect full OS metadata for an asset in this state.
pub(crate) fn needs_os_metadata(os_source: &str, os_distro: Option<&str>) -> bool {
    os_source != "probe_verified" || os_distro.is_none()
}

/// What a collector round does after checking its fence against the database.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FenceVerdict {
    /// The fence holds: keep the sample.
    Holds,
    /// The target changed: the session is closed.
    Broken,
    /// The database could not be read: the session stays, shows the error and skips this sample.
    Unchecked,
}

impl ObservationManager {
    /// Turns a fence check for `area` into a verdict. Only a fence that no longer holds closes the
    /// session; a database error is shown on the session and the poller tries again next round.
    pub(crate) fn settle_fence_check(&self, server_id: &str, session_rev: u64, area: &str, checked: AppResult<bool>) -> FenceVerdict {
        match checked {
            Ok(true) => FenceVerdict::Holds,
            Ok(false) => {
                self.disconnect_if_revision(server_id, session_rev);
                FenceVerdict::Broken
            }
            Err(e) => {
                eprintln!("[observations] {area} sample for {server_id} skipped, fence not checked: {}", e.code);
                if let Some(sess) = self.sessions.lock().unwrap().get_mut(server_id) {
                    if sess.session_rev == session_rev {
                        sess.errors.insert(area.to_string(), e.code);
                    }
                }
                self.emit_change(server_id);
                FenceVerdict::Unchecked
            }
        }
    }

    /// Hands a stored sample to the extension hook after releasing the hook lock, so a slow hook
    /// cannot hold up other pollers or a hook change.
    pub(crate) fn dispatch_sample_hook(&self, event: MetricAlertEvent) {
        let hook = self.sample_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn os_details_a_probe_did_not_verify_are_collected_again() {
        for source in ["unverified", "user_declared", "manual_import", "conflicting"] {
            assert!(needs_os_metadata(source, Some("fake-distro")), "{source} details must be re-probed");
            assert!(needs_os_metadata(source, None), "{source} without details must be probed");
        }
        assert!(needs_os_metadata("probe_verified", None), "a verified record without a distribution is completed");
        assert!(!needs_os_metadata("probe_verified", Some("ubuntu")), "verified details need no full probe");
    }

    fn fence(rev: u64) -> CollectorFence {
        CollectorFence {
            asset_id: "a".into(),
            identity_epoch: 1,
            transport_id: "t".into(),
            profile_generation: Some(1),
            bound_target_hash: "0".repeat(64),
            session_revision: rev,
        }
    }

    fn session(rev: u64) -> LiveSession {
        session_with(rev, fence(rev))
    }

    fn session_with(rev: u64, fence: CollectorFence) -> LiveSession {
        LiveSession {
            session_rev: rev,
            fence,
            binding: SshAliasBinding {
                alias: "srv".into(),
                host: "10.0.0.1".into(),
                account: "ops".into(),
                port: 22,
                known_hosts: vec![],
                direct: None,
                proxy_jump: None,
                jump_hops: vec![],
                identity_override: None,
                user_override: None,
                host_key_alias: None,
            },
            target: VerifiedTarget { host_key: "SHA256:k".into(), machine_id: "m".into(), account: "ops".into(), endpoint: "10.0.0.1:22".into() },
            connection: ConnectionState::default(),
            metrics: None,
            workloads: None,
            updates: None,
            cpu_history: VecDeque::new(),
            memory_history: VecDeque::new(),
            disk_history: VecDeque::new(),
            errors: HashMap::new(),
            wake_updates: Arc::new(Notify::new()),
            wake_workloads: Arc::new(Notify::new()),
            wake_metrics: Arc::new(Notify::new()),
            task: None,
        }
    }

    #[test]
    fn poller_first_revision_check_always_finds_its_session() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).build().unwrap();
        let sessions: Arc<Mutex<HashMap<String, LiveSession>>> = Arc::new(Mutex::new(HashMap::new()));
        let (tx, rx) = mpsc::channel();
        let shared = sessions.clone();
        let handle = rt.handle().clone();
        install_live_session(&sessions, "srv", session(7), move || {
            let task = handle.spawn(async move {
                let found = shared.lock().unwrap().get("srv").is_some_and(|s| s.session_rev == 7);
                let _ = tx.send(found);
            });
            // Give an idle worker every chance to run the poller's first check right away.
            std::thread::sleep(Duration::from_millis(200));
            Some(task)
        });
        let found = rx.recv_timeout(Duration::from_secs(5)).expect("poller ran");
        assert!(found, "the poller must never see the sessions map before its own session is in it");
        assert!(sessions.lock().unwrap().get("srv").is_some_and(|s| s.task.is_some()));
    }

    fn manager(dir: &std::path::Path) -> (Arc<crate::storage::Store>, ObservationManager) {
        let store = Arc::new(crate::storage::Store::open(dir.join("control.sqlite3")).unwrap());
        let (events, _) = tokio::sync::broadcast::channel(4);
        (store.clone(), ObservationManager::new(dir.to_path_buf(), store, events))
    }

    #[test]
    fn a_database_error_during_a_fence_check_keeps_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let (_, mgr) = manager(dir.path());
        install_live_session(&mgr.sessions, "srv", session(7), || None);
        let busy = Err(crate::error::AppError::unavailable("databaseBusy", "The database is busy."));
        assert_eq!(mgr.settle_fence_check("srv", 7, "metrics", busy), FenceVerdict::Unchecked);
        {
            let guard = mgr.sessions.lock().unwrap();
            let sess = guard.get("srv").expect("a database error must not end the session");
            assert_eq!(sess.errors.get("metrics").map(String::as_str), Some("databaseBusy"));
        }
        assert_eq!(mgr.settle_fence_check("srv", 7, "metrics", Ok(true)), FenceVerdict::Holds);
        assert_eq!(mgr.settle_fence_check("srv", 7, "metrics", Ok(false)), FenceVerdict::Broken);
        assert!(mgr.sessions.lock().unwrap().get("srv").is_none(), "a broken fence ends the session");
    }

    #[test]
    fn the_sample_hook_runs_without_holding_the_hook_lock() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = Arc::new(manager(dir.path()).1);
        let (tx, rx) = mpsc::channel();
        let weak = Arc::downgrade(&mgr);
        mgr.set_sample_hook(Arc::new(move |_| {
            let free = weak.upgrade().is_some_and(|m| m.sample_hook.try_lock().is_ok());
            let _ = tx.send(free);
        }));
        mgr.dispatch_sample_hook(MetricAlertEvent {
            asset_id: "a".into(),
            identity_epoch: 1,
            profile_generation: 1,
            server_id: "srv".into(),
            display_name: "Web".into(),
            alias: "srv".into(),
            cpu: Some(1.0),
            memory: None,
            disk: None,
            observed_at: "2026-12-04T00:00:00Z".into(),
        });
        assert!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), "a slow extension hook must not block the hook lock");
    }

    #[test]
    fn a_session_hands_out_the_fence_it_connected_under() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let (store, mgr) = manager(dir.path());
        let srv = store.add_server("Web", "web-1").unwrap();
        let connected = crate::collector_fence::capture_ssh_collector_fence(&db, &srv.id, 7).unwrap();
        install_live_session(&mgr.sessions, &srv.id, session_with(7, connected.clone()), || None);

        // The profile moves to a new target before teardown reaches the session.
        store.edit_server(&srv.id, srv.generation, "Web", "web-2").unwrap();

        let (_, _, held) = mgr.verified_session(&srv.id).unwrap();
        assert_eq!(held, connected, "collectors must check writes against the connect-time fence");
        assert!(
            !crate::collector_fence::verify_collector_fence(&db, &held).unwrap(),
            "a write under the connect-time fence must be refused after the target changed"
        );
    }

    #[tokio::test]
    async fn a_linux_only_call_checks_the_platform_after_its_binding_resolves() {
        let dir = tempfile::tempdir().unwrap();
        let (store, mgr) = manager(dir.path());
        let srv = store.add_server("Web", "web-1").unwrap();
        let mut live = session(3);
        live.binding.direct = Some(crate::ssh_discovery::DirectSshConfig {
            host: "192.0.2.10".into(),
            user: "ops".into(),
            port: 22,
            identity_file: None,
            proxy_jump: None,
        });
        live.target.endpoint = "192.0.2.10:22".into();
        install_live_session(&mgr.sessions, &srv.id, live, || None);

        // The asset is relabelled after the caller's own platform check passed.
        let conn = crate::storage_v4::open_hardened_connection_v4(store.db_path()).unwrap();
        conn.execute(
            "UPDATE managed_assets SET os_family = 'windows'
             WHERE id = (SELECT asset_id FROM asset_transports WHERE ssh_server_id = ?1)",
            [&srv.id],
        )
        .unwrap();
        drop(conn);

        let err = crate::commander_types::verified_fresh_binding(&mgr, &srv.id)
            .await
            .expect_err("a Linux command must not reach a host the asset no longer marks as Linux");
        assert_eq!(err.code, "unsupportedPlatform");
    }
}
