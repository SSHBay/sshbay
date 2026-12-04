//! Remote helper invocation, operation persistence, and background receipt reconciliation for ActionManager.

use crate::action_types::{map_remote_status, push_op_event, ChangeOperation};
use crate::actions::ActionManager;
use crate::collector_fence::{save_operation_fenced, verify_collector_fence, CollectorFence};
use crate::collectors::probe_host;
use crate::error::{AppError, AppResult};
use crate::ssh::{acquire_pinned_known_hosts, resolve_binding, run_ssh, SshAliasBinding};
use crate::storage::VerifiedTarget;
use base64::Engine;
use serde_json::{json, Value};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const CHANGED_DURING_RECONCILE: &str =
    "The server profile changed while this change was being confirmed. Check the server before you retry.";
const SESSIONS_CLOSED: &str =
    "SSHBay closed its sessions before this change was confirmed. Check the server before you retry.";
const RECONCILE_INTERVAL: Duration = Duration::from_secs(3);

impl ActionManager {
    /// Starts the reconcile loop for `op_id` unless recovery shutdown has begun. The background task
    /// tracker owns the loop, so a loop started after shutdown drained the reconcilers is still awaited
    /// or aborted when the tracker is cancelled.
    pub(crate) fn start_reconciler<F>(&self, op_id: String, server_id: String, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.recovery_started() {
            return;
        }
        // The entry goes in under the lock before the task can run, so a loop that ends at once
        // (and removes its own entry) never leaves a stale one behind.
        let mut running = self.reconcilers.lock().unwrap();
        let handle = tokio::spawn(fut);
        running.insert(op_id, (server_id, handle.abort_handle()));
        drop(running);
        let tasks = self.tasks.lock().unwrap().clone();
        if let Some(tasks) = tasks {
            tasks.track_handle(handle);
        }
    }

    /// Polls the helper journal over SSH until the change settles (see `poll_receipts`).
    pub(crate) async fn reconcile_loop(
        self: Arc<Self>,
        op: ChangeOperation,
        binding: SshAliasBinding,
        target: VerifiedTarget,
        fence: CollectorFence,
        manifest_hash: String,
    ) {
        let mgr = self.clone();
        let helper_target = target.clone();
        let status_of = move |req: Value| {
            let (mgr, binding, target) = (mgr.clone(), binding.clone(), helper_target.clone());
            async move { mgr.invoke_helper(&binding, &target, &req).await }
        };
        self.poll_receipts(op, &target, fence, manifest_hash, RECONCILE_INTERVAL, status_of).await;
    }

    /// Polls the helper journal through `status_of` until the change settles. Every guard runs after
    /// the wait, right before the helper call it protects, and helper results are stored only while
    /// `fence` (the session fence the change was approved under) still holds. A database error retries
    /// the round instead of leaving the operation in a running state; a lost guard records why polling
    /// stopped. Recovery shutdown ends the wait early and stops the loop before any further helper call
    /// or write.
    pub(crate) async fn poll_receipts<F, Fut>(
        self: Arc<Self>,
        mut op: ChangeOperation,
        target: &VerifiedTarget,
        fence: CollectorFence,
        manifest_hash: String,
        interval: Duration,
        mut status_of: F,
    ) where
        F: FnMut(Value) -> Fut,
        Fut: Future<Output = AppResult<Value>>,
    {
        let start_epoch = self.current_teardown_epoch();
        let db_path = self.store.db_path().to_path_buf();
        // The last state stored under `fence`. A stop reason is recorded on top of it, so a helper
        // result that was never stored (the fence failed, or the write did) never reaches the history.
        let mut saved = op.clone();
        let mut unsaved = false;
        let mut noted_unknown = false;
        let mut cancel = self.tasks.lock().unwrap().as_ref().map(|t| t.subscribe_cancel());
        for _ in 0..120 {
            if !self.wait_for_next_round(interval, &mut cancel).await {
                return self.stop_reconcile(saved, SESSIONS_CLOSED);
            }
            if self.current_teardown_epoch() != start_epoch {
                return self.stop_reconcile(saved, SESSIONS_CLOSED);
            }
            match crate::asset_query::get_server_os_family(&db_path, &op.server_id) {
                Ok(family) if family == "linux" => {}
                Ok(_) => return self.stop_reconcile(saved, "The server is no longer marked as Linux, so SSHBay stopped checking this change."),
                Err(e) => {
                    eprintln!("[reconcile] operation {} could not read the server platform: {}", op.id, e.code);
                    continue;
                }
            }
            match verify_collector_fence(&db_path, &fence) {
                Ok(true) => {}
                Ok(false) => return self.stop_reconcile(saved, CHANGED_DURING_RECONCILE),
                Err(e) => {
                    eprintln!("[reconcile] operation {} could not check its server fence: {}", op.id, e.code);
                    continue;
                }
            }
            let req = json!({
                "protocol": 1,
                "verb": "status",
                "machineId": target.machine_id,
                "operationId": op.id,
                "manifestHash": manifest_hash,
            });
            let Ok(reply) = status_of(req).await else { continue };
            if self.recovery_started() {
                return self.stop_reconcile(saved, SESSIONS_CLOSED);
            }
            if reply.get("operationId").and_then(Value::as_str) != Some(op.id.as_str())
                || reply.get("manifestHash").and_then(Value::as_str) != Some(manifest_hash.as_str())
            {
                continue;
            }
            let remote = reply.get("status").and_then(Value::as_str).unwrap_or("unknown");
            let verified = reply.get("verified").and_then(Value::as_bool).unwrap_or(false);
            let mapped = map_remote_status(remote, verified);
            if remote == "unknown" && !noted_unknown {
                push_op_event(
                    &mut op,
                    "outcomeUnknown",
                    "Remote helper reported an uncertain outcome after worker exit. Inspect service or dpkg state before retrying.".into(),
                );
                noted_unknown = true;
                unsaved = true;
            } else if mapped != op.status {
                let detail = if mapped == "succeeded" {
                    "Verification passed.".into()
                } else {
                    format!("Remote journal reports status: {remote}.")
                };
                push_op_event(&mut op, mapped, detail);
                unsaved = true;
            }
            if unsaved {
                match self.persist_operation_fenced(&op, Some(&fence)) {
                    Ok(true) => {
                        saved = op.clone();
                        unsaved = false;
                    }
                    Ok(false) => return self.stop_reconcile(saved, CHANGED_DURING_RECONCILE),
                    Err(e) => {
                        eprintln!("[reconcile] operation {} status not saved yet: {}", op.id, e.code);
                        continue;
                    }
                }
            }
            if matches!(op.status.as_str(), "succeeded" | "failed") {
                // Retiring the plan only blocks a replay of this change, so it does not depend on the fence.
                if let Err(e) = self.store.retire_change(&op.plan_id, &op.id, &manifest_hash, &target.host_key) {
                    eprintln!("[reconcile] operation {} plan not retired: {}", op.id, e.code);
                }
                self.trigger_post_action_refresh(&op);
                self.reconcilers.lock().unwrap().remove(&op.id);
                return;
            }
            if remote == "unknown" {
                self.reconcilers.lock().unwrap().remove(&op.id);
                return;
            }
        }
        self.stop_reconcile(saved, "Reconciliation poll budget expired; verify status directly on host.");
    }

    /// Sleeps one poll interval and wakes early when recovery shutdown cancels background work.
    /// Returns false once recovery has started.
    async fn wait_for_next_round(&self, interval: Duration, cancel: &mut Option<watch::Receiver<bool>>) -> bool {
        let tracker_gone = match cancel.as_mut() {
            Some(rx) => tokio::select! {
                _ = tokio::time::sleep(interval) => false,
                res = rx.wait_for(|cancelled| *cancelled) => res.is_err(),
            },
            None => {
                tokio::time::sleep(interval).await;
                false
            }
        };
        if tracker_gone {
            // No cancel signal is left to wait for, so keep the normal pace.
            *cancel = None;
            tokio::time::sleep(interval).await;
        }
        !self.recovery_started()
    }

    /// Records why polling stopped (only while the server still exists) and drops the reconciler.
    /// During recovery shutdown nothing is written: the database is being replaced.
    fn stop_reconcile(&self, mut op: ChangeOperation, reason: &str) {
        if !self.recovery_started() {
            push_op_event(&mut op, "outcomeUnknown", reason.into());
            if let Err(e) = self.persist_operation_fenced(&op, None) {
                eprintln!("[reconcile] operation {} stop reason not saved: {}", op.id, e.code);
            }
        }
        self.reconcilers.lock().unwrap().remove(&op.id);
    }

    fn persist_operation_fenced(&self, op: &ChangeOperation, fence: Option<&CollectorFence>) -> AppResult<bool> {
        let payload = serde_json::to_string(op)
            .map_err(|e| AppError::internal(format!("Operation serialization failed: {e}")))?;
        let saved = save_operation_fenced(self.store.db_path(), fence, &op.server_id, &op.id, &op.plan_id, &op.status, &payload)?;
        if saved {
            let _ = self.events_tx.send(("operation-changed".into(), json!({ "serverId": op.server_id, "operation": op })));
        }
        Ok(saved)
    }

    pub(crate) fn trigger_post_action_refresh(&self, op: &ChangeOperation) {
        let is_apt = op.kind == "aptRefresh" || op.kind == "packageUpdate";
        let is_svc = op.kind != "aptRefresh";
        self.observations.trigger_refresh(&op.server_id, is_svc, is_svc, is_apt);
    }

    pub(crate) fn persist_operation(&self, op: &ChangeOperation) -> AppResult<()> {
        let payload = serde_json::to_string(op)
            .map_err(|e| AppError::internal(format!("Operation serialization failed: {e}")))?;
        self.store.save_operation(&op.id, &op.plan_id, &op.server_id, &op.status, &payload)?;
        let _ = self.events_tx.send((
            "operation-changed".into(),
            json!({ "serverId": op.server_id, "operation": op }),
        ));
        Ok(())
    }

    pub(crate) async fn invoke_helper(
        &self,
        binding: &SshAliasBinding,
        target: &VerifiedTarget,
        request: &Value,
    ) -> AppResult<Value> {
        let fresh_binding = resolve_binding(binding).await?;
        if fresh_binding.account != target.account || fresh_binding.endpoint() != target.endpoint {
            return Err(AppError::conflict("configurationDrift", "OpenSSH alias configuration changed."));
        }
        let lease = acquire_pinned_known_hosts(&self.data_dir, &fresh_binding, &target.host_key)?;
        let identity = probe_host(&fresh_binding, Some(&lease.path)).await?;
        if identity.machine_id != target.machine_id
            || identity.account != target.account
            || identity.host_key != target.host_key
        {
            return Err(AppError::conflict("remoteIdentityMismatch", "Remote machine identity mismatch."));
        }
        let json_bytes = serde_json::to_vec(request)
            .map_err(|e| AppError::internal(format!("Request encoding failed: {e}")))?;
        if json_bytes.len() > 16_384 {
            return Err(AppError::bad_request("invalidActionRequest", "Action request exceeds size limit."));
        }
        let payload = base64::engine::general_purpose::STANDARD.encode(&json_bytes);
        let cmd = format!(
            "/usr/bin/printf '%s' '{payload}' | /usr/bin/base64 --decode | /usr/bin/sudo -n -- /usr/local/libexec/sshbay-action"
        );
        let out = run_ssh(&fresh_binding, Some(&lease.path), &cmd, None, Duration::from_secs(30), 256 * 1024).await?;
        if out.host_key.as_deref() != Some(target.host_key.as_str()) {
            return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
        }
        if out.exit_code != 0 {
            return Err(AppError::unavailable(
                "actionHelperUnavailable",
                "Production action helper is not installed or rejected the request.",
            ));
        }
        let reply: Value = serde_json::from_str(out.stdout.trim())
            .map_err(|_| AppError::unavailable("invalidActionResponse", "Action helper returned invalid JSON."))?;
        if reply.get("protocol").and_then(Value::as_i64) != Some(1)
            || reply.get("ok").and_then(Value::as_bool) != Some(true)
            || reply.get("machineId").and_then(Value::as_str) != Some(target.machine_id.as_str())
        {
            let msg = reply.get("error").and_then(Value::as_str).unwrap_or("Remote helper rejected the request.");
            return Err(AppError::conflict("actionRejected", msg));
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_backup::TaskTracker;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const MH: &str = "manifest-1";

    struct Fixture {
        _dir: tempfile::TempDir,
        db: std::path::PathBuf,
        store: Arc<crate::storage::Store>,
        mgr: Arc<ActionManager>,
        tracker: Arc<TaskTracker>,
        server_id: String,
        generation: i64,
    }

    /// A Linux server with one guided change waiting for its outcome, as `approve_plan` leaves it.
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Arc::new(crate::storage::Store::open(&db).unwrap());
        let srv = store.add_server("Web", "web-1").unwrap();
        set_asset_os(&db, &srv.id, "linux", "user_declared");
        let (events, _) = tokio::sync::broadcast::channel(16);
        let observations = Arc::new(crate::observations::ObservationManager::new(dir.path().to_path_buf(), store.clone(), events.clone()));
        let mgr = Arc::new(ActionManager::new(dir.path().to_path_buf(), store.clone(), observations, events));
        let tracker = Arc::new(TaskTracker::new());
        mgr.set_tasks(tracker.clone());
        let fx = Fixture { _dir: dir, db, store, mgr, tracker, server_id: srv.id, generation: srv.generation };
        fx.mgr.persist_operation(&fx.op()).unwrap();
        fx
    }

    fn set_asset_os(db: &std::path::Path, server_id: &str, family: &str, source: &str) {
        rusqlite::Connection::open(db)
            .unwrap()
            .execute(
                "UPDATE managed_assets SET os_family = ?1, os_source = ?2
                 WHERE id = (SELECT asset_id FROM asset_transports WHERE ssh_server_id = ?3)",
                rusqlite::params![family, source, server_id],
            )
            .unwrap();
    }

    impl Fixture {
        fn op(&self) -> ChangeOperation {
            ChangeOperation {
                id: "op-1".into(),
                plan_id: "plan-1".into(),
                server_id: self.server_id.clone(),
                generation: self.generation,
                policy_revision: 0,
                display_name: "Web".into(),
                alias: "web-1".into(),
                endpoint: "web-1:22".into(),
                account: "ops".into(),
                host_key: "hk".into(),
                kind: "serviceRestart".into(),
                targets: vec!["nginx.service".into()],
                status: "verifying".into(),
                updated_at: "2026-12-04T00:00:00Z".into(),
                events: Vec::new(),
            }
        }

        fn fence(&self) -> CollectorFence {
            crate::collector_fence::capture_ssh_collector_fence(&self.db, &self.server_id, 1).unwrap()
        }

        async fn poll<F, Fut>(&self, status_of: F)
        where
            F: FnMut(Value) -> Fut,
            Fut: Future<Output = AppResult<Value>>,
        {
            self.poll_every(Duration::from_millis(1), status_of).await;
        }

        async fn poll_every<F, Fut>(&self, interval: Duration, status_of: F)
        where
            F: FnMut(Value) -> Fut,
            Fut: Future<Output = AppResult<Value>>,
        {
            let target = VerifiedTarget { host_key: "hk".into(), machine_id: "mid".into(), account: "ops".into(), endpoint: "web-1:22".into() };
            self.mgr.clone().poll_receipts(self.op(), &target, self.fence(), MH.into(), interval, status_of).await;
        }

        fn stored_op(&self) -> ChangeOperation {
            let mut ops = self.mgr.list_operations(&self.server_id).unwrap();
            assert_eq!(ops.len(), 1);
            ops.remove(0)
        }
    }

    fn receipt(status: &str, verified: bool) -> Value {
        json!({ "protocol": 1, "ok": true, "machineId": "mid", "operationId": "op-1", "manifestHash": MH, "status": status, "verified": verified })
    }

    #[tokio::test]
    async fn a_helper_result_the_fence_discarded_never_reaches_the_history() {
        let fx = fixture();
        let (store, sid, generation) = (fx.store.clone(), fx.server_id.clone(), fx.generation);
        fx.poll(move |_req| {
            // The profile moves to another target while the status call is in flight.
            let _ = store.edit_server(&sid, generation, "Web", "web-2");
            std::future::ready(Ok(receipt("completed", true)))
        })
        .await;

        let op = fx.stored_op();
        assert_eq!(op.status, "outcomeUnknown");
        assert!(
            op.events.iter().all(|e| e.status != "succeeded" && e.detail != "Verification passed."),
            "a result read under a changed target must not be recorded: {:?}",
            op.events
        );
        assert_eq!(op.events.last().map(|e| e.detail.as_str()), Some(CHANGED_DURING_RECONCILE));
    }

    #[tokio::test]
    async fn a_reconciler_never_calls_the_helper_once_recovery_has_started() {
        let fx = fixture();
        fx.tracker.cancel_and_await_all(Duration::ZERO).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        fx.poll(move |_req| {
            seen.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(receipt("completed", true)))
        })
        .await;

        assert_eq!(calls.load(Ordering::SeqCst), 0, "recovery shutdown must stop helper calls");
        assert!(fx.stored_op().events.is_empty(), "recovery shutdown must stop operation writes");
    }

    #[tokio::test]
    async fn a_status_read_while_recovery_starts_is_not_stored() {
        let fx = fixture();
        let tracker = fx.tracker.clone();
        fx.poll(move |_req| {
            let tracker = tracker.clone();
            async move {
                tracker.cancel_and_await_all(Duration::ZERO).await;
                Ok(receipt("completed", true))
            }
        })
        .await;

        let op = fx.stored_op();
        assert_eq!(op.status, "verifying");
        assert!(op.events.is_empty(), "a result read after recovery started must not be written: {:?}", op.events);
    }

    #[tokio::test]
    async fn recovery_wakes_a_reconciler_that_waits_for_its_next_round() {
        let fx = fixture();
        let waiting = fx.poll_every(Duration::from_secs(3600), |_req| std::future::ready(Ok(receipt("completed", true))));
        let finished = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(waiting, fx.tracker.cancel_and_await_all(Duration::ZERO));
        })
        .await;
        assert!(finished.is_ok(), "a waiting reconciler must end as soon as recovery cancels background work");
        assert!(fx.stored_op().events.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reconciler_that_ends_at_once_leaves_no_entry_behind() {
        let fx = fixture();
        for round in 0..500 {
            let op_id = format!("op-{round}");
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let mgr = fx.mgr.clone();
            let own_id = op_id.clone();
            // Like the real loop, the task drops its own entry when it ends.
            fx.mgr.start_reconciler(op_id, "srv".into(), async move {
                mgr.reconcilers.lock().unwrap().remove(&own_id);
                let _ = done_tx.send(());
            });
            done_rx.await.unwrap();
            assert!(fx.mgr.reconcilers.lock().unwrap().is_empty(), "round {round} left a stale reconciler entry");
        }
    }

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn a_reconciler_started_while_recovery_shuts_down_is_still_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(crate::storage::Store::open(dir.path().join("control.sqlite3")).unwrap());
        let (events, _) = tokio::sync::broadcast::channel(4);
        let observations = Arc::new(crate::observations::ObservationManager::new(dir.path().to_path_buf(), store.clone(), events.clone()));
        let mgr = ActionManager::new(dir.path().to_path_buf(), store, observations, events);
        let tracker = Arc::new(TaskTracker::new());
        mgr.set_tasks(tracker.clone());

        // Recovery drains the running reconcilers first and cancels the tracker afterwards.
        mgr.cancel_all_reconcilers();
        let stopped = Arc::new(AtomicBool::new(false));
        let flag = DropFlag(stopped.clone());
        mgr.start_reconciler("op-1".into(), "srv".into(), async move {
            let _flag = flag;
            std::future::pending::<()>().await;
        });
        tracker.cancel_and_await_all(Duration::from_millis(200)).await;

        assert!(stopped.load(Ordering::SeqCst), "a reconciler started between the drain and the cancel must not outlive recovery");
    }
}
