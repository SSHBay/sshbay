//! Tests for the guided-change reconcile loop in `action_reconcile.rs`.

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
async fn a_reconciler_stops_when_the_asset_os_is_in_conflict() {
    let fx = fixture();
    // A forced merge across conflicting identities keeps the Linux family but marks the source.
    set_asset_os(&fx.db, &fx.server_id, "linux", "conflicting");
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    fx.poll(move |_req| {
        seen.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(receipt("completed", true)))
    })
    .await;

    assert_eq!(calls.load(Ordering::SeqCst), 0, "a conflicting asset must not reach the helper");
    let op = fx.stored_op();
    assert_eq!(op.status, "outcomeUnknown");
    assert!(op.events.iter().all(|e| e.status != "succeeded"));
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
