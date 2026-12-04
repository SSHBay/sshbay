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
            // The same gate as every other guided action: a non-conflicting Linux SSH asset.
            match crate::asset_query::require_linux_server(&db_path, &op.server_id, "Guided actions") {
                Ok(()) => {}
                Err(e) if e.code == "unsupportedPlatform" || e.code == "serverNotFound" => {
                    return self.stop_reconcile(saved, "The server is no longer marked as Linux, or its OS record is in conflict, so SSHBay stopped checking this change.");
                }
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
#[path = "action_reconcile_tests.rs"]
mod tests;
