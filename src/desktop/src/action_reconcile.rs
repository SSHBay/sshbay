//! Remote helper invocation, operation persistence, and background receipt reconciliation for ActionManager.

use crate::action_types::{map_remote_status, push_op_event, ChangeOperation};
use crate::actions::ActionManager;
use crate::collectors::probe_host;
use crate::error::{AppError, AppResult};
use crate::ssh::{acquire_pinned_known_hosts, resolve_binding, run_ssh, SshAliasBinding};
use crate::storage::VerifiedTarget;
use base64::Engine;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

impl ActionManager {
    pub(crate) async fn reconcile_loop(
        self: Arc<Self>,
        mut op: ChangeOperation,
        binding: SshAliasBinding,
        target: VerifiedTarget,
        manifest_hash: String,
    ) {
        let start_epoch = self.current_teardown_epoch();
        for _ in 0..120 {
            if self.current_teardown_epoch() != start_epoch
                || crate::asset_query::get_server_os_family(self.store.db_path(), &op.server_id).ok().as_deref() != Some("linux")
            {
                self.reconcilers.lock().unwrap().remove(&op.id);
                return;
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
            if self.current_teardown_epoch() != start_epoch {
                self.reconcilers.lock().unwrap().remove(&op.id);
                return;
            }
            let req = json!({
                "protocol": 1,
                "verb": "status",
                "machineId": target.machine_id,
                "operationId": op.id,
                "manifestHash": manifest_hash,
            });
            let Ok(reply) = self.invoke_helper(&binding, &target, &req).await else { continue };
            if reply.get("operationId").and_then(Value::as_str) != Some(op.id.as_str())
                || reply.get("manifestHash").and_then(Value::as_str) != Some(manifest_hash.as_str())
            {
                continue;
            }
            let remote = reply.get("status").and_then(Value::as_str).unwrap_or("unknown");
            let verified = reply.get("verified").and_then(Value::as_bool).unwrap_or(false);
            let mapped = map_remote_status(remote, verified);
            if mapped != op.status {
                let detail = if mapped == "succeeded" {
                    "Verification passed.".into()
                } else {
                    format!("Remote journal reports status: {remote}.")
                };
                push_op_event(&mut op, mapped, detail);
                let _ = self.persist_operation(&op);
            }
            if matches!(op.status.as_str(), "succeeded" | "failed") {
                let _ = self.store.retire_change(&op.plan_id, &op.id, &manifest_hash, &target.host_key);
                self.trigger_post_action_refresh(&op);
                self.reconcilers.lock().unwrap().remove(&op.id);
                return;
            }
            if remote == "unknown" {
                push_op_event(
                    &mut op,
                    "outcomeUnknown",
                    "Remote helper reported an uncertain outcome after worker exit. Inspect service or dpkg state before retrying.".into(),
                );
                let _ = self.persist_operation(&op);
                self.reconcilers.lock().unwrap().remove(&op.id);
                return;
            }
        }
        push_op_event(
            &mut op,
            "outcomeUnknown",
            "Reconciliation poll budget expired; verify status directly on host.".into(),
        );
        let _ = self.persist_operation(&op);
        self.reconcilers.lock().unwrap().remove(&op.id);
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
