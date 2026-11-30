//! Guided production action manager: capabilities, preview -> manifest hash -> approve,
//! remote receipt reconciliation, and automatic post-action observation refresh.

pub use crate::action_types::{
    is_valid_unit, ChangeOperation, ChangePlan, OperationEvent, PackageChange,
    ProductionCapabilities, WorkloadChange, ADAPTER_VERSION, MAX_SERVICES,
};
use crate::action_types::{
    build_operation, compute_manifest_hash, map_remote_status, parse_capabilities, push_op_event,
    str_vec, validate_targets,
};
use crate::collectors::probe_host;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, resolve_binding, run_ssh, SshAliasBinding};
use crate::storage::{Store, VerifiedTarget};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use uuid::Uuid;

struct CachedCaps {
    generation: i64,
    policy_revision: i64,
    caps: Option<ProductionCapabilities>,
    expires_at: Instant,
}

pub struct ActionManager {
    data_dir: PathBuf,
    store: Arc<Store>,
    observations: Arc<ObservationManager>,
    events_tx: broadcast::Sender<(String, Value)>,
    caps_cache: Mutex<HashMap<String, CachedCaps>>,
    plans: Mutex<HashMap<String, ChangePlan>>,
    reconcilers: Mutex<HashMap<String, (String, tokio::task::JoinHandle<()>)>>,
}

impl ActionManager {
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
            caps_cache: Mutex::new(HashMap::new()),
            plans: Mutex::new(HashMap::new()),
            reconcilers: Mutex::new(HashMap::new()),
        }
    }

    pub fn invalidate_server(&self, server_id: &str) {
        self.caps_cache.lock().unwrap().remove(server_id);
        self.plans.lock().unwrap().retain(|_, p| p.server_id != server_id);
        let mut rec = self.reconcilers.lock().unwrap();
        let ids: Vec<String> = rec.iter().filter(|(_, (sid, _))| sid == server_id).map(|(k, _)| k.clone()).collect();
        for k in ids {
            if let Some((_, h)) = rec.remove(&k) { h.abort(); }
        }
    }

    pub fn cancel_all_reconcilers(&self) {
        let mut rec = self.reconcilers.lock().unwrap();
        for (_, (_, h)) in rec.drain() {
            h.abort();
        }
    }

    pub fn invalidate_plans_for(&self, server_id: &str) {
        self.plans.lock().unwrap().retain(|_, p| p.server_id != server_id);
    }

    pub async fn read_capabilities(
        &self,
        server_id: &str,
        force_refresh: bool,
        ignore_guided_flag: bool,
    ) -> Option<ProductionCapabilities> {
        let profile = self.store.get_server(server_id).ok()?;
        if !profile.access.view || (!ignore_guided_flag && !profile.access.guided_actions) {
            return None;
        }
        let (binding, target, _) = self.observations.verified_binding(server_id).ok()?;
        if !force_refresh {
            let guard = self.caps_cache.lock().unwrap();
            if let Some(entry) = guard.get(server_id) {
                if entry.generation == profile.generation
                    && entry.policy_revision == profile.policy_revision
                    && entry.expires_at > Instant::now()
                {
                    return entry.caps.clone();
                }
            }
        }
        let req = json!({ "protocol": 1, "verb": "capabilities", "machineId": target.machine_id });
        let caps = match self.invoke_helper(&binding, &target, &req).await {
            Ok(reply) => parse_capabilities(&reply, &target.machine_id),
            Err(_) => None,
        };
        self.caps_cache.lock().unwrap().insert(
            server_id.to_string(),
            CachedCaps {
                generation: profile.generation,
                policy_revision: profile.policy_revision,
                caps: caps.clone(),
                expires_at: Instant::now() + Duration::from_secs(30),
            },
        );
        caps
    }

    pub async fn create_plan(
        &self,
        server_id: &str,
        generation: i64,
        kind: &str,
        targets: Vec<String>,
    ) -> AppResult<ChangePlan> {
        let profile = self.store.get_server(server_id)?;
        if profile.generation != generation {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
        }
        if !profile.access.view || !profile.access.guided_actions {
            return Err(AppError::forbidden("guidedAccessDenied", "Guided actions are disabled for this server."));
        }
        validate_targets(kind, &targets)?;
        let (binding, target, _) = self.observations.verified_binding(server_id)?;

        let req = json!({
            "protocol": 1,
            "verb": "inspect",
            "machineId": target.machine_id,
            "kind": kind,
            "targets": targets,
        });
        let reply = self.invoke_helper(&binding, &target, &req).await?;
        let ev = reply
            .get("evidence")
            .ok_or_else(|| AppError::unavailable("invalidActionResponse", "Missing evidence from remote helper."))?;

        let revision = ev.get("revision").and_then(Value::as_str).unwrap_or("").to_string();
        let adapter_version = ev.get("adapterVersion").and_then(Value::as_str).unwrap_or("").to_string();
        if adapter_version != ADAPTER_VERSION || revision.is_empty() || revision.len() > 12_000 {
            return Err(AppError::unavailable("invalidActionResponse", "Unexpected helper adapter version or revision."));
        }
        let blockers = str_vec(ev.get("blockers"));
        let impact = str_vec(ev.get("impact"));
        let preconditions = str_vec(ev.get("preconditions"));
        let verification = str_vec(ev.get("verification"));
        let recovery = ev.get("recovery").and_then(Value::as_str).unwrap_or("No verified rollback").to_string();
        let execution_description = ev
            .get("executionDescription")
            .and_then(Value::as_str)
            .unwrap_or("Production guided change.")
            .to_string();
        let packages: Vec<PackageChange> = match ev.get("packages") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|_| {
                AppError::unavailable("invalidActionResponse", "Action helper returned malformed package plan.")
            })?,
        };
        let workload: Option<WorkloadChange> = match ev.get("workload") {
            None | Some(Value::Null) => None,
            Some(v) => Some(serde_json::from_value(v.clone()).map_err(|_| {
                AppError::unavailable("invalidActionResponse", "Action helper returned malformed workload plan.")
            })?),
        };

        for pkg in &packages {
            if pkg.held || !matches!(pkg.effect.as_str(), "upgrade" | "add") {
                return Err(AppError::conflict(
                    "planBlocked",
                    format!("Package transaction for {} is outside allowed upgrade policy.", pkg.name),
                ));
            }
        }

        let plan_id = Uuid::new_v4().to_string();
        let operation_id = Uuid::new_v4().to_string();
        let expires_at = (Utc::now() + chrono::Duration::minutes(3))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let manifest_hash = compute_manifest_hash(
            &profile,
            &target,
            kind,
            &targets,
            &revision,
            &packages,
            workload.as_ref(),
        );
        let plan = ChangePlan {
            id: plan_id.clone(),
            operation_id,
            server_id: profile.id.clone(),
            generation: profile.generation,
            policy_revision: profile.policy_revision,
            display_name: profile.display_name,
            alias: profile.alias,
            endpoint: target.endpoint,
            account: target.account,
            host_key: target.host_key,
            machine_id: target.machine_id,
            kind: kind.to_string(),
            targets,
            manifest_hash,
            expires_at,
            executable: blockers.is_empty(),
            status: "previewReady".into(),
            blockers,
            impact,
            preconditions,
            verification,
            recovery,
            packages,
            workload,
            execution_description,
            adapter_version,
            evidence_revision: revision,
        };
        let mut guard = self.plans.lock().unwrap();
        guard.retain(|_, p| p.server_id != server_id);
        guard.insert(plan_id, plan.clone());
        Ok(plan)
    }

    pub fn cancel_plan(&self, server_id: &str, plan_id: &str, manifest_hash: &str) -> AppResult<ChangeOperation> {
        let plan = {
            let mut guard = self.plans.lock().unwrap();
            let Some(p) = guard.get(plan_id) else {
                return Err(AppError::not_found("planNotFound", "Change preview not found or expired."));
            };
            if p.server_id != server_id || p.manifest_hash != manifest_hash {
                return Err(AppError::conflict("manifestMismatch", "Preview manifest does not match."));
            }
            guard.remove(plan_id).unwrap()
        };
        let op = build_operation(&plan, "cancelled", "Preview discarded before approval.");
        self.persist_operation(&op)?;
        let _ = self.store.retire_change(&op.plan_id, &op.id, &plan.manifest_hash, &op.host_key);
        Ok(op)
    }

    pub async fn approve_plan(
        self: &Arc<Self>,
        server_id: &str,
        plan_id: &str,
        manifest_hash: &str,
    ) -> AppResult<ChangeOperation> {
        let plan = {
            let mut guard = self.plans.lock().unwrap();
            let Some(p) = guard.get(plan_id) else {
                return Err(AppError::not_found("planNotFound", "Change preview not found or already used."));
            };
            if p.server_id != server_id || p.manifest_hash != manifest_hash {
                return Err(AppError::conflict("manifestMismatch", "Preview manifest does not match."));
            }
            if !p.executable {
                return Err(AppError::conflict("planBlocked", "Preview has blocking prerequisites."));
            }
            let expires = DateTime::parse_from_rfc3339(&p.expires_at)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now() - chrono::Duration::seconds(1));
            if expires <= Utc::now() {
                guard.remove(plan_id);
                return Err(AppError::conflict("planExpired", "Change preview expired. Generate a new preview."));
            }
            guard.remove(plan_id).unwrap()
        };

        let profile = self.store.get_server(server_id)?;
        if profile.generation != plan.generation
            || profile.policy_revision != plan.policy_revision
            || !profile.access.view
            || !profile.access.guided_actions
        {
            return Err(AppError::conflict("stalePolicy", "Server identity or permissions changed since preview."));
        }
        let (binding, target, _) = self.observations.verified_binding(server_id)?;
        if target.machine_id != plan.machine_id || target.host_key != plan.host_key {
            return Err(AppError::conflict("remoteIdentityMismatch", "Verified host identity changed since preview."));
        }

        let mut op = build_operation(&plan, "dispatching", "Approved change dispatched to the remote production helper.");
        self.persist_operation(&op)?;

        let accept_req = json!({
            "protocol": 1,
            "verb": "accept",
            "machineId": plan.machine_id,
            "operationId": plan.operation_id,
            "manifestHash": plan.manifest_hash,
            "expiresAt": plan.expires_at,
            "revision": plan.evidence_revision,
        });
        match self.invoke_helper(&binding, &target, &accept_req).await {
            Ok(reply) => {
                let receipt_ok = reply.get("operationId").and_then(Value::as_str) == Some(op.id.as_str())
                    && reply.get("manifestHash").and_then(Value::as_str) == Some(plan.manifest_hash.as_str());
                let remote_status = reply.get("status").and_then(Value::as_str).unwrap_or("unknown");
                let verified = reply.get("verified").and_then(Value::as_bool).unwrap_or(false);
                let mapped = if receipt_ok { map_remote_status(remote_status, verified) } else { "outcomeUnknown" };
                let detail = if receipt_ok {
                    format!("Remote helper reported status: {remote_status}.")
                } else {
                    "Remote receipt identity did not match; reconciling status.".into()
                };
                push_op_event(&mut op, mapped, detail);
                self.persist_operation(&op)?;
            }
            Err(err) if err.code == "actionRejected" => {
                push_op_event(&mut op, "failed", format!("Remote helper rejected change: {}", err.message));
                self.persist_operation(&op)?;
                let _ = self.store.retire_change(&op.plan_id, &op.id, &plan.manifest_hash, &target.host_key);
            }
            Err(err) => {
                push_op_event(&mut op, "outcomeUnknown", format!("Acceptance unconfirmed ({}); reconciling status.", err.code));
                self.persist_operation(&op)?;
            }
        }

        if !matches!(op.status.as_str(), "succeeded" | "failed") {
            let mgr = self.clone();
            let op_id = op.id.clone();
            let sid = op.server_id.clone();
            let op_bg = op.clone();
            let b_bg = binding.clone();
            let t_bg = target.clone();
            let mh_bg = plan.manifest_hash.clone();
            let handle = tokio::spawn(async move { mgr.reconcile_loop(op_bg, b_bg, t_bg, mh_bg).await });
            self.reconcilers.lock().unwrap().insert(op_id, (sid, handle));
        } else {
            self.trigger_post_action_refresh(&op);
        }
        Ok(op)
    }

    pub async fn run_local_probe(&self, server_id: &str, url: &str) -> AppResult<Value> {
        let profile = self.store.get_server(server_id)?;
        if !profile.access.view || !profile.access.guided_actions {
            return Err(AppError::forbidden("guidedAccessDenied", "Enable View and Guided actions before running local probes."));
        }
        let caps = self.read_capabilities(server_id, false, false).await.ok_or_else(|| {
            AppError::unavailable("actionHelperUnavailable", "Production action helper is not installed or unreachable.")
        })?;
        if !caps.allowed_local_probes.iter().any(|u| u == url) {
            return Err(AppError::forbidden("probeNotAllowlisted", "Target local URL is not in the helper's localProbes allowlist."));
        }
        let (binding, target, _) = self.observations.verified_binding(server_id)?;
        let req = json!({
            "protocol": 1,
            "verb": "localProbe",
            "machineId": target.machine_id,
            "url": url,
        });
        let reply = self.invoke_helper(&binding, &target, &req).await?;
        Ok(reply.get("probe").cloned().unwrap_or(Value::Null))
    }

    pub fn list_operations(&self, server_id: &str) -> AppResult<Vec<ChangeOperation>> {
        let rows = self.store.list_operations(server_id)?;
        Ok(rows.into_iter().filter_map(|raw| serde_json::from_str(&raw).ok()).collect())
    }

    async fn reconcile_loop(
        self: Arc<Self>,
        mut op: ChangeOperation,
        binding: SshAliasBinding,
        target: VerifiedTarget,
        manifest_hash: String,
    ) {
        for _ in 0..120 {
            tokio::time::sleep(Duration::from_secs(3)).await;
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
                let detail = if mapped == "succeeded" { "Verification passed.".into() } else { format!("Remote journal reports status: {remote}.") };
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
        push_op_event(&mut op, "outcomeUnknown", "Reconciliation poll budget expired; verify status directly on host.".into());
        let _ = self.persist_operation(&op);
        self.reconcilers.lock().unwrap().remove(&op.id);
    }

    fn trigger_post_action_refresh(&self, op: &ChangeOperation) {
        let is_apt = op.kind == "aptRefresh" || op.kind == "packageUpdate";
        let is_svc = op.kind != "aptRefresh";
        self.observations.trigger_refresh(&op.server_id, is_svc, is_svc, is_apt);
    }

    fn persist_operation(&self, op: &ChangeOperation) -> AppResult<()> {
        let payload = serde_json::to_string(op)
            .map_err(|e| AppError::internal(format!("Operation serialization failed: {e}")))?;
        self.store.save_operation(&op.id, &op.plan_id, &op.server_id, &op.status, &payload)?;
        let _ = self.events_tx.send((
            "operation-changed".into(),
            json!({ "serverId": op.server_id, "operation": op }),
        ));
        Ok(())
    }

    async fn invoke_helper(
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
