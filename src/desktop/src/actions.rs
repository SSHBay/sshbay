//! Guided production action manager: capabilities, preview -> manifest hash -> approve,
//! remote receipt reconciliation, and automatic post-action observation refresh.

pub use crate::action_types::{
    is_valid_unit, ChangeOperation, ChangePlan, OperationEvent, PackageChange,
    ProductionCapabilities, WorkloadChange, ADAPTER_VERSION, MAX_SERVICES,
};
use crate::action_types::{
    build_operation, capabilities_record, compute_manifest_hash, map_remote_status, push_op_event,
    str_vec, validate_targets,
};
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::storage::Store;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use uuid::Uuid;

struct CachedCaps {
    asset_id: String,
    identity_epoch: i64,
    bound_target_hash: String,
    generation: i64,
    policy_revision: i64,
    caps: Option<ProductionCapabilities>,
    expires_at: Instant,
}

pub struct ActionManager {
    pub(crate) data_dir: PathBuf,
    pub(crate) store: Arc<Store>,
    pub(crate) observations: Arc<ObservationManager>,
    pub(crate) events_tx: broadcast::Sender<(String, Value)>,
    caps_cache: Mutex<HashMap<String, CachedCaps>>,
    plans: Mutex<HashMap<String, ChangePlan>>,
    pub(crate) reconcilers: Mutex<HashMap<String, (String, tokio::task::JoinHandle<()>)>>,
    teardown_epoch: Mutex<Arc<AtomicU64>>,
    tasks: Mutex<Option<Arc<crate::storage_backup::TaskTracker>>>,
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
            teardown_epoch: Mutex::new(Arc::new(AtomicU64::new(0))),
            tasks: Mutex::new(None),
        }
    }

    pub fn set_teardown_epoch(&self, epoch: Arc<AtomicU64>) {
        *self.teardown_epoch.lock().unwrap() = epoch;
    }

    pub fn set_tasks(&self, tasks: Arc<crate::storage_backup::TaskTracker>) {
        *self.tasks.lock().unwrap() = Some(tasks);
    }

    pub(crate) fn current_teardown_epoch(&self) -> u64 {
        self.teardown_epoch.lock().unwrap().load(Ordering::SeqCst)
    }

    /// Drops cached capabilities and unapproved plans. Running reconcilers are left to notice the
    /// change at their next fence check, so they record why they stopped instead of vanishing.
    pub fn invalidate_server(&self, server_id: &str) {
        self.caps_cache.lock().unwrap().remove(server_id);
        self.plans.lock().unwrap().retain(|_, p| p.server_id != server_id);
    }

    /// Recovery shutdown has started; background work must not start or write any more.
    pub(crate) fn recovery_started(&self) -> bool {
        self.tasks.lock().unwrap().as_ref().is_some_and(|t| t.is_cancelled())
    }

    pub fn cancel_all_reconcilers(&self) {
        let _ = self.cancel_all_reconcilers_handles();
    }

    pub fn cancel_all_reconcilers_handles(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut rec = self.reconcilers.lock().unwrap();
        rec.drain()
            .map(|(_, (_, h))| {
                h.abort();
                h
            })
            .collect()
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
        if crate::asset_query::get_server_os_family(self.store.db_path(), server_id).ok().as_deref() != Some("linux") {
            return None;
        }
        // CollectorFence Site 3: check the result against the fence this session connected under, so a
        // profile change between connect and teardown discards it instead of passing a freshly read fence.
        let (binding, target, fence) = self.observations.verified_session(server_id).ok()?;
        let session_rev = fence.session_revision;
        if !force_refresh {
            let guard = self.caps_cache.lock().unwrap();
            if let Some(entry) = guard.get(server_id) {
                if entry.asset_id == fence.asset_id
                    && entry.identity_epoch == fence.identity_epoch
                    && entry.bound_target_hash == fence.bound_target_hash
                    && entry.generation == profile.generation
                    && entry.policy_revision == profile.policy_revision
                    && entry.expires_at > Instant::now()
                {
                    return entry.caps.clone();
                }
            }
        }
        let req = json!({ "protocol": 1, "verb": "capabilities", "machineId": target.machine_id });
        let reply = self.invoke_helper(&binding, &target, &req).await;
        let (caps, caps_json) = capabilities_record(&reply, &target.machine_id)?;
        if !self.observations.session_revision_matches(server_id, session_rev) {
            crate::collector_fence::log_fence_discard(
                "capabilities_session", server_id, &fence.asset_id, fence.identity_epoch, fence.profile_generation, session_rev,
            );
            return None;
        }
        match crate::collector_fence::update_transport_capabilities_fenced(self.store.db_path(), &fence, server_id, &caps_json) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(e) => {
                eprintln!("[capabilities] could not store helper capabilities for server {server_id}: {}", e.code);
                return None;
            }
        }
        if !self.observations.session_revision_matches(server_id, session_rev) {
            return None;
        }
        self.caps_cache.lock().unwrap().insert(
            server_id.to_string(),
            CachedCaps {
                asset_id: fence.asset_id,
                identity_epoch: fence.identity_epoch,
                bound_target_hash: fence.bound_target_hash,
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
        crate::asset_query::require_linux_server(self.store.db_path(), server_id, "Guided actions")?;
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
        crate::asset_query::require_linux_server(self.store.db_path(), server_id, "Guided actions")?;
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
        crate::asset_query::require_linux_server(self.store.db_path(), server_id, "Guided actions")?;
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
        let (binding, target, fence) = self.observations.verified_session(server_id)?;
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
            if !self.recovery_started() {
                let mgr = self.clone();
                let op_id = op.id.clone();
                let sid = op.server_id.clone();
                let op_bg = op.clone();
                let b_bg = binding.clone();
                let t_bg = target.clone();
                let mh_bg = plan.manifest_hash.clone();
                let handle = tokio::spawn(async move { mgr.reconcile_loop(op_bg, b_bg, t_bg, fence, mh_bg).await });
                self.reconcilers.lock().unwrap().insert(op_id, (sid, handle));
            }
        } else {
            self.trigger_post_action_refresh(&op);
        }
        Ok(op)
    }

    pub async fn run_local_probe(&self, server_id: &str, url: &str) -> AppResult<Value> {
        crate::asset_query::require_linux_server(self.store.db_path(), server_id, "Local probes")?;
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
}
