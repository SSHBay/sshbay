//! Local Automation manager (`OS-14`): fail-closed lifecycle state (`ready`, `workstation_locked`,
//! `shutting_down`, `lifecycle_epoch`), serialized Named Pipe lifecycle, per-client rate &
//! concurrency caps, strict `ClientKind` + scope enforcement, instant revocation abort, and audit.

use crate::acl::current_user_sid_string;
use crate::asset_model::is_unsafe_display_char;
use crate::automation_core_ops::dispatch_core_capability;
use crate::automation_crypto::derive_pipe_name;
use crate::automation_pipe::{start_named_pipe_server, PipeServerHandle};
use crate::automation_policy::{enforce_client_kind_and_scope, ClientRateLimiter};
use crate::automation_store::AutomationStore;
use crate::automation_types::{
    AutomationAuditEntry, AutomationClientView, AutomationConfig, AutomationScope,
    AutomationStatus, ClientKind, IssuedScriptToken, StartedPairing,
};
use crate::error::{AppError, AppResult};
use crate::extensions::{AutomationCallContext, CallerOrigin};
use crate::state::AppState;
use chrono::{SecondsFormat, Utc};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::{broadcast, watch};
use uuid::Uuid;

struct ActivePipeSession {
    client_id: String,
    kind: ClientKind,
    abort_tx: watch::Sender<bool>,
}

fn sanitize_audit_field(raw: &str, max_len: usize) -> String {
    raw.chars().filter(|c| !is_unsafe_display_char(*c)).take(max_len).collect()
}

pub struct AutomationManager {
    pipe_name: String,
    store: Arc<AutomationStore>,
    ready: AtomicBool,
    shutting_down: AtomicBool,
    workstation_locked: AtomicBool,
    watcher_failed: AtomicBool,
    lifecycle_epoch: AtomicU64,
    next_session_id: AtomicU64,
    lifecycle_mu: Mutex<()>,
    apply_lock: tokio::sync::Mutex<()>,
    server_handle: Mutex<Option<PipeServerHandle>>,
    active_sessions: Mutex<HashMap<u64, ActivePipeSession>>,
    last_error: Mutex<Option<String>>,
    limiter: ClientRateLimiter,
    events_tx: broadcast::Sender<(String, Value)>,
}

impl AutomationManager {
    pub fn new(data_dir: PathBuf, events_tx: broadcast::Sender<(String, Value)>) -> AppResult<Self> {
        let user_sid = current_user_sid_string()?;
        let pipe_name = derive_pipe_name(&user_sid, &data_dir);
        let store = Arc::new(AutomationStore::load(data_dir));
        let last_error = Mutex::new(store.load_warning());
        Ok(Self {
            pipe_name, store, ready: AtomicBool::new(false), shutting_down: AtomicBool::new(false),
            workstation_locked: AtomicBool::new(true), watcher_failed: AtomicBool::new(false),
            lifecycle_epoch: AtomicU64::new(1), next_session_id: AtomicU64::new(1),
            lifecycle_mu: Mutex::new(()), apply_lock: tokio::sync::Mutex::new(()),
            server_handle: Mutex::new(None), active_sessions: Mutex::new(HashMap::new()),
            last_error, limiter: ClientRateLimiter::default(), events_tx,
        })
    }

    pub fn pipe_name(&self) -> &str { &self.pipe_name }
    pub fn store(&self) -> &Arc<AutomationStore> { &self.store }
    pub fn lifecycle_epoch(&self) -> u64 { self.lifecycle_epoch.load(Ordering::SeqCst) }
    pub fn is_workstation_locked(&self) -> bool { self.workstation_locked.load(Ordering::SeqCst) }
    pub fn is_ready(&self) -> bool { self.ready.load(Ordering::SeqCst) && !self.shutting_down.load(Ordering::SeqCst) }
    pub fn check_auth_failure_budget(&self) -> AppResult<()> { self.limiter.check_auth_failure_budget() }
    pub fn record_auth_failure(&self) { self.limiter.record_auth_failure(); }

    pub fn set_last_error(&self, err: Option<String>) {
        *self.last_error.lock().unwrap() = err;
        self.emit_state_changed("error-updated");
    }

    pub fn status(&self) -> AutomationStatus {
        let cfg = self.store.config();
        let listening = self.server_handle.lock().unwrap().as_ref().is_some_and(|h| !h.is_finished());
        AutomationStatus {
            enabled: cfg.enabled,
            pipe_listening: listening,
            ready: self.is_ready(),
            workstation_locked: self.is_workstation_locked(),
            shutting_down: self.shutting_down.load(Ordering::SeqCst),
            lifecycle_epoch: self.lifecycle_epoch(),
            pipe_name: self.pipe_name.clone(),
            active_client_count: self.store.active_client_count(),
            pending_pairing: self.store.pending_pairing_view(),
            last_error: self.last_error.lock().unwrap().clone(),
            config: cfg,
        }
    }

    /// Marks Desktop ready after initialization using an epoch-guarded unlock state.
    pub fn mark_ready(&self, state: Arc<AppState>, workstation_unlocked: bool) {
        let epoch_before = self.lifecycle_epoch();
        self.mark_ready_if_epoch(state, workstation_unlocked, epoch_before);
    }

    pub fn mark_ready_if_epoch(&self, state: Arc<AppState>, workstation_unlocked: bool, expected_epoch: u64) {
        {
            let _g = self.lifecycle_mu.lock().unwrap();
            if self.shutting_down.load(Ordering::SeqCst) {
                return;
            }
            if workstation_unlocked
                && !self.watcher_failed.load(Ordering::SeqCst)
                && self.lifecycle_epoch.load(Ordering::SeqCst) == expected_epoch
            {
                self.workstation_locked.store(false, Ordering::SeqCst);
            }
            self.ready.store(true, Ordering::SeqCst);
        }
        if self.store.config().enabled && !self.shutting_down.load(Ordering::SeqCst) {
            if let Err(e) = self.ensure_pipe_started(state) {
                eprintln!("[automation] could not start Named Pipe server: {}", e.message);
                *self.last_error.lock().unwrap() = Some(e.message);
            }
        }
        self.emit_state_changed("ready");
    }

    pub fn ensure_pipe_started(&self, state: Arc<AppState>) -> AppResult<()> {
        let mut guard = self.server_handle.lock().unwrap();
        if self.shutting_down.load(Ordering::SeqCst) {
            return Err(AppError::unavailable("automationDisabled", "SSHBay Desktop is shutting down."));
        }
        if guard.as_ref().is_some_and(PipeServerHandle::is_finished) {
            *guard = None;
        }
        if guard.is_none() {
            let handle = start_named_pipe_server(state, self.pipe_name.clone())?;
            *guard = Some(handle);
            *self.last_error.lock().unwrap() = None;
        }
        Ok(())
    }

    pub fn stop_pipe(&self) {
        if let Some(handle) = self.server_handle.lock().unwrap().take() {
            handle.stop();
        }
        self.abort_all_sessions();
    }

    pub async fn stop_pipe_and_wait(&self) {
        let handle = self.server_handle.lock().unwrap().take();
        self.abort_all_sessions();
        if let Some(h) = handle {
            h.stop_and_wait().await;
        }
    }

    pub async fn set_config(&self, state: Arc<AppState>, next: AutomationConfig) -> AppResult<AutomationStatus> {
        self.apply_config_update(state, move |_| next).await
    }

    pub async fn apply_config_update<F>(&self, state: Arc<AppState>, mutate: F) -> AppResult<AutomationStatus>
    where
        F: FnOnce(AutomationConfig) -> AutomationConfig,
    {
        let _lock = self.apply_lock.lock().await;
        let prev = self.store.config();
        let saved = self.store.set_config(mutate(prev.clone()))?;
        if !saved.enabled {
            self.store.cancel_pairing();
            let epoch = self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst) + 1;
            self.stop_pipe_and_wait().await;
            state.extensions.notify_automation_lifecycle_invalidated(state.extension_context(), "automation-disabled", epoch);
            *self.last_error.lock().unwrap() = None;
        } else {
            if prev.allow_pro_mcp && !saved.allow_pro_mcp {
                if self.store.pending_pairing_view().is_some_and(|p| p.client_kind == ClientKind::Mcp) {
                    self.store.cancel_pairing();
                }
                let epoch = self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst) + 1;
                self.abort_kind_sessions(ClientKind::Mcp);
                state.extensions.notify_automation_lifecycle_invalidated(state.extension_context(), "mcp-disabled", epoch);
            }
            if self.is_ready() {
                if let Err(e) = self.ensure_pipe_started(state) {
                    *self.last_error.lock().unwrap() = Some(e.message.clone());
                    return Err(e);
                }
            }
        }
        self.emit_state_changed("config-updated");
        Ok(self.status())
    }

    /// Synchronous, non-blocking lock + epoch bump + pipe abort suitable for `wnd_proc`.
    pub fn lock_and_bump_epoch(&self, reason: &'static str) -> u64 {
        let next_epoch = {
            let _g = self.lifecycle_mu.lock().unwrap();
            self.workstation_locked.store(true, Ordering::SeqCst);
            self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst) + 1
        };
        self.store.cancel_pairing();
        self.abort_all_sessions();
        self.emit_state_changed(reason);
        next_epoch
    }

    pub fn mark_watcher_failed(&self, state: Option<&AppState>, detail: &str) {
        let next_epoch = {
            let _g = self.lifecycle_mu.lock().unwrap();
            self.watcher_failed.store(true, Ordering::SeqCst);
            self.workstation_locked.store(true, Ordering::SeqCst);
            self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst) + 1
        };
        self.store.cancel_pairing();
        *self.last_error.lock().unwrap() = Some(detail.to_string());
        self.abort_all_sessions();
        if let Some(st) = state {
            st.extensions.notify_automation_lifecycle_invalidated(st.extension_context(), "watcher-failed", next_epoch);
        }
        self.emit_state_changed("watcher-failed");
    }

    /// Fail-closed invalidation on lock, suspend, console/RDP disconnect, logoff, or shutdown.
    pub fn invalidate_lifecycle(&self, state: Option<&AppState>, reason: &'static str, lock_workstation: bool) {
        let next_epoch = {
            let _g = self.lifecycle_mu.lock().unwrap();
            if lock_workstation {
                self.workstation_locked.store(true, Ordering::SeqCst);
            }
            self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst) + 1
        };
        self.store.cancel_pairing();
        self.abort_all_sessions();
        if let Some(st) = state {
            st.extensions.notify_automation_lifecycle_invalidated(st.extension_context(), reason, next_epoch);
        }
        self.emit_state_changed(reason);
    }

    /// Clears `workstation_locked` ONLY when `verified_unlocked == true`, watcher is healthy, AND
    /// no newer lock/invalidation bumped `lifecycle_epoch` since `expected_epoch`.
    pub fn mark_workstation_unlocked_if_epoch(&self, verified_unlocked: bool, expected_epoch: u64) -> bool {
        let _g = self.lifecycle_mu.lock().unwrap();
        if !verified_unlocked || self.watcher_failed.load(Ordering::SeqCst) || self.shutting_down.load(Ordering::SeqCst) {
            self.workstation_locked.store(true, Ordering::SeqCst);
            return false;
        }
        if self.lifecycle_epoch.load(Ordering::SeqCst) != expected_epoch {
            return false;
        }
        let prev = self.workstation_locked.swap(false, Ordering::SeqCst);
        if prev {
            self.emit_state_changed("workstation-unlocked");
        }
        true
    }

    pub fn shutdown(&self, state: Option<&AppState>) {
        let handle = {
            let mut guard = self.server_handle.lock().unwrap();
            self.shutting_down.store(true, Ordering::SeqCst);
            self.ready.store(false, Ordering::SeqCst);
            guard.take()
        };
        self.invalidate_lifecycle(state, "shutdown", true);
        if let Some(h) = handle {
            h.stop();
        }
    }

    pub async fn shutdown_async(&self, state: Option<&AppState>) {
        let _lock = self.apply_lock.lock().await;
        let handle = {
            let mut guard = self.server_handle.lock().unwrap();
            self.shutting_down.store(true, Ordering::SeqCst);
            self.ready.store(false, Ordering::SeqCst);
            guard.take()
        };
        self.invalidate_lifecycle(state, "shutdown", true);
        if let Some(h) = handle {
            h.stop_and_wait().await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_pairing(
        &self, kind: ClientKind, slug: &str, label: &str, scopes: &[AutomationScope],
        allowed_asset_ids: &[String], allowed_tags: &[String], require_session_prompt: Option<bool>,
        rate_limit_per_min: Option<u32>,
    ) -> AppResult<StartedPairing> {
        let cfg = self.store.config();
        if !cfg.enabled {
            return Err(AppError::forbidden("automationDisabled", "Enable Local Automation first before pairing a client."));
        }
        if kind == ClientKind::Mcp && !cfg.allow_pro_mcp {
            return Err(AppError::forbidden("mcpDisabled", "Enable the Controlled MCP Gateway in Pro settings before pairing an MCP client."));
        }
        let started = self.store.start_pairing(kind, slug, label, scopes, allowed_asset_ids, allowed_tags, require_session_prompt, rate_limit_per_min)?;
        self.emit_state_changed("pairing-started");
        Ok(started)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_cli_script_token(
        &self, slug: &str, label: &str, scopes: &[AutomationScope], allowed_asset_ids: &[String],
        allowed_tags: &[String], ttl_minutes: Option<u32>, rate_limit_per_min: Option<u32>,
    ) -> AppResult<IssuedScriptToken> {
        if !self.store.config().enabled {
            return Err(AppError::forbidden("automationDisabled", "Enable Local Automation first before issuing a script token."));
        }
        let issued = self.store.issue_cli_script_token(slug, label, scopes, allowed_asset_ids, allowed_tags, ttl_minutes, rate_limit_per_min)?;
        self.emit_state_changed("script-token-issued");
        Ok(issued)
    }

    pub fn update_client(
        &self, state: &AppState, client_id: &str, patch: crate::automation_store::ClientUpdatePatch<'_>,
    ) -> AppResult<AutomationClientView> {
        let view = self.store.update_client(client_id, patch)?;
        self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
        self.abort_client_sessions(client_id);
        state.extensions.notify_automation_client_revoked(state.extension_context(), client_id);
        self.emit_state_changed("client-updated");
        Ok(view)
    }

    pub fn revoke_client(&self, state: &AppState, client_id: &str) -> AppResult<AutomationClientView> {
        let view = self.store.revoke_client(client_id)?;
        self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
        self.abort_client_sessions(client_id);
        state.extensions.notify_automation_client_revoked(state.extension_context(), client_id);
        self.emit_state_changed("client-revoked");
        Ok(view)
    }

    pub fn delete_client(&self, state: &AppState, client_id: &str) -> AppResult<()> {
        self.store.delete_client(client_id)?;
        self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
        self.abort_client_sessions(client_id);
        self.limiter.remove_client(client_id);
        state.extensions.notify_automation_client_revoked(state.extension_context(), client_id);
        self.emit_state_changed("client-deleted");
        Ok(())
    }

    pub fn register_active_session(&self, client_id: &str, kind: ClientKind) -> (u64, watch::Receiver<bool>) {
        let id = self.next_session_id.fetch_add(1, Ordering::SeqCst);
        let (abort_tx, abort_rx) = watch::channel(false);
        self.active_sessions.lock().unwrap().insert(id, ActivePipeSession { client_id: client_id.to_string(), kind, abort_tx });
        (id, abort_rx)
    }

    pub fn unregister_active_session(&self, session_id: u64) {
        self.active_sessions.lock().unwrap().remove(&session_id);
    }

    fn abort_all_sessions(&self) {
        for sess in self.active_sessions.lock().unwrap().values() {
            let _ = sess.abort_tx.send(true);
        }
    }

    fn abort_client_sessions(&self, client_id: &str) {
        for sess in self.active_sessions.lock().unwrap().values() {
            if sess.client_id == client_id { let _ = sess.abort_tx.send(true); }
        }
    }

    fn abort_kind_sessions(&self, kind: ClientKind) {
        for sess in self.active_sessions.lock().unwrap().values() {
            if sess.kind == kind { let _ = sess.abort_tx.send(true); }
        }
    }

    pub fn ensure_accepting_connections(&self) -> AppResult<()> {
        if self.shutting_down.load(Ordering::SeqCst) || !self.ready.load(Ordering::SeqCst) {
            return Err(AppError::unavailable("desktopNotRunning", "SSHBay Desktop is starting up or shutting down."));
        }
        if !self.store.config().enabled {
            return Err(AppError::unavailable("automationDisabled", "Local automation is disabled in SSHBay Desktop settings."));
        }
        if self.is_workstation_locked() {
            return Err(AppError::new(401, "workstationLocked", "Windows workstation is locked or session state is unverified; unlock the desktop and re-authenticate."));
        }
        Ok(())
    }

    pub async fn authorize_and_dispatch(
        &self, state: Arc<AppState>, client_id: &str, session_epoch: u64, request_seq: u64,
        capability: &str, args: Value,
    ) -> AppResult<Value> {
        let started = Instant::now();
        let res = self.authorize_and_dispatch_inner(state, client_id, session_epoch, request_seq, capability, &args).await;
        let client = self.store.get_client_by_id(client_id);
        let (outcome, err_code) = match &res {
            Ok(_) => ("ok", None),
            Err(e) if e.status == 401 || e.status == 403 || e.status == 429 => ("denied", Some(e.code.clone())),
            Err(e) => ("error", Some(e.code.clone())),
        };
        let target_summary = args
            .get("assetId")
            .or_else(|| args.get("operationId"))
            .and_then(Value::as_str)
            .map(|s| sanitize_audit_field(s, 64));
        self.store.append_audit(AutomationAuditEntry {
            id: Uuid::new_v4().to_string(),
            occurred_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            client_id: Some(client_id.to_string()),
            client_slug: client.as_ref().map(|c| sanitize_audit_field(&c.slug, 48)),
            client_kind: client.as_ref().map(|c| c.kind),
            capability: sanitize_audit_field(capability, 64),
            outcome: outcome.into(), error_code: err_code,
            duration_ms: started.elapsed().as_millis() as u64,
            target_summary, lifecycle_epoch: self.lifecycle_epoch(),
        });
        let store_bg = self.store.clone();
        let _ = tokio::task::spawn_blocking(move || store_bg.persist_audit_if_dirty()).await;
        res
    }

    async fn authorize_and_dispatch_inner(
        &self, state: Arc<AppState>, client_id: &str, session_epoch: u64, request_seq: u64,
        capability: &str, args: &Value,
    ) -> AppResult<Value> {
        self.ensure_accepting_connections()?;
        if state.recovering.load(Ordering::SeqCst) {
            return Err(AppError::unavailable("databaseMaintenanceLocked", "SSHBay is in database recovery mode."));
        }
        if self.lifecycle_epoch() != session_epoch {
            return Err(AppError::new(401, "sessionInvalidated", "Session was invalidated by workstation lock, suspend, revocation, or restart; re-authenticate."));
        }
        let client = self.store.get_client_by_id(client_id)
            .ok_or_else(|| AppError::new(401, "clientRevoked", "Automation client no longer exists."))?;
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        if !client.is_active_at(&now) {
            return Err(AppError::new(401, if client.revoked_at.is_some() { "clientRevoked" } else { "clientExpired" }, "Automation client credential is revoked or expired."));
        }
        let cfg = self.store.config();
        let _inflight_guard = self.limiter.acquire(&client.id, client.rate_limit_per_min, cfg.max_concurrent_requests_per_client)?;
        enforce_client_kind_and_scope(&cfg, &client.kind, &client.scopes, capability)?;
        if self.store.touch_last_used(&client.id) {
            let store_bg = self.store.clone();
            tokio::task::spawn_blocking(move || { let _ = store_bg.persist_clients_if_dirty(); });
        }
        let caller = AutomationCallContext {
            client_id: client.id.clone(), client_slug: client.slug.clone(), client_kind: client.kind,
            scopes: client.scopes.clone(), allowed_asset_ids: client.allowed_asset_ids.clone(),
            allowed_tags: client.allowed_tags.clone(), require_session_prompt: client.require_session_prompt,
            lifecycle_epoch: session_epoch, token_fingerprint: client.token_fingerprint.clone(), request_seq,
        };
        if let Some(core_res) = dispatch_core_capability(state.clone(), &caller, capability, args.clone()).await {
            return core_res;
        }
        if capability.starts_with("pro.") || capability.starts_with("mcp.") {
            let ctx = state.extension_context().with_origin(CallerOrigin::Automation);
            if let Some(ext_res) = state.extensions.dispatch_capability(ctx, caller, capability, args.clone()).await {
                return ext_res;
            }
            return Err(AppError::forbidden("proFeatureRequired", format!("Capability '{capability}' requires SSHBay Pro.")));
        }
        Err(AppError::not_found("unknownCapability", format!("Unknown automation capability: {capability}")))
    }

    pub fn record_auth_event(
        &self, client_id: Option<&str>, client_slug: Option<&str>, client_kind: Option<ClientKind>,
        capability: &str, outcome: &str, error_code: Option<&str>,
    ) {
        self.store.append_audit(AutomationAuditEntry {
            id: Uuid::new_v4().to_string(),
            occurred_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            client_id: client_id.map(str::to_string),
            client_slug: client_slug.map(|s| sanitize_audit_field(s, 48)),
            client_kind, capability: sanitize_audit_field(capability, 64),
            outcome: outcome.to_string(),
            error_code: error_code.map(|s| sanitize_audit_field(s, 48)),
            duration_ms: 0, target_summary: None, lifecycle_epoch: self.lifecycle_epoch(),
        });
        let store_bg = self.store.clone();
        tokio::task::spawn_blocking(move || { let _ = store_bg.persist_audit_if_dirty(); });
    }

    fn emit_state_changed(&self, reason: &'static str) {
        let _ = self.events_tx.send(("automation-state-changed".into(), json!({ "reason": reason })));
    }
}
