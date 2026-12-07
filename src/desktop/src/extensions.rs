//! Public Apache-2.0 extension boundary so commercial plugins (e.g. SSHBay Pro) can compose
//! cleanly on top of `sshbay_lib` without the Open Source core depending on proprietary code.

use crate::actions::ActionManager;
use crate::edition::{edition_info, EditionInfo};
use crate::error::AppResult;
use crate::observations::ObservationManager;
use crate::snippets::WorkspacePrefs;
use crate::storage::Store;
use crate::storage_backup::TaskTracker;
pub use crate::web_command_policy::WebAccessPolicy;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerOrigin {
    Desktop,
    WebAccess,
    Automation,
}

#[derive(Debug, Clone)]
pub struct AutomationCallContext {
    pub client_id: String,
    pub client_slug: String,
    pub client_kind: crate::automation_types::ClientKind,
    pub scopes: Vec<crate::automation_types::AutomationScope>,
    pub allowed_asset_ids: Vec<String>,
    pub allowed_tags: Vec<String>,
    pub require_session_prompt: bool,
    pub lifecycle_epoch: u64,
    pub token_fingerprint: String,
    pub request_seq: u64,
}

pub type TeardownSessionsFn = Arc<dyn Fn(&'static str) + Send + Sync>;

#[derive(Clone)]
pub struct ExtensionContext {
    pub data_dir: PathBuf,
    pub store: Arc<Store>,
    pub prefs: Arc<WorkspacePrefs>,
    pub events_tx: broadcast::Sender<(String, Value)>,
    pub observations: Option<Arc<ObservationManager>>,
    pub actions: Option<Arc<ActionManager>>,
    /// Tracker that database recovery cancels and drains; extension background work registers here.
    pub tasks: Arc<TaskTracker>,
    /// Who invoked the current command. Extension dispatch receives the real caller origin.
    pub origin: CallerOrigin,
    /// Optional host callback to tear down live SSH/RDP/tunnel/terminal sessions after mutations.
    pub teardown_sessions: Option<TeardownSessionsFn>,
}

impl ExtensionContext {
    pub fn new(
        data_dir: PathBuf,
        store: Arc<Store>,
        prefs: Arc<WorkspacePrefs>,
        events_tx: broadcast::Sender<(String, Value)>,
        tasks: Arc<TaskTracker>,
    ) -> Self {
        Self {
            data_dir,
            store,
            prefs,
            events_tx,
            observations: None,
            actions: None,
            tasks,
            origin: CallerOrigin::Desktop,
            teardown_sessions: None,
        }
    }

    pub fn with_managers(
        mut self,
        observations: Arc<ObservationManager>,
        actions: Arc<ActionManager>,
    ) -> Self {
        self.observations = Some(observations);
        self.actions = Some(actions);
        self
    }

    pub fn with_origin(mut self, origin: CallerOrigin) -> Self {
        self.origin = origin;
        self
    }

    pub fn with_teardown(mut self, teardown: TeardownSessionsFn) -> Self {
        self.teardown_sessions = Some(teardown);
        self
    }

    pub fn teardown_all_sessions(&self, reason: &'static str) {
        if let Some(ref cb) = self.teardown_sessions {
            cb(reason);
        }
    }

    pub fn emit(&self, event: &str, payload: Value) {
        let _ = self.events_tx.send((event.to_string(), payload));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionDescriptor {
    pub id: String,
    pub name: String,
    pub version: String,
    pub capabilities: Value,
}

#[derive(Debug, Clone)]
pub struct MetricAlertEvent {
    pub asset_id: String,
    pub identity_epoch: i64,
    pub profile_generation: i64,
    pub server_id: String,
    pub display_name: String,
    pub alias: String,
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    pub disk: Option<f64>,
    pub observed_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct RdpLaunchAugment {
    pub extra_directives: Vec<String>,
    pub gateway_label: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RdpAuditEvent {
    pub session_id: String,
    pub profile_id: String,
    pub profile_name: String,
    pub target_host: String,
    pub target_port: u16,
    pub bastion_alias: Option<String>,
    pub gateway_hostname: Option<String>,
    pub username: Option<String>,
    pub auth_level: u8,
    pub drive_redirection: bool,
    pub started_at: String,
}

pub type ExtFuture = Pin<Box<dyn Future<Output = AppResult<Value>> + Send>>;

pub trait SshbayExtension: Send + Sync {
    fn descriptor(&self, ctx: &ExtensionContext) -> ExtensionDescriptor;

    fn edition_info(&self, _ctx: &ExtensionContext) -> Option<EditionInfo> {
        None
    }

    fn metric_retention_days(&self, _ctx: &ExtensionContext) -> Option<i64> {
        None
    }

    fn supports_core_updater(&self) -> bool {
        true
    }

    fn dispatch(&self, _ctx: ExtensionContext, _cmd: &str, _args: Value) -> Option<ExtFuture> {
        None
    }

    /// Dispatches a local automation capability (`pro.*` or `mcp.*`) on behalf of an authenticated
    /// CLI or MCP client. Core verifies `ClientKind`, scopes, rate limits, and workstation lock first.
    fn dispatch_capability(
        &self,
        _ctx: ExtensionContext,
        _caller: AutomationCallContext,
        _capability: &str,
        _args: Value,
    ) -> Option<ExtFuture> {
        None
    }

    /// Notifies extensions when local automation lifecycle is invalidated (lock, suspend, switch, shutdown).
    fn on_automation_lifecycle_invalidated(
        &self,
        _ctx: ExtensionContext,
        _reason: &'static str,
        _lifecycle_epoch: u64,
    ) {
    }

    /// Notifies extensions when an automation client is revoked so active MCP sessions terminate immediately.
    fn on_automation_client_revoked(&self, _ctx: ExtensionContext, _client_id: &str) {}

    /// Explicit Web Access decision for a command this extension dispatches. The default `None`
    /// keeps the command desktop-only: Web Access returns `403 desktopOnlyCommand` for it.
    fn web_access_policy(&self, _cmd: &str) -> Option<WebAccessPolicy> {
        None
    }

    fn on_metric_sample(&self, _ctx: ExtensionContext, _event: MetricAlertEvent) {}

    fn augment_rdp_launch(
        &self,
        _ctx: &ExtensionContext,
        _profile: &crate::rdp_types::RdpProfile,
    ) -> Option<RdpLaunchAugment> {
        None
    }

    fn on_rdp_session_started(&self, _ctx: ExtensionContext, _event: RdpAuditEvent) {}

    fn start_background(&self, _ctx: ExtensionContext) {}
}

pub struct ExtensionRegistry {
    items: Vec<Arc<dyn SshbayExtension>>,
}

impl ExtensionRegistry {
    pub fn empty() -> Self {
        Self { items: Vec::new() }
    }

    pub fn new(items: Vec<Arc<dyn SshbayExtension>>) -> Self {
        Self { items }
    }

    pub fn descriptors(&self, ctx: &ExtensionContext) -> Vec<ExtensionDescriptor> {
        self.items.iter().map(|ext| ext.descriptor(ctx)).collect()
    }

    pub fn edition_info(&self, ctx: &ExtensionContext) -> EditionInfo {
        self.items
            .iter()
            .find_map(|ext| ext.edition_info(ctx))
            .unwrap_or_else(edition_info)
    }

    pub fn metric_retention_days(&self, ctx: &ExtensionContext) -> i64 {
        let max_ext = self
            .items
            .iter()
            .filter_map(|ext| ext.metric_retention_days(ctx))
            .max()
            .unwrap_or(7);
        7_i64.max(max_ext).clamp(7, 3650)
    }

    pub fn supports_core_updater(&self) -> bool {
        self.items.iter().all(|ext| ext.supports_core_updater())
    }

    /// Most restrictive explicit decision across extensions: any `DesktopOnly` wins over `Allowed`.
    pub fn web_access_policy(&self, cmd: &str) -> Option<WebAccessPolicy> {
        let mut out = None;
        for ext in &self.items {
            match ext.web_access_policy(cmd) {
                Some(WebAccessPolicy::DesktopOnly) => return Some(WebAccessPolicy::DesktopOnly),
                Some(WebAccessPolicy::Allowed) => out = Some(WebAccessPolicy::Allowed),
                None => {}
            }
        }
        out
    }

    pub async fn dispatch(&self, ctx: ExtensionContext, cmd: &str, args: Value) -> Option<AppResult<Value>> {
        for ext in &self.items {
            if let Some(fut) = ext.dispatch(ctx.clone(), cmd, args.clone()) {
                return Some(fut.await);
            }
        }
        None
    }

    pub async fn dispatch_capability(
        &self,
        ctx: ExtensionContext,
        caller: AutomationCallContext,
        capability: &str,
        args: Value,
    ) -> Option<AppResult<Value>> {
        for ext in &self.items {
            if let Some(fut) = ext.dispatch_capability(ctx.clone(), caller.clone(), capability, args.clone()) {
                return Some(fut.await);
            }
        }
        None
    }

    pub fn notify_automation_lifecycle_invalidated(
        &self,
        ctx: ExtensionContext,
        reason: &'static str,
        lifecycle_epoch: u64,
    ) {
        for ext in &self.items {
            ext.on_automation_lifecycle_invalidated(ctx.clone(), reason, lifecycle_epoch);
        }
    }

    pub fn notify_automation_client_revoked(&self, ctx: ExtensionContext, client_id: &str) {
        for ext in &self.items {
            ext.on_automation_client_revoked(ctx.clone(), client_id);
        }
    }

    pub fn notify_metric_sample(&self, ctx: ExtensionContext, event: MetricAlertEvent) {
        for ext in &self.items {
            ext.on_metric_sample(ctx.clone(), event.clone());
        }
    }

    pub fn augment_rdp_launch(
        &self,
        ctx: &ExtensionContext,
        profile: &crate::rdp_types::RdpProfile,
    ) -> RdpLaunchAugment {
        let mut combined = RdpLaunchAugment::default();
        for ext in &self.items {
            if let Some(aug) = ext.augment_rdp_launch(ctx, profile) {
                combined.extra_directives.extend(aug.extra_directives);
                if combined.gateway_label.is_none() {
                    combined.gateway_label = aug.gateway_label;
                }
            }
        }
        combined
    }

    pub fn notify_rdp_session_started(&self, ctx: ExtensionContext, event: RdpAuditEvent) {
        for ext in &self.items {
            ext.on_rdp_session_started(ctx.clone(), event.clone());
        }
    }

    pub fn start_background(&self, ctx: ExtensionContext) {
        for ext in &self.items {
            ext.start_background(ctx.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct DummyExt {
        started: Arc<AtomicBool>,
    }

    impl SshbayExtension for DummyExt {
        fn descriptor(&self, _ctx: &ExtensionContext) -> ExtensionDescriptor {
            ExtensionDescriptor {
                id: "dummy".into(),
                name: "Dummy".into(),
                version: "0.1.0".into(),
                capabilities: json!({ "licensed": true }),
            }
        }

        fn edition_info(&self, _ctx: &ExtensionContext) -> Option<EditionInfo> {
            Some(EditionInfo {
                edition: "pro",
                edition_name: "Dummy Pro",
                license: "Commercial",
                version: "0.1.0",
                pro_url: crate::edition::PRO_WEBSITE_URL,
                is_placeholder_url: false,
            })
        }

        fn metric_retention_days(&self, _ctx: &ExtensionContext) -> Option<i64> {
            Some(90)
        }

        fn dispatch(&self, _ctx: ExtensionContext, cmd: &str, _args: Value) -> Option<ExtFuture> {
            (cmd == "dummy_ping").then(|| Box::pin(async { Ok(json!({ "pong": true })) }) as ExtFuture)
        }

        fn start_background(&self, _ctx: ExtensionContext) {
            self.started.store(true, Ordering::SeqCst);
        }
    }

    fn test_ctx(dir: &std::path::Path) -> ExtensionContext {
        let db = dir.join("control.sqlite3");
        let store = Arc::new(Store::open(&db).unwrap());
        let prefs = Arc::new(WorkspacePrefs::open(&db).unwrap());
        let (events_tx, _) = broadcast::channel(16);
        ExtensionContext::new(dir.to_path_buf(), store, prefs, events_tx, Arc::new(TaskTracker::new()))
    }

    #[tokio::test]
    async fn registry_defaults_to_seven_days_and_supports_extensions() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_ctx(dir.path());
        let empty = ExtensionRegistry::empty();
        assert!(empty.descriptors(&ctx).is_empty());
        assert_eq!(empty.edition_info(&ctx).edition, "open-source");
        assert_eq!(empty.metric_retention_days(&ctx), 7);
        assert!(empty.dispatch(ctx.clone(), "dummy_ping", Value::Null).await.is_none());

        let started = Arc::new(AtomicBool::new(false));
        let reg = ExtensionRegistry::new(vec![Arc::new(DummyExt { started: started.clone() })]);
        assert_eq!(reg.descriptors(&ctx).len(), 1);
        assert_eq!(reg.edition_info(&ctx).edition, "pro");
        assert_eq!(reg.metric_retention_days(&ctx), 90);
        reg.start_background(ctx.clone());
        assert!(started.load(Ordering::SeqCst));
        let torn_down = Arc::new(AtomicBool::new(false));
        let torn_down_cb = torn_down.clone();
        let ctx_td = ctx.clone().with_teardown(Arc::new(move |reason| {
            assert_eq!(reason, "test-import");
            torn_down_cb.store(true, Ordering::SeqCst);
        }));
        ctx_td.teardown_all_sessions("test-import");
        assert!(torn_down.load(Ordering::SeqCst));
        let res = reg.dispatch(ctx, "dummy_ping", Value::Null).await.unwrap().unwrap();
        assert_eq!(res["pong"], json!(true));
    }
}
