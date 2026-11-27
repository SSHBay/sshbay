//! Public Apache-2.0 extension boundary so commercial plugins (e.g. SSHBay Pro) can compose
//! cleanly on top of `sshbay_lib` without the Open Source core depending on proprietary code.

use crate::error::AppResult;
use crate::snippets::WorkspacePrefs;
use crate::storage::Store;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Clone)]
pub struct ExtensionContext {
    pub data_dir: PathBuf,
    pub store: Arc<Store>,
    pub prefs: Arc<WorkspacePrefs>,
    pub events_tx: broadcast::Sender<(String, Value)>,
}

impl ExtensionContext {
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
    pub server_id: String,
    pub display_name: String,
    pub alias: String,
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    pub disk: Option<f64>,
    pub observed_at: String,
}

pub type ExtFuture = Pin<Box<dyn Future<Output = AppResult<Value>> + Send>>;

pub trait SshbayExtension: Send + Sync {
    fn descriptor(&self, ctx: &ExtensionContext) -> ExtensionDescriptor;

    fn metric_retention_days(&self, _ctx: &ExtensionContext) -> Option<i64> {
        None
    }

    fn dispatch(&self, _ctx: ExtensionContext, _cmd: &str, _args: Value) -> Option<ExtFuture> {
        None
    }

    fn on_metric_sample(&self, _ctx: ExtensionContext, _event: MetricAlertEvent) {}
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

    pub fn metric_retention_days(&self, ctx: &ExtensionContext) -> i64 {
        let max_ext = self
            .items
            .iter()
            .filter_map(|ext| ext.metric_retention_days(ctx))
            .max()
            .unwrap_or(7);
        7_i64.max(max_ext).clamp(7, 3650)
    }

    pub async fn dispatch(&self, ctx: ExtensionContext, cmd: &str, args: Value) -> Option<AppResult<Value>> {
        for ext in &self.items {
            if let Some(fut) = ext.dispatch(ctx.clone(), cmd, args.clone()) {
                return Some(fut.await);
            }
        }
        None
    }

    pub fn notify_metric_sample(&self, ctx: ExtensionContext, event: MetricAlertEvent) {
        for ext in &self.items {
            ext.on_metric_sample(ctx.clone(), event.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct DummyExt;

    impl SshbayExtension for DummyExt {
        fn descriptor(&self, _ctx: &ExtensionContext) -> ExtensionDescriptor {
            ExtensionDescriptor {
                id: "dummy".into(),
                name: "Dummy".into(),
                version: "0.1.0".into(),
                capabilities: json!({ "licensed": true }),
            }
        }

        fn metric_retention_days(&self, _ctx: &ExtensionContext) -> Option<i64> {
            Some(90)
        }

        fn dispatch(&self, _ctx: ExtensionContext, cmd: &str, _args: Value) -> Option<ExtFuture> {
            (cmd == "dummy_ping").then(|| Box::pin(async { Ok(json!({ "pong": true })) }) as ExtFuture)
        }
    }

    fn test_ctx(dir: &std::path::Path) -> ExtensionContext {
        let db = dir.join("control.sqlite3");
        let store = Arc::new(Store::open(&db).unwrap());
        let prefs = Arc::new(WorkspacePrefs::open(&db).unwrap());
        let (events_tx, _) = broadcast::channel(16);
        ExtensionContext {
            data_dir: dir.to_path_buf(),
            store,
            prefs,
            events_tx,
        }
    }

    #[tokio::test]
    async fn registry_defaults_to_seven_days_and_supports_extensions() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_ctx(dir.path());
        let empty = ExtensionRegistry::empty();
        assert!(empty.descriptors(&ctx).is_empty());
        assert_eq!(empty.metric_retention_days(&ctx), 7);
        assert!(empty.dispatch(ctx.clone(), "dummy_ping", Value::Null).await.is_none());

        let reg = ExtensionRegistry::new(vec![Arc::new(DummyExt)]);
        assert_eq!(reg.descriptors(&ctx).len(), 1);
        assert_eq!(reg.metric_retention_days(&ctx), 90);
        let res = reg.dispatch(ctx, "dummy_ping", Value::Null).await.unwrap().unwrap();
        assert_eq!(res["pong"], json!(true));
    }
}
