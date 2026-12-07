use crate::acl::prepare_data_dir;
use crate::actions::ActionManager;
use crate::asset_store::AssetStore;
use crate::automation_service::AutomationManager;
use crate::commander_transfer::TransferManager;
use crate::error::AppResult;
use crate::extensions::{ExtensionContext, ExtensionRegistry, SshbayExtension};
use crate::identity_store::IdentityStore;
use crate::log_stream::LogStreamManager;
use crate::observations::ObservationManager;
use crate::rdp::RdpManager;
use crate::rdp_store::RdpStore;
use crate::snippets::WorkspacePrefs;
use crate::storage::Store;
use crate::storage_backup::TaskTracker;
use crate::terminal::TerminalManager;
use crate::tunnels::TunnelManager;
use crate::web_server::{AssetFn, WebAccessManager};
use crate::windows::WindowManager;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::broadcast;

pub struct AppState {
    pub data_dir: PathBuf,
    pub store: Arc<Store>,
    pub asset_store: Arc<AssetStore>,
    pub prefs: Arc<WorkspacePrefs>,
    pub events_tx: broadcast::Sender<(String, Value)>,
    pub extensions: Arc<ExtensionRegistry>,
    pub observations: Arc<ObservationManager>,
    pub actions: Arc<ActionManager>,
    pub terminals: Arc<TerminalManager>,
    pub tunnels: Arc<TunnelManager>,
    pub identity_store: Arc<IdentityStore>,
    pub rdp_store: Arc<RdpStore>,
    pub rdp: Arc<RdpManager>,
    pub transfers: Arc<TransferManager>,
    pub log_streams: Arc<LogStreamManager>,
    pub web_access: Arc<WebAccessManager>,
    pub automation: Arc<AutomationManager>,
    pub windows: Arc<WindowManager>,
    pub app_handle: OnceLock<tauri::AppHandle>,
    pub updater_registered: AtomicBool,
    pub teardown_epoch: Arc<AtomicU64>,
    pub bg_tasks: Arc<TaskTracker>,
    pub recovering: AtomicBool,
}

impl AppState {
    pub fn initialize(web_root: PathBuf, asset_loader: Option<AssetFn>) -> AppResult<Arc<Self>> {
        Self::initialize_with_extensions(web_root, asset_loader, Vec::new())
    }

    pub fn initialize_with_extensions(
        web_root: PathBuf,
        asset_loader: Option<AssetFn>,
        ext_list: Vec<Arc<dyn SshbayExtension>>,
    ) -> AppResult<Arc<Self>> {
        let data_dir = prepare_data_dir()?;
        Self::initialize_in_dir(data_dir, web_root, asset_loader, ext_list)
    }

    pub fn initialize_in_dir(
        data_dir: PathBuf,
        web_root: PathBuf,
        asset_loader: Option<AssetFn>,
        ext_list: Vec<Arc<dyn SshbayExtension>>,
    ) -> AppResult<Arc<Self>> {
        let db_path = data_dir.join("control.sqlite3");
        // Normal desktop process startup intentionally clears any prior downgrade-exit marker.
        crate::storage_barrier::clear_downgrade_seal_marker(&db_path);
        let store = Arc::new(Store::open(&db_path)?);
        let prefer_pf = crate::storage_v3::get_meta_string(&db_path, "prefer_program_files_openssh")
            .ok()
            .flatten()
            .as_deref()
            == Some("true");
        crate::ssh_win32_verify::set_prefer_program_files_openssh(prefer_pf);
        let _ = crate::storage_v3::sweep_interrupted_rdp_operations(&db_path);
        let prefs = Arc::new(WorkspacePrefs::open(&db_path)?);
        let asset_store = Arc::new(AssetStore::open(&db_path)?);
        let bg_tasks = Arc::new(TaskTracker::new());
        let (events_tx, _) = broadcast::channel(1024);
        let teardown_epoch = Arc::new(AtomicU64::new(0));
        let extensions = Arc::new(ExtensionRegistry::new(ext_list));
        let observations = Arc::new(ObservationManager::new(
            data_dir.clone(),
            store.clone(),
            events_tx.clone(),
        ));
        observations.set_teardown_epoch(teardown_epoch.clone());
        let actions = Arc::new(ActionManager::new(
            data_dir.clone(),
            store.clone(),
            observations.clone(),
            events_tx.clone(),
        ));
        actions.set_teardown_epoch(teardown_epoch.clone());
        actions.set_tasks(bg_tasks.clone());
        let ext_ctx = ExtensionContext::new(
            data_dir.clone(),
            store.clone(),
            prefs.clone(),
            events_tx.clone(),
            bg_tasks.clone(),
        )
        .with_managers(observations.clone(), actions.clone());
        let ext_ref = extensions.clone();
        observations.set_sample_hook(Arc::new(move |ev| {
            ext_ref.notify_metric_sample(ext_ctx.clone(), ev);
        }));
        let terminals = Arc::new(TerminalManager::new(
            data_dir.clone(),
            store.clone(),
            observations.clone(),
            events_tx.clone(),
        ));
        terminals.set_teardown_epoch(teardown_epoch.clone());
        let tunnels = Arc::new(TunnelManager::new(
            data_dir.clone(),
            store.clone(),
            observations.clone(),
            events_tx.clone(),
        ));
        tunnels.set_teardown_epoch(teardown_epoch.clone());
        let identity_store = Arc::new(IdentityStore::open(&db_path)?);
        let rdp_store = Arc::new(RdpStore::open(&db_path)?);
        let rdp = Arc::new(RdpManager::new(
            data_dir.clone(),
            store.clone(),
            rdp_store.clone(),
            observations.clone(),
            tunnels.clone(),
            events_tx.clone(),
        ));
        rdp.set_teardown_epoch(teardown_epoch.clone());
        rdp.set_hooks(identity_store.clone(), extensions.clone(), prefs.clone());
        rdp.set_tasks(bg_tasks.clone());
        let rdp_weak = Arc::downgrade(&rdp);
        observations.set_rdp_teardown_hook(Arc::new(move |rid| {
            if let Some(r) = rdp_weak.upgrade() {
                r.stop_for_profile(rid);
            }
        }));
        let transfers = Arc::new(TransferManager::new(
            data_dir.clone(),
            store.clone(),
            observations.clone(),
            events_tx.clone(),
        ));
        transfers.set_teardown_epoch(teardown_epoch.clone());
        let log_streams = Arc::new(LogStreamManager::new(
            data_dir.clone(),
            store.clone(),
            observations.clone(),
            events_tx.clone(),
        ));
        log_streams.set_teardown_epoch(teardown_epoch.clone());
        let web_access = Arc::new(WebAccessManager::new(
            data_dir.clone(),
            web_root,
            asset_loader,
            events_tx.clone(),
        ));
        let automation = Arc::new(AutomationManager::new(data_dir.clone(), events_tx.clone())?);
        let windows = Arc::new(WindowManager::new(events_tx.clone()));
        Ok(Arc::new(Self {
            data_dir,
            store,
            asset_store,
            prefs,
            events_tx,
            extensions,
            observations,
            actions,
            terminals,
            tunnels,
            identity_store,
            rdp_store,
            rdp,
            transfers,
            log_streams,
            web_access,
            automation,
            windows,
            app_handle: OnceLock::new(),
            updater_registered: AtomicBool::new(false),
            teardown_epoch,
            bg_tasks,
            recovering: AtomicBool::new(false),
        }))
    }

    pub fn teardown_server_sessions(&self, server_id: &str) {
        self.observations.disconnect(server_id);
        self.terminals.close_for_server(server_id);
        self.rdp.stop_for_server(server_id);
        self.tunnels.stop_for_server(server_id);
        self.transfers.cancel_for_server(server_id);
        self.log_streams.stop_for_server(server_id);
        self.actions.invalidate_server(server_id);
    }

    pub fn teardown_all_sessions(&self, reason: &'static str) {
        self.teardown_epoch.fetch_add(1, Ordering::SeqCst);
        self.terminals.close_all();
        self.rdp.stop_all(reason);
        self.tunnels.stop_all();
        if reason == "power-locked" || reason == "system-suspend" {
            self.transfers.interrupt_all_for_lock();
        } else {
            self.transfers.cancel_all();
        }
        self.log_streams.stop_all();
        self.observations.disconnect_all();
        self.actions.cancel_all_reconcilers();
    }

    pub async fn shutdown_for_recovery(&self) {
        self.automation.shutdown_async(Some(self)).await;
        self.web_access.stop_and_wait(std::time::Duration::from_secs(3)).await;
        self.teardown_epoch.fetch_add(1, Ordering::SeqCst);
        self.terminals.close_all();
        self.rdp.stop_all("schema-recovery");
        self.tunnels.stop_all();
        self.transfers.cancel_all();
        self.log_streams.stop_all();
        // Reconcile loops belong to the background task tracker, which awaits them below.
        self.actions.cancel_all_reconcilers();
        for mut h in self.observations.disconnect_all_handles() {
            if tokio::time::timeout(std::time::Duration::from_secs(2), &mut h).await.is_err() {
                h.abort();
                let _ = h.await;
            }
        }
        self.bg_tasks.cancel_and_await_all(std::time::Duration::from_secs(5)).await;
    }

    pub fn extension_context(&self) -> ExtensionContext {
        let teardown_epoch = self.teardown_epoch.clone();
        let terminals = self.terminals.clone();
        let rdp = self.rdp.clone();
        let tunnels = self.tunnels.clone();
        let transfers = self.transfers.clone();
        let log_streams = self.log_streams.clone();
        let observations = self.observations.clone();
        let actions = self.actions.clone();
        let teardown: crate::extensions::TeardownSessionsFn = Arc::new(move |reason| {
            teardown_epoch.fetch_add(1, Ordering::SeqCst);
            terminals.close_all();
            rdp.stop_all(reason);
            tunnels.stop_all();
            transfers.cancel_all();
            log_streams.stop_all();
            observations.disconnect_all();
            actions.cancel_all_reconcilers();
        });
        ExtensionContext::new(
            self.data_dir.clone(),
            self.store.clone(),
            self.prefs.clone(),
            self.events_tx.clone(),
            self.bg_tasks.clone(),
        )
        .with_managers(self.observations.clone(), self.actions.clone())
        .with_teardown(teardown)
    }

    pub fn emit(&self, event: &str, payload: Value) {
        let _ = self.events_tx.send((event.to_string(), payload));
    }
}
