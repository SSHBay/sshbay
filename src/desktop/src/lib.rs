pub mod acl;
pub mod action_reconcile;
pub mod action_types;
pub mod actions;
pub mod asset_backup;
mod asset_backup_rebind;
pub mod asset_model;
pub mod asset_mutations;
pub mod asset_query;
pub mod asset_store;
pub mod asset_sync;
pub mod asset_target_bind;
pub mod automation_core_ops;
pub mod automation_credman;
pub mod automation_crypto;
pub mod automation_dpapi;
pub mod automation_pipe;
pub mod automation_pipe_client;
mod automation_pipe_pair;
pub mod automation_pipe_win;
pub mod automation_policy;
pub mod automation_service;
pub mod automation_store;
mod automation_store_pair;
pub mod automation_types;
pub mod backup;
pub mod backup_import;
mod backup_server_import;
pub mod checks;
pub mod cli_doctor;
pub mod cli_output;
pub mod cli_parse;
pub mod collector_fence;
pub mod collector_scripts;
pub mod collectors;
pub mod commander_local;
pub mod commander_local_guard;
pub mod commander_remote;
pub mod commander_remote_script;
pub mod commander_stream;
pub mod commander_transfer;
mod commander_transfer_ops;
pub mod commander_types;
pub mod commander_wsl;
pub mod commands;
pub mod commands_assets;
pub mod commands_automation;
pub mod commands_b5;
pub mod commands_commander;
pub mod commands_extra;
pub mod commands_tools;
pub mod commands_ux;
pub mod commands_wave2;
pub mod commands_wave3;
pub mod compose_actions;
pub mod containers;
pub mod containers_scripts;
pub mod diagnostics;
pub mod edition;
pub mod error;
pub mod extensions;
pub mod file_transfer;
pub mod files;
pub mod helper;
pub mod helper_ops;
pub mod identity_store;
pub mod job_object;
pub mod log_stream;
pub mod metrics_history;
pub mod observations;
pub mod observations_poll;
pub mod observations_probe;
pub mod observations_types;
pub mod power;
pub mod processes;
pub mod putty_import;
pub mod rdp;
pub mod rdp_credman;
pub mod rdp_file;
mod rdp_launch;
pub mod rdp_store;
pub mod rdp_types;
pub mod scp_console;
pub mod scp_provider;
pub mod scp_quarantine;
pub mod server_atomic;
pub mod sftp_client;
pub mod sftp_commander;
pub mod sftp_path;
pub mod sftp_session;
pub mod sftp_stream;
pub mod sftp_transfer;
pub mod sftp_transfer_dir;
pub mod sftp_wire;
pub mod snippets;
pub mod ssh;
pub mod ssh_auth;
pub mod ssh_config_export;
mod ssh_config_export_parse;
mod ssh_config_export_verify;
pub mod ssh_diagnostics;
pub mod ssh_discovery;
pub mod ssh_discovery_include;
pub mod ssh_error_classify;
pub mod ssh_hostkey;
pub mod ssh_hostkey_probe;
pub mod ssh_identities;
pub mod ssh_kex;
pub mod ssh_kex_target;
pub mod ssh_key_authorize;
pub mod ssh_os_probe;
pub mod ssh_proxyjump;
pub mod ssh_proxyjump_cmd;
pub mod ssh_trust_resolve;
pub mod ssh_trust_store;
mod ssh_trust_store_io;
pub mod ssh_win32_verify;
#[cfg(windows)]
mod ssh_wintrust;
pub mod state;
pub mod storage;
pub mod storage_backup;
pub mod storage_barrier;
pub mod transfer_templates;
pub mod storage_restore;
pub mod storage_schema;
pub mod storage_v3;
pub mod storage_v4;
pub mod system_inspect;
pub mod system_inspect_script;
pub mod terminal;
pub mod terminal_spawn;
pub mod transfer_bridge;
pub mod transfer_queue;
pub mod transfer_types;
pub mod tunnels;
pub mod updates_qualify;
pub mod updater;
pub mod web_command_policy;
pub mod web_http;
pub mod web_server;
pub mod windows;
pub mod wol;

use commands::{dispatch_command, make_dispatch};
use serde_json::Value;
use state::AppState;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{Emitter, Manager};

#[tauri::command]
async fn invoke_cmd(
    state: tauri::State<'_, Arc<AppState>>,
    cmd: String,
    args: Option<Value>,
) -> Result<Value, error::AppError> {
    dispatch_command(state.inner().clone(), &cmd, args.unwrap_or(Value::Null)).await
}

fn resolve_web_root(app: &tauri::App) -> PathBuf {
    if let Ok(res_dir) = app.path().resource_dir() {
        let candidate = res_dir.join("web");
        if candidate.join("index.html").exists() && candidate.join("assets").is_dir() {
            return candidate;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent().map(std::path::Path::to_path_buf);
        for _ in 0..6 {
            if let Some(dir) = cur {
                for rel in ["src/ui/dist", "web"] {
                    let c = dir.join(rel);
                    if c.join("index.html").exists() && c.join("assets").is_dir() {
                        return c;
                    }
                }
                cur = dir.parent().map(std::path::Path::to_path_buf);
            }
        }
    }
    #[cfg(debug_assertions)]
    {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ui/dist")
    }
    #[cfg(not(debug_assertions))]
    {
        PathBuf::new()
    }
}

pub(crate) fn should_register_updater_plugin(
    extensions: &[Arc<dyn extensions::SshbayExtension>],
    updater_cfg: Option<&Value>,
) -> bool {
    if !extensions.iter().all(|e| e.supports_core_updater()) {
        return false;
    }
    let Some(obj) = updater_cfg.and_then(Value::as_object) else {
        return false;
    };
    let has_pubkey = obj
        .get("pubkey")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let has_endpoint = obj
        .get("endpoints")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
        });
    has_pubkey && has_endpoint
}

pub fn run() {
    run_with_context(tauri::generate_context!(), Vec::new());
}

pub fn run_with_context(
    context: tauri::Context<tauri::Wry>,
    extensions: Vec<Arc<dyn extensions::SshbayExtension>>,
) {
    let updater_enabled = should_register_updater_plugin(
        &extensions,
        context.config().plugins.0.get("updater"),
    );
    let ext_mutex = Arc::new(std::sync::Mutex::new(Some(extensions)));
    let mut builder = tauri::Builder::default().plugin(tauri_plugin_process::init());
    if updater_enabled {
        builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    }
    builder
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .setup(move |app| {
            let web_root = resolve_web_root(app);
            let asset_handle = app.handle().clone();
            let asset_loader: web_server::AssetFn = Arc::new(move |rel: &str| {
                asset_handle
                    .asset_resolver()
                    .get(rel.to_string())
                    .map(|a| a.bytes.to_vec())
            });
            let list = ext_mutex.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default();
            let app_state = AppState::initialize_with_extensions(web_root, Some(asset_loader), list)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let _ = app_state.app_handle.set(app.handle().clone());
            app_state
                .updater_registered
                .store(updater_enabled, std::sync::atomic::Ordering::Release);
            let state_bg = app_state.clone();
            tauri::async_runtime::spawn(async move {
                state_bg.extensions.start_background(state_bg.extension_context());
            });

            let handle = app.handle().clone();
            let mut rx = app_state.events_tx.subscribe();
            tauri::async_runtime::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok((event, payload)) => {
                            let _ = handle.emit(&event, payload);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            let state_web = app_state.clone();
            tauri::async_runtime::spawn(async move {
                state_web
                    .web_access
                    .start_if_enabled(make_dispatch(state_web.clone()))
                    .await;
            });

            let state_ret = app_state.clone();
            let mut cancel_rx = app_state.bg_tasks.subscribe_cancel();
            app_state.bg_tasks.spawn_tracked(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(300));
                loop {
                    tokio::select! {
                        _ = cancel_rx.changed() => {
                            if *cancel_rx.borrow() { break; }
                        }
                        _ = ticker.tick() => {
                            if *cancel_rx.borrow() { break; }
                            let days = state_ret.extensions.metric_retention_days(&state_ret.extension_context());
                            if let Err(e) = state_ret.store.run_retention_cleanup_days(days) {
                                eprintln!("[retention] metric and activity cleanup failed: {}", e.code);
                            }
                        }
                    }
                }
            });

            let (watcher, watcher_ready_rx) = power::PowerWatcher::start(app_state.clone());
            app.manage(watcher);
            let state_auto = app_state.clone();
            tauri::async_runtime::spawn(async move {
                // Wait until WTSRegisterSessionNotification finishes before probing desktop unlock.
                let watcher_ok = tokio::task::spawn_blocking(move || {
                    watcher_ready_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap_or(false)
                })
                .await
                .unwrap_or(false);
                let epoch_before = state_auto.automation.lifecycle_epoch();
                let unlocked = watcher_ok && power::is_workstation_unlocked();
                state_auto
                    .automation
                    .mark_ready_if_epoch(state_auto.clone(), unlocked, epoch_before);
            });
            app.manage(app_state);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" {
                    let state = window.state::<Arc<AppState>>();
                    let active = state.transfers.active_or_queued_count();
                    if active > 0 && !state.transfers.is_close_confirmed() {
                        use tauri::Emitter;
                        api.prevent_close();
                        let _ = window.emit("transfers-close-requested", serde_json::json!({ "activeCount": active }));
                    }
                }
            } else if let tauri::WindowEvent::Destroyed = event {
                let state = window.state::<Arc<AppState>>();
                if window.label() == "main" {
                    if let Some(app) = state.app_handle.get() {
                        state.windows.close_all(app);
                    }
                    window.state::<power::PowerWatcher>().stop();
                    state.automation.shutdown(Some(&state));
                    state.teardown_all_sessions("app-exit");
                    state.web_access.stop();
                } else if let Some(info) = state.windows.on_window_destroyed(window.label()) {
                    if info.pane == "logs" {
                        state
                            .log_streams
                            .stop_matching(&info.server_id, info.target_id.as_deref());
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![invoke_cmd])
        .run(context)
        .expect("error while running SSHBay desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::{ExtensionContext, ExtensionDescriptor, SshbayExtension};
    use serde_json::json;

    struct NoUpdaterExt;

    impl SshbayExtension for NoUpdaterExt {
        fn descriptor(&self, _ctx: &ExtensionContext) -> ExtensionDescriptor {
            ExtensionDescriptor {
                id: "test.no-updater".into(),
                name: "No Updater Test".into(),
                version: "0.0.1".into(),
                capabilities: json!({}),
            }
        }

        fn supports_core_updater(&self) -> bool {
            false
        }
    }

    #[test]
    fn updater_plugin_registers_only_when_supported_and_configured() {
        let valid_cfg = json!({
            "pubkey": "test-key",
            "endpoints": ["https://example.invalid/latest.json"]
        });
        assert!(should_register_updater_plugin(&[], Some(&valid_cfg)));
        assert!(!should_register_updater_plugin(&[], None));
        assert!(!should_register_updater_plugin(&[], Some(&Value::Null)));
        assert!(!should_register_updater_plugin(&[], Some(&json!({}))));
        assert!(!should_register_updater_plugin(&[], Some(&json!({ "pubkey": "k", "endpoints": [] }))));
        assert!(!should_register_updater_plugin(&[], Some(&json!({ "pubkey": "", "endpoints": ["https://example.invalid/latest.json"] }))));

        let exts: Vec<Arc<dyn SshbayExtension>> = vec![Arc::new(NoUpdaterExt)];
        assert!(!should_register_updater_plugin(&exts, Some(&valid_cfg)));
        assert!(!should_register_updater_plugin(&exts, None));
    }
}
