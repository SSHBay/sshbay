//! Unified Asset IPC commands, desktop-only command policy, and schema backup/recovery handlers (ADR-008).

use crate::asset_model::{AssetProfileDeleteMode, DependentRdpStrategy};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::storage_backup::{
    delete_schema_backup, list_schema_backups, preflight_restore_pre_v4_backup,
    restore_pre_v4_backup_exclusive,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Returns `true` for core commands that MUST return `403 desktopOnlyCommand` over Web Access.
pub fn is_core_desktop_only_command(cmd: &str) -> bool {
    matches!(
        cmd,
        "detach_tool_pane"
            | "focus_detached_pane"
            | "dock_tool_pane"
            | "install_app_update"
            | "commander_list_local"
            | "commander_preview_local"
            | "commander_stat_local"
            | "commander_local_mkdir"
            | "commander_local_rename"
            | "commander_local_copy"
            | "commander_local_move"
            | "commander_local_delete"
            | "commander_upload"
            | "commander_download"
            | "download_remote_file"
            | "launch_rdp_session"
            | "focus_rdp_session"
            | "open_windows_credman"
            | "browse_ssh_key_file"
            | "ssh_agent_add_key"
            | "send_wake_on_lan"
            | "discover_putty_sessions"
            | "scan_local_ssh_keys"
            | "set_web_access"
            | "rotate_web_access_token"
            | "open_web_access_in_browser"
            | "open_external_link"
            | "restore_schema_backup"
            | "delete_schema_backup"
            | "confirm_recovery_exit"
    )
}

pub fn parse_dependent_rdp_strategy(raw: Option<&str>) -> AppResult<DependentRdpStrategy> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("block") => Ok(DependentRdpStrategy::BlockIfDependent),
        Some("detach") => Ok(DependentRdpStrategy::DetachBastion),
        Some("delete") => Ok(DependentRdpStrategy::DeleteDependentRdp),
        _ => Err(AppError::bad_request(
            "invalidDependentRdpAction",
            "dependentRdpAction must be block, detach, or delete.",
        )),
    }
}

pub async fn dispatch_assets(state: Arc<AppState>, cmd: &str, args: Value) -> Option<AppResult<Value>> {
    match cmd {
        "list_assets" => Some(
            state
                .asset_store
                .list_assets()
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Array(vec![]))),
        ),
        "get_asset" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { asset_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .asset_store
                    .get_asset(&input.asset_id)
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
            )
        }
        "list_asset_suggestions" => Some(
            state
                .asset_store
                .suggest_duplicate_assets()
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Array(vec![]))),
        ),
        "create_asset" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                display_name: String,
                os_family: Option<String>,
                os_distro: Option<String>,
                os_version: Option<String>,
                os_build: Option<String>,
                arch: Option<String>,
                notes: Option<String>,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = state
                .asset_store
                .create_standalone_asset(
                    &input.display_name,
                    input.os_family.as_deref(),
                    input.os_distro.as_deref(),
                    input.os_version.as_deref(),
                    input.os_build.as_deref(),
                    input.arch.as_deref(),
                    input.notes.as_deref(),
                )
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null));
            if res.is_ok() {
                state.emit("assets-changed", json!({}));
            }
            Some(res)
        }
        "update_asset_metadata" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                asset_id: String,
                display_name: Option<String>,
                os_family: Option<String>,
                os_distro: Option<String>,
                os_version: Option<String>,
                os_build: Option<String>,
                arch: Option<String>,
                notes: Option<String>,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = state
                .asset_store
                .update_asset_metadata_with_affected(
                    &input.asset_id,
                    input.display_name.as_deref(),
                    input.os_family.as_deref(),
                    input.os_distro.as_deref(),
                    input.os_version.as_deref(),
                    input.os_build.as_deref(),
                    input.arch.as_deref(),
                    input.notes.as_deref(),
                )
                .map(|(v, affected_ssh)| {
                    for sid in &affected_ssh {
                        state.teardown_server_sessions(sid);
                        if v.os_family != "linux" {
                            if let Some(app) = state.app_handle.get() {
                                state.windows.close_for_server(app, sid);
                            }
                        }
                    }
                    state.emit("assets-changed", json!({ "assetId": input.asset_id }));
                    serde_json::to_value(v).unwrap_or(Value::Null)
                });
            Some(res)
        }
        "set_primary_asset_transport" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { asset_id: String, transport_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = state
                .asset_store
                .set_primary_transport(&input.asset_id, &input.transport_id)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null));
            if res.is_ok() {
                state.emit("assets-changed", json!({ "assetId": input.asset_id }));
            }
            Some(res)
        }
        "link_asset_transport" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                asset_id: String,
                transport_id: String,
                #[serde(default)]
                force_on_conflict: bool,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = state
                .asset_store
                .link_transport_to_asset_with_options(&input.asset_id, &input.transport_id, input.force_on_conflict)
                .map(|(v, affected_ssh)| {
                    for sid in &affected_ssh {
                        state.teardown_server_sessions(sid);
                    }
                    state.emit("assets-changed", json!({ "assetId": input.asset_id }));
                    serde_json::to_value(v).unwrap_or(Value::Null)
                });
            Some(res)
        }
        "merge_assets" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                target_asset_id: String,
                source_asset_id: String,
                #[serde(default)]
                force_on_conflict: bool,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = state
                .asset_store
                .merge_assets_with_affected(&input.target_asset_id, &input.source_asset_id, input.force_on_conflict)
                .map(|(v, affected_ssh)| {
                    for sid in &affected_ssh {
                        state.teardown_server_sessions(sid);
                    }
                    state.emit("assets-changed", json!({ "assetId": input.target_asset_id }));
                    serde_json::to_value(v).unwrap_or(Value::Null)
                });
            Some(res)
        }
        "split_asset_transport" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { transport_id: String, new_display_name: Option<String> }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = state
                .asset_store
                .split_asset_transport_with_affected(&input.transport_id, input.new_display_name.as_deref())
                .map(|(old_a, new_a, affected_ssh)| {
                    for sid in &affected_ssh {
                        state.teardown_server_sessions(sid);
                    }
                    state.emit("assets-changed", json!({}));
                    json!({ "originalAsset": old_a, "newAsset": new_a })
                });
            Some(res)
        }
        "delete_asset" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                asset_id: String,
                #[serde(default)]
                mode: Option<String>,
                #[serde(default)]
                dependent_rdp_action: Option<String>,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let mode = match input.mode.as_deref().map(str::trim).unwrap_or("detach") {
                "delete" | "deleteProfiles" => AssetProfileDeleteMode::DeleteProfiles,
                "detach" | "detachProfiles" => AssetProfileDeleteMode::DetachProfiles,
                _ => return Some(Err(AppError::bad_request("invalidDeleteMode", "Asset delete mode must be detach or delete."))),
            };
            let strategy = match parse_dependent_rdp_strategy(input.dependent_rdp_action.as_deref()) {
                Ok(s) => s,
                Err(e) => return Some(Err(e)),
            };
            let res = state.asset_store.delete_asset(&input.asset_id, mode, strategy).map(|(ssh_ids, rdp_ids)| {
                let deleting_profiles = matches!(mode, AssetProfileDeleteMode::DeleteProfiles);
                for sid in &ssh_ids {
                    state.teardown_server_sessions(sid);
                    if deleting_profiles {
                        if let Some(app) = state.app_handle.get() {
                            state.windows.close_for_server(app, sid);
                        }
                    }
                }
                for rid in &rdp_ids {
                    state.rdp.stop_for_profile(rid);
                }
                state.emit("assets-changed", json!({ "assetId": input.asset_id }));
                if deleting_profiles && !ssh_ids.is_empty() {
                    state.emit("fleet-changed", json!({}));
                }
                if !rdp_ids.is_empty() {
                    state.emit("rdp-profiles-changed", json!({}));
                }
                json!({
                    "deleted": true,
                    "deletedServers": if deleting_profiles { ssh_ids.len() } else { 0 },
                    "affectedRdpProfiles": rdp_ids.len()
                })
            });
            Some(res)
        }
        "list_schema_backups" => {
            let dir = state.data_dir.clone();
            let res = tokio::task::spawn_blocking(move || list_schema_backups(&dir))
                .await
                .map_err(|e| AppError::internal(format!("Schema backup listing failed: {e}")))
                .and_then(|r| r)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Array(vec![])));
            Some(res)
        }
        "delete_schema_backup" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { filename: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let dir = state.data_dir.clone();
            let res = tokio::task::spawn_blocking(move || delete_schema_backup(&dir, &input.filename))
                .await
                .map_err(|e| AppError::internal(format!("Schema backup deletion failed: {e}")))
                .and_then(|r| r)
                .map(|()| json!({ "deleted": true }));
            Some(res)
        }
        "restore_schema_backup" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { filename: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            // Validate filename, exact presence, snapshot integrity, disk space, and external lock BEFORE shutdown.
            let preflight_dir = state.data_dir.clone();
            let preflight_name = input.filename.clone();
            let preflight = tokio::task::spawn_blocking(move || {
                preflight_restore_pre_v4_backup(&preflight_dir, &preflight_name)
            })
            .await
            .map_err(|e| AppError::internal(format!("Schema recovery preflight failed: {e}")))
            .and_then(|r| r);
            let clean_name = match preflight {
                Ok(n) => n,
                Err(e) => return Some(Err(e)),
            };
            if state
                .recovering
                .compare_exchange(
                    false,
                    true,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                )
                .is_err()
            {
                return Some(Err(AppError::unavailable(
                    "databaseMaintenanceLocked",
                    "A database recovery operation is already in progress.",
                )));
            }
            state.shutdown_for_recovery().await;
            let data_dir = state.data_dir.clone();
            let res = tokio::task::spawn_blocking(move || restore_pre_v4_backup_exclusive(&data_dir, &clean_name, true))
                .await
                .map_err(|e| AppError::internal(format!("Schema recovery task failed: {e}")))
                .and_then(|r| r);
            match res {
                Ok(v) => Some(Ok(serde_json::to_value(v).unwrap_or(Value::Null))),
                Err(err) => Some(Err(AppError::unavailable(
                    "restoreAbortedRestartRequired",
                    format!(
                        "Database restore stopped after runtime shutdown ({}): {}. Restart SSHBay before continuing.",
                        err.code, err.message
                    ),
                ))),
            }
        }
        "confirm_recovery_exit" => {
            if !state.recovering.load(std::sync::atomic::Ordering::SeqCst) {
                return Some(Err(AppError::conflict(
                    "recoveryNotActive",
                    "No completed database recovery requires an application exit.",
                )));
            }
            if let Some(app) = state.app_handle.get().cloned() {
                app.exit(0);
            }
            Some(Ok(json!({ "exiting": true })))
        }
        _ => None,
    }
}

fn parse<T: serde::de::DeserializeOwned>(args: Value) -> AppResult<T> {
    serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid arguments: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset_query::require_linux_server;
    use crate::asset_store::AssetStore;
    use crate::storage::Store;
    use crate::storage_backup::TaskTracker;
    use std::time::Duration;

    #[tokio::test]
    async fn desktop_only_recovery_policy_and_non_linux_guard_enforced() {
        assert!(is_core_desktop_only_command("restore_schema_backup"));
        assert!(is_core_desktop_only_command("delete_schema_backup"));
        assert!(!is_core_desktop_only_command("list_schema_backups"));
        assert_eq!(
            parse_dependent_rdp_strategy(Some("detach")).unwrap(),
            DependentRdpStrategy::DetachBastion
        );
        assert_eq!(
            parse_dependent_rdp_strategy(Some("delete")).unwrap(),
            DependentRdpStrategy::DeleteDependentRdp
        );
        assert!(parse_dependent_rdp_strategy(Some("invalid")).is_err());

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let assets = AssetStore::open(&db).unwrap();
        let srv = store.add_server("Win Host", "win-host").unwrap();
        let asset = assets.get_asset_for_server(&srv.id).unwrap();
        assets
            .update_asset_metadata(&asset.id, None, Some("windows"), None, None, None, None, None)
            .unwrap();
        let err = require_linux_server(&db, &srv.id, "Container exec").unwrap_err();
        assert_eq!(err.code, "unsupportedPlatform");

        let tracker = TaskTracker::new();
        let mut rx = tracker.subscribe_cancel();
        tracker.spawn_tracked(async move {
            let _ = rx.changed().await;
        });
        tracker.cancel_and_await_all(Duration::from_secs(2)).await;
        assert!(tracker.is_cancelled());
    }
}
