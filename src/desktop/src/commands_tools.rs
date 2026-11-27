//! Extended Open Source tool commands (SSH connection tests, downloads, backup, notes, prefs, updater).

use crate::backup;
use crate::commands::make_dispatch;
use crate::error::{AppError, AppResult};
use crate::file_transfer;
use crate::ssh_diagnostics;
use crate::ssh_discovery::DirectSshConfig;
use crate::state::AppState;
use crate::storage_v3;
use crate::updater;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn dispatch_tools(state: Arc<AppState>, cmd: &str, args: Value) -> Option<AppResult<Value>> {
    match cmd {
        "test_ssh_connection" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                #[serde(default)]
                alias: String,
                direct: Option<DirectSshConfig>,
            }
            let input: Input = match parse(args) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let alias = if input.alias.trim().is_empty() && input.direct.is_some() {
                "direct-probe".to_string()
            } else {
                input.alias.trim().to_string()
            };
            Some(
                ssh_diagnostics::test_connection_spec(&state.data_dir, &alias, input.direct)
                    .await
                    .map(|d| serde_json::to_value(d).unwrap_or(Value::Null)),
            )
        }
        "download_remote_file" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, path: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                file_transfer::download_remote_file(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.path)
                    .await
                    .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
            )
        }
        "set_server_notes" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, notes: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let db_path = state.data_dir.join("control.sqlite3");
            let res = storage_v3::set_server_notes(&db_path, &input.server_id, &input.notes)
                .map(|p| serde_json::to_value(p).unwrap_or(Value::Null));
            if res.is_ok() { state.emit("fleet-changed", json!({})); }
            Some(res)
        }
        "export_workspace_backup" => {
            let db_path = state.data_dir.join("control.sqlite3");
            Some(backup::export_workspace_backup(&state.store, &state.prefs, &db_path))
        }
        "import_workspace_backup" => {
            let db_path = state.data_dir.join("control.sqlite3");
            let res = backup::import_workspace_backup(&state.store, &state.prefs, &db_path, args)
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null));
            if res.is_ok() { state.emit("fleet-changed", json!({})); }
            Some(res)
        }
        "get_ui_prefs" => {
            let db_path = state.data_dir.join("control.sqlite3");
            Some(storage_v3::get_meta_string(&db_path, "ui_timezone").map(|tz| json!({ "timezone": tz.unwrap_or_else(|| "local".into()) })))
        }
        "set_ui_prefs" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { timezone: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let clean = if input.timezone == "utc" { "utc" } else if input.timezone == "local" { "local" } else {
                return Some(Err(AppError::bad_request("invalidTimezone", "Timezone must be local or utc.")));
            };
            let db_path = state.data_dir.join("control.sqlite3");
            Some(storage_v3::set_meta_string(&db_path, "ui_timezone", clean).map(|()| json!({ "timezone": clean })))
        }
        "get_update_settings" => {
            let db_path = state.data_dir.join("control.sqlite3");
            Some(updater::get_settings(&db_path).map(|s| serde_json::to_value(s).unwrap_or(Value::Null)))
        }
        "set_update_settings" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { auto_check_updates: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let db_path = state.data_dir.join("control.sqlite3");
            Some(updater::set_auto_check(&db_path, input.auto_check_updates).map(|s| serde_json::to_value(s).unwrap_or(Value::Null)))
        }
        "check_app_update" => Some(updater::check_for_update(&state).await.map(|r| serde_json::to_value(r).unwrap_or(Value::Null))),
        "install_app_update" => Some(updater::install_update(&state).await),
        _ => {
            let _ = make_dispatch;
            None
        }
    }
}

fn parse<T: serde::de::DeserializeOwned>(args: Value) -> AppResult<T> {
    serde_json::from_value(args).map_err(|e| AppError::bad_request("invalidInput", format!("Invalid arguments: {e}")))
}
