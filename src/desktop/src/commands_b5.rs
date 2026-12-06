//! Batch 5 IPC dispatcher (`WP-B8` Helper Console, `WP-B9` ADR-009 OpenSSH Config Sync,
//! and `WP-B10` Parameterized Transfer Templates).

use crate::error::{AppError, AppResult};
use crate::helper_ops::{self, HelperCommandMode, HelperShellKind};
use crate::ssh_config_export;
use crate::state::AppState;
use crate::transfer_templates::{self, TransferTemplateInput};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn dispatch_b5(state: Arc<AppState>, cmd: &str, args: Value) -> Option<AppResult<Value>> {
    match cmd {
        "open_helper_powershell_console" => Some(handle_open_helper_console(state, args).await),
        "get_openssh_config_sync_status" => Some(handle_get_openssh_sync_status(state).await),
        "preview_openssh_config_sync" => Some(handle_preview_openssh_sync(state).await),
        "apply_openssh_config_sync" => Some(handle_apply_openssh_sync(state, args).await),
        "remove_openssh_config_sync" => Some(handle_remove_openssh_sync(state, args).await),
        "list_transfer_templates" => Some(handle_list_transfer_templates(&state)),
        "save_transfer_template" => Some(handle_save_transfer_template(&state, args)),
        "delete_transfer_template" => Some(handle_delete_transfer_template(&state, args)),
        _ => None,
    }
}

async fn handle_open_helper_console(state: Arc<AppState>, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        server_id: String,
        #[serde(default)]
        allowed_services: Vec<String>,
        #[serde(default)]
        shell: HelperShellKind,
        #[serde(default)]
        mode: HelperCommandMode,
        #[serde(default)]
        allow_sshd_pq_kex: Option<bool>,
    }
    let input: Input = parse_args(args)?;
    let store = state.store.clone();
    let command = tokio::task::spawn_blocking(move || {
        helper_ops::open_helper_powershell_console(
            &store,
            &input.server_id,
            &input.allowed_services,
            input.shell,
            input.mode,
            input.allow_sshd_pq_kex,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Helper console task failed: {e}")))??;
    Ok(json!({ "opened": true, "command": command }))
}

async fn handle_get_openssh_sync_status(state: Arc<AppState>) -> AppResult<Value> {
    let store = state.store.clone();
    let res = tokio::task::spawn_blocking(move || ssh_config_export::get_sync_status(&store))
        .await
        .map_err(|e| AppError::internal(format!("OpenSSH sync status task failed: {e}")))??;
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

async fn handle_preview_openssh_sync(state: Arc<AppState>) -> AppResult<Value> {
    let store = state.store.clone();
    let res = tokio::task::spawn_blocking(move || ssh_config_export::preview_sync(&store))
        .await
        .map_err(|e| AppError::internal(format!("OpenSSH sync preview task failed: {e}")))??;
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

async fn handle_apply_openssh_sync(state: Arc<AppState>, args: Value) -> AppResult<Value> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        #[serde(default)]
        approve_include: bool,
        #[serde(default)]
        overwrite_external: bool,
    }
    let input: Input = if args.is_null() { Input::default() } else { parse_args(args)? };
    let store = state.store.clone();
    let res = tokio::task::spawn_blocking(move || {
        ssh_config_export::apply_sync(&store, input.approve_include, input.overwrite_external)
    })
    .await
    .map_err(|e| AppError::internal(format!("OpenSSH sync apply task failed: {e}")))??;
    state.emit("fleet-changed", json!({}));
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

async fn handle_remove_openssh_sync(state: Arc<AppState>, args: Value) -> AppResult<Value> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        #[serde(default)]
        force_external: bool,
    }
    let input: Input = if args.is_null() { Input::default() } else { parse_args(args)? };
    let store = state.store.clone();
    let res = tokio::task::spawn_blocking(move || ssh_config_export::remove_sync(&store, input.force_external))
        .await
        .map_err(|e| AppError::internal(format!("OpenSSH sync remove task failed: {e}")))??;
    state.emit("fleet-changed", json!({}));
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

fn handle_list_transfer_templates(state: &AppState) -> AppResult<Value> {
    let list = transfer_templates::list_transfer_templates(state.store.db_path())?;
    Ok(serde_json::to_value(list).unwrap_or_else(|_| Value::Array(vec![])))
}

fn handle_save_transfer_template(state: &AppState, args: Value) -> AppResult<Value> {
    let input: TransferTemplateInput = parse_args(args)?;
    let saved = transfer_templates::save_transfer_template(state.store.db_path(), input)?;
    state.emit("snippets-changed", json!({}));
    Ok(serde_json::to_value(saved).unwrap_or(Value::Null))
}

fn handle_delete_transfer_template(state: &AppState, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        id: String,
    }
    let input: Input = parse_args(args)?;
    transfer_templates::delete_transfer_template(state.store.db_path(), &input.id)?;
    state.emit("snippets-changed", json!({}));
    Ok(json!({ "deleted": true }))
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> AppResult<T> {
    serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid command arguments: {e}")))
}
