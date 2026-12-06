//! Track B UX, authentication mode, transfer protocol, trust-store, and key-authorization IPC dispatcher (`WP-B0`/`WP-B1`).

use crate::error::{AppError, AppResult};
use crate::ssh_auth::{
    load_server_auth_modes, load_server_transfer_protocols, set_server_auth_mode,
    set_server_transfer_protocol, SshAuthMode, TransferProtocolPref,
};
use crate::ssh_discovery::DirectSshConfig;
use crate::ssh_key_authorize;
use crate::ssh_trust_store::{self, PinHostKeyInput, RotateHostKeyInput};
use crate::state::AppState;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn dispatch_ux(state: Arc<AppState>, cmd: &str, args: Value) -> Option<AppResult<Value>> {
    match cmd {
        "get_server_auth_modes" => Some(handle_get_server_auth_modes(&state)),
        "set_server_auth_mode" => Some(handle_set_server_auth_mode(&state, args)),
        "get_server_transfer_protocols" => Some(handle_get_server_transfer_protocols(&state)),
        "set_server_transfer_protocol" => Some(handle_set_server_transfer_protocol(&state, args)),
        "probe_ssh_host_key" => Some(handle_probe_ssh_host_key(&state, args).await),
        "pin_ssh_host_key" => Some(handle_pin_ssh_host_key(&state, args).await),
        "rotate_ssh_host_key" => Some(handle_rotate_ssh_host_key(&state, args).await),
        "generate_local_ssh_key" => Some(handle_generate_local_ssh_key(args).await),
        "prepare_ssh_key_authorization" => Some(handle_prepare_ssh_key_authorization(args)),
        "authorize_ssh_key_in_terminal" => Some(handle_authorize_ssh_key_in_terminal(&state, args).await),
        "launch_console_scp_transfer" => Some(handle_launch_console_scp(&state, args).await),
        "confirm_close_with_active_transfers" => Some(handle_confirm_close_transfers(&state)),
        "check_windows_credman_target" => Some(handle_check_windows_credman(state, args).await),
        _ => None,
    }
}

fn handle_get_server_auth_modes(state: &AppState) -> AppResult<Value> {
    let map = load_server_auth_modes(state.store.db_path())?;
    Ok(serde_json::to_value(map).unwrap_or_else(|_| json!({})))
}

fn handle_set_server_auth_mode(state: &AppState, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        server_id: String,
        auth_mode: String,
    }
    let input: Input = parse_args(args)?;
    let mode = SshAuthMode::parse(&input.auth_mode)?;
    set_server_auth_mode(state.store.db_path(), &input.server_id, mode)?;
    state.emit("fleet-changed", json!({ "serverId": input.server_id }));
    Ok(json!({ "serverId": input.server_id, "authMode": mode }))
}

fn handle_get_server_transfer_protocols(state: &AppState) -> AppResult<Value> {
    let map = load_server_transfer_protocols(state.store.db_path())?;
    Ok(serde_json::to_value(map).unwrap_or_else(|_| json!({})))
}

fn handle_set_server_transfer_protocol(state: &AppState, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        server_id: String,
        protocol: String,
    }
    let input: Input = parse_args(args)?;
    let pref = TransferProtocolPref::parse(&input.protocol)?;
    set_server_transfer_protocol(state.store.db_path(), &input.server_id, pref)?;
    state.emit("fleet-changed", json!({ "serverId": input.server_id }));
    Ok(json!({ "serverId": input.server_id, "protocol": pref }))
}

async fn handle_probe_ssh_host_key(state: &AppState, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        server_id: Option<String>,
        alias: Option<String>,
        direct: Option<DirectSshConfig>,
    }
    let input: Input = parse_args(args)?;
    let res = ssh_trust_store::probe_candidate_host_key(
        &state.data_dir,
        state.store.db_path(),
        input.server_id.as_deref(),
        input.alias.as_deref(),
        input.direct,
    )
    .await?;
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

async fn handle_pin_ssh_host_key(state: &AppState, args: Value) -> AppResult<Value> {
    let input: PinHostKeyInput = parse_args(args)?;
    let sid = input.server_id.clone();
    let res = ssh_trust_store::pin_ssh_host_key(&state.data_dir, state.store.db_path(), input).await?;
    state.emit("fleet-changed", json!({ "serverId": sid }));
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

async fn handle_rotate_ssh_host_key(state: &AppState, args: Value) -> AppResult<Value> {
    let input: RotateHostKeyInput = parse_args(args)?;
    let (res, affected_rdp) =
        ssh_trust_store::rotate_ssh_host_key(&state.data_dir, state.store.db_path(), input).await?;
    state.teardown_server_sessions(&res.server_id);
    for rid in &affected_rdp {
        state.rdp.stop_for_profile(rid);
    }
    state.emit("fleet-changed", json!({ "serverId": res.server_id }));
    state.emit("assets-changed", json!({}));
    if !affected_rdp.is_empty() {
        state.emit("rdp-sessions-changed", json!({}));
    }
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

async fn handle_generate_local_ssh_key(args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        key_name: String,
        comment: Option<String>,
    }
    let input: Input = parse_args(args)?;
    let res = ssh_key_authorize::generate_local_ssh_key(&input.key_name, input.comment.as_deref()).await?;
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

fn handle_prepare_ssh_key_authorization(args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        key_path: String,
    }
    let input: Input = parse_args(args)?;
    let res = ssh_key_authorize::prepare_ssh_key_authorization(&input.key_path)?;
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

async fn handle_authorize_ssh_key_in_terminal(state: &AppState, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        server_id: String,
        generation: i64,
        session_id: String,
        key_path: String,
    }
    let input: Input = parse_args(args)?;
    let res = ssh_key_authorize::authorize_ssh_key_in_terminal(
        state,
        &input.server_id,
        input.generation,
        &input.session_id,
        &input.key_path,
    )
    .await?;
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

async fn handle_launch_console_scp(state: &AppState, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        server_id: String,
        direction: String,
        local_path: String,
        remote_path: String,
        protocol: Option<String>,
    }
    let input: Input = parse_args(args)?;
    let proto = match input.protocol.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => crate::transfer_types::TransferProtocol::parse(raw)?,
        None => {
            let pref = crate::ssh_auth::get_server_transfer_protocol(state.store.db_path(), &input.server_id).unwrap_or_default();
            crate::transfer_types::TransferProtocol::from_pref(pref)
        }
    };
    let res = crate::scp_provider::launch_console_scp_transfer(
        &state.data_dir,
        &state.store,
        &input.server_id,
        &input.direction,
        &input.local_path,
        &input.remote_path,
        proto,
    )
    .await?;
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

fn handle_confirm_close_transfers(state: &AppState) -> AppResult<Value> {
    state.transfers.confirm_close();
    state.transfers.cancel_all();
    if let Some(app) = state.app_handle.get() {
        use tauri::Manager;
        if let Some(win) = app.get_webview_window("main") {
            let _ = win.close();
        }
    }
    Ok(json!({ "closing": true }))
}

async fn handle_check_windows_credman(state: Arc<AppState>, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Input {
        host: String,
        local_port: Option<u16>,
        profile_id: Option<String>,
    }
    let input: Input = parse_args(args)?;
    let rdp_store = state.rdp_store.clone();
    let res = tokio::task::spawn_blocking(move || {
        let conflicts = if let Some(lp) = input.local_port.filter(|&p| p > 0) {
            let profiles = rdp_store.list_profiles(None).unwrap_or_default();
            crate::rdp_credman::find_local_port_conflicts(&profiles, input.profile_id.as_deref(), &input.host, lp)
        } else {
            Vec::new()
        };
        crate::rdp_credman::inspect_termsrv_credential(&input.host, input.local_port, conflicts)
    })
    .await
    .map_err(|e| AppError::internal(format!("Credential lookup task failed: {e}")))??;
    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> AppResult<T> {
    serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid command arguments: {e}")))
}
