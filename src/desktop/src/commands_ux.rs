//! Track B UX, authentication mode, transfer protocol, and trust-store IPC dispatcher (`WP-B0`+).

use crate::error::{AppError, AppResult};
use crate::ssh_auth::{
    load_server_auth_modes, load_server_transfer_protocols, set_server_auth_mode,
    set_server_transfer_protocol, SshAuthMode, TransferProtocolPref,
};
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

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> AppResult<T> {
    serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid command arguments: {e}")))
}
