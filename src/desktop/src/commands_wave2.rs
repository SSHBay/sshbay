//! Unified command dispatcher for Wave 2 desktop features:
//! OS-12 detachable windows, terminal replay, OS-09 live logs & Compose actions, OS-10 inspectors.

use crate::error::{AppError, AppResult};
use crate::state::AppState;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn dispatch_wave2(state: Arc<AppState>, cmd: &str, args: Value) -> Option<AppResult<Value>> {
    match cmd {
        "get_terminal_replay" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { session_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .terminals
                    .read_replay_base64(&input.session_id)
                    .map(|data| json!({ "sessionId": input.session_id, "data": data })),
            )
        }
        "list_detached_panes" => {
            Some(Ok(serde_json::to_value(state.windows.list()).unwrap_or(Value::Array(vec![]))))
        }
        "detach_tool_pane" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                pane: String,
                server_id: String,
                target_kind: Option<String>,
                target_id: Option<String>,
                runtime: Option<String>,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = (|| {
                let app = state
                    .app_handle
                    .get()
                    .ok_or_else(|| AppError::unavailable("desktopWindowUnavailable", "Detached windows require the SSHBay desktop app."))?;
                let profile = state.store.get_server(&input.server_id)?;
                let info = state.windows.detach(
                    app,
                    &input.pane,
                    &profile.id,
                    &profile.display_name,
                    input.target_kind,
                    input.target_id,
                    input.runtime,
                )?;
                Ok(serde_json::to_value(info).unwrap_or(Value::Null))
            })();
            Some(res)
        }
        "focus_detached_pane" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { label: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = (|| {
                let app = state
                    .app_handle
                    .get()
                    .ok_or_else(|| AppError::unavailable("desktopWindowUnavailable", "Detached windows require the SSHBay desktop app."))?;
                state.windows.focus(app, &input.label)
            })();
            Some(res)
        }
        "dock_tool_pane" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { label: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = (|| {
                let app = state
                    .app_handle
                    .get()
                    .ok_or_else(|| AppError::unavailable("desktopWindowUnavailable", "Detached windows require the SSHBay desktop app."))?;
                state.windows.dock(app, &input.label)
            })();
            Some(res)
        }
        _ => None,
    }
}

fn parse<T: serde::de::DeserializeOwned>(args: Value) -> AppResult<T> {
    serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid arguments: {e}")))
}
