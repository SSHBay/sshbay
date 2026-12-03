//! Unified command dispatcher for Wave 2 desktop features:
//! OS-12 detachable windows, terminal replay, OS-09 live logs & Compose actions, OS-10 inspectors.

use crate::compose_actions;
use crate::error::{AppError, AppResult};
use crate::rdp_store::RdpProfileInput;
use crate::state::AppState;
use crate::system_inspect;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn dispatch_wave2(state: Arc<AppState>, cmd: &str, args: Value) -> Option<AppResult<Value>> {
    match cmd {
        "list_terminals" => Some(Ok(serde_json::to_value(state.terminals.list()).unwrap_or(Value::Array(vec![])))),
        "open_terminal" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                generation: i64,
                #[serde(default = "default_cols")]
                cols: u16,
                #[serde(default = "default_rows")]
                rows: u16,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .terminals
                    .open(&input.server_id, input.generation, input.cols, input.rows)
                    .await
                    .map(|info| serde_json::to_value(info).unwrap_or(Value::Null)),
            )
        }
        "terminal_write" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { session_id: String, data: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.terminals.write(&input.session_id, &input.data).map(|()| json!({ "ok": true })))
        }
        "terminal_resize" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { session_id: String, cols: u16, rows: u16 }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.terminals.resize(&input.session_id, input.cols, input.rows).map(|()| json!({ "ok": true })))
        }
        "close_terminal" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { session_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.terminals.close(&input.session_id).map(|()| json!({ "closed": true })))
        }
        "get_terminal_replay" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { session_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .terminals
                    .read_replay_base64(&input.session_id)
                    .map(|(data, seq)| json!({ "sessionId": input.session_id, "data": data, "seq": seq })),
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
                let pane = crate::windows::normalize_pane_kind(&input.pane)?;
                if matches!(pane, "files" | "logs") {
                    crate::asset_query::require_linux_server(state.store.db_path(), &profile.id, "Detached Linux tool pane")?;
                }
                let info = state.windows.detach(
                    app,
                    pane,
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
        "list_log_streams" => {
            Some(Ok(serde_json::to_value(state.log_streams.list()).unwrap_or(Value::Array(vec![]))))
        }
        "start_log_stream" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                kind: String,
                target_id: String,
                runtime: Option<String>,
                #[serde(default = "default_stream_tail")]
                tail: u16,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .log_streams
                    .start(&input.server_id, &input.kind, &input.target_id, input.runtime.as_deref(), input.tail)
                    .await
                    .map(|info| serde_json::to_value(info).unwrap_or(Value::Null)),
            )
        }
        "stop_log_stream" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { stream_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(Ok(json!({ "stopped": state.log_streams.stop(&input.stream_id) })))
        }
        "compose_stack_action" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                generation: Option<i64>,
                runtime: String,
                project: String,
                working_dir: Option<String>,
                action: String,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                compose_actions::run_compose_action(
                    &state.data_dir,
                    &state.store,
                    &state.observations,
                    &input.server_id,
                    input.generation,
                    &input.runtime,
                    &input.project,
                    input.working_dir.as_deref(),
                    &input.action,
                )
                .await,
            )
        }
        "get_system_schedule_firewall" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                system_inspect::inspect_schedule_and_firewall(&state.data_dir, &state.store, &state.observations, &input.server_id)
                    .await
                    .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
            )
        }
        "inspect_ssh_agent_keys" => {
            Some(
                system_inspect::inspect_local_ssh_agent()
                    .await
                    .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
            )
        }
        "list_rdp_profiles" => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                bastion_server_id: Option<String>,
            }
            let input: Input = if args.is_null() {
                Input::default()
            } else {
                match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) }
            };
            Some(
                state
                    .rdp_store
                    .list_profiles(input.bastion_server_id.as_deref())
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Array(vec![]))),
            )
        }
        "save_rdp_profile" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                id: Option<String>,
                #[serde(flatten)]
                profile: RdpProfileInput,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .rdp_store
                    .save_profile_with_change(input.id.as_deref(), input.profile)
                    .map(|(v, changed)| {
                        if changed {
                            state.rdp.stop_for_profile(&v.id);
                        }
                        state.emit("rdp-profiles-changed", json!({ "profileId": v.id }));
                        state.emit("assets-changed", json!({}));
                        serde_json::to_value(v).unwrap_or(Value::Null)
                    }),
            )
        }
        "delete_rdp_profile" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            state.rdp.stop_for_profile(&input.id);
            Some(state.rdp_store.delete_profile(&input.id).map(|deleted| {
                if deleted {
                    state.emit("rdp-profiles-changed", json!({ "profileId": input.id }));
                    state.emit("assets-changed", json!({}));
                }
                json!({ "deleted": deleted })
            }))
        }
        "list_rdp_sessions" => {
            Some(Ok(serde_json::to_value(state.rdp.list_sessions()).unwrap_or(Value::Array(vec![]))))
        }
        "launch_rdp_session" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { profile_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .rdp
                    .launch(&input.profile_id)
                    .await
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
            )
        }
        "focus_rdp_session" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { session_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.rdp.focus(&input.session_id).map(|focused| json!({ "focused": focused })))
        }
        "disconnect_rdp_session" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { session_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.rdp.disconnect(&input.session_id, "disconnected").map(|disconnected| json!({ "disconnected": disconnected })))
        }
        _ => None,
    }
}

fn default_stream_tail() -> u16 { 80 }
fn default_cols() -> u16 { 100 }
fn default_rows() -> u16 { 30 }

fn parse<T: serde::de::DeserializeOwned>(args: Value) -> AppResult<T> {
    serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid arguments: {e}")))
}
