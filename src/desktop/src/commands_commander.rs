//! Command dispatcher for SSHBay Commander (OS-08) local, remote, and streaming transfer operations.

use crate::commander_local;
use crate::commander_remote;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn dispatch_commander(state: Arc<AppState>, cmd: &str, args: Value) -> Option<AppResult<Value>> {
    match cmd {
        "commander_list_local" => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct Input { path: Option<String> }
            let input: Input = serde_json::from_value(args).unwrap_or_default();
            let res = tokio::task::spawn_blocking(move || commander_local::list_local_dir(input.path.as_deref()))
                .await
                .map_err(|e| AppError::internal(format!("Local list task failed: {e}")))
                .and_then(|r| r)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null));
            Some(res)
        }
        "commander_preview_local" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { path: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = tokio::task::spawn_blocking(move || commander_local::preview_local_file(&input.path))
                .await
                .map_err(|e| AppError::internal(format!("Local preview task failed: {e}")))
                .and_then(|r| r)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null));
            Some(res)
        }
        "commander_stat_local" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { path: String, #[serde(default)] include_sha256: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = tokio::task::spawn_blocking(move || commander_local::stat_local_entry(&input.path, input.include_sha256))
                .await
                .map_err(|e| AppError::internal(format!("Local stat task failed: {e}")))
                .and_then(|r| r)
                .map(|v| serde_json::to_value(v).unwrap_or(Value::Null));
            Some(res)
        }
        "commander_local_mkdir" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { parent_dir: String, name: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = tokio::task::spawn_blocking(move || commander_local::local_mkdir(&input.parent_dir, &input.name))
                .await
                .map_err(|e| AppError::internal(format!("Local mkdir task failed: {e}")))
                .and_then(|r| r)
                .map(|p| json!({ "path": p }));
            Some(res)
        }
        "commander_local_rename" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { path: String, new_name: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = tokio::task::spawn_blocking(move || commander_local::local_rename(&input.path, &input.new_name))
                .await
                .map_err(|e| AppError::internal(format!("Local rename task failed: {e}")))
                .and_then(|r| r)
                .map(|p| json!({ "path": p }));
            Some(res)
        }
        "commander_local_copy" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { src_path: String, dest_dir: String, #[serde(default)] overwrite: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = tokio::task::spawn_blocking(move || commander_local::local_copy(&input.src_path, &input.dest_dir, input.overwrite))
                .await
                .map_err(|e| AppError::internal(format!("Local copy task failed: {e}")))
                .and_then(|r| r)
                .map(|p| json!({ "path": p }));
            Some(res)
        }
        "commander_local_move" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { src_path: String, dest_dir: String, #[serde(default)] overwrite: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = tokio::task::spawn_blocking(move || commander_local::local_move(&input.src_path, &input.dest_dir, input.overwrite))
                .await
                .map_err(|e| AppError::internal(format!("Local move task failed: {e}")))
                .and_then(|r| r)
                .map(|p| json!({ "path": p }));
            Some(res)
        }
        "commander_local_delete" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { path: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = tokio::task::spawn_blocking(move || commander_local::local_delete(&input.path))
                .await
                .map_err(|e| AppError::internal(format!("Local delete task failed: {e}")))
                .and_then(|r| r)
                .map(|()| json!({ "deleted": true }));
            Some(res)
        }
        "commander_list_remote" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, path: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                commander_remote::list_remote(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.path)
                    .await
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
            )
        }
        "commander_preview_remote" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, path: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                commander_remote::preview_remote(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.path)
                    .await
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
            )
        }
        "commander_stat_remote" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, path: String, #[serde(default)] include_sha256: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                commander_remote::stat_remote(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.path, input.include_sha256)
                    .await
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
            )
        }
        "commander_remote_mkdir" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, parent_dir: String, name: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                commander_remote::remote_mkdir(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.parent_dir, &input.name)
                    .await
                    .map(|p| json!({ "path": p })),
            )
        }
        "commander_remote_rename" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, path: String, new_name: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                commander_remote::remote_rename(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.path, &input.new_name)
                    .await
                    .map(|p| json!({ "path": p })),
            )
        }
        "commander_remote_copy" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, src_path: String, dest_dir: String, #[serde(default)] overwrite: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                commander_remote::remote_copy(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.src_path, &input.dest_dir, input.overwrite)
                    .await
                    .map(|p| json!({ "path": p })),
            )
        }
        "commander_remote_move" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, src_path: String, dest_dir: String, #[serde(default)] overwrite: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                commander_remote::remote_move(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.src_path, &input.dest_dir, input.overwrite)
                    .await
                    .map(|p| json!({ "path": p })),
            )
        }
        "commander_remote_delete" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, path: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                commander_remote::remote_delete(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.path)
                    .await
                    .map(|()| json!({ "deleted": true })),
            )
        }
        "commander_remote_chmod" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, path: String, mode_octal: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                commander_remote::remote_chmod(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.path, &input.mode_octal)
                    .await,
            )
        }
        "commander_upload" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, local_path: String, remote_dir: String, #[serde(default)] overwrite: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .transfers
                    .upload_local_file(&input.server_id, &input.local_path, &input.remote_dir, input.overwrite)
                    .await
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
            )
        }
        "commander_download" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, remote_path: String, local_dir: String, #[serde(default)] overwrite: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .transfers
                    .download_remote_to_local(&input.server_id, &input.remote_path, &input.local_dir, input.overwrite)
                    .await
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
            )
        }
        "commander_upload_bytes" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, remote_dir: String, file_name: String, data_base64: String, #[serde(default)] overwrite: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .transfers
                    .upload_bytes_to_remote(&input.server_id, &input.remote_dir, &input.file_name, &input.data_base64, input.overwrite)
                    .await
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
            )
        }
        "commander_cancel_transfer" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { transfer_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(Ok(json!({ "cancelled": state.transfers.cancel(&input.transfer_id) })))
        }
        "commander_list_transfers" => {
            Some(Ok(serde_json::to_value(state.transfers.list()).unwrap_or(Value::Array(vec![]))))
        }
        _ => None,
    }
}

fn parse<T: serde::de::DeserializeOwned>(args: Value) -> AppResult<T> {
    serde_json::from_value(args).map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid arguments: {e}")))
}
