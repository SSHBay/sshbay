//! Extended command handlers for SSH tunnels, files, diagnostics, snippets, tags, checks, web access & edition.

use crate::checks;
use crate::commands::make_dispatch;
use crate::diagnostics;
use crate::edition;
use crate::error::{AppError, AppResult};
use crate::files;
use crate::metrics_history;
use crate::snippets::AlertThresholds;
use crate::state::AppState;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn dispatch_extra(state: Arc<AppState>, cmd: &str, args: Value) -> Option<AppResult<Value>> {
    match cmd {
        "list_tunnels" => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: Option<String> }
            let input: Input = serde_json::from_value(args).unwrap_or_default();
            Some(Ok(serde_json::to_value(state.tunnels.list(input.server_id.as_deref())).unwrap_or(Value::Array(vec![]))))
        }
        "start_tunnel" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                local_port: u16,
                #[serde(default)]
                remote_host: String,
                #[serde(default)]
                remote_port: u16,
                #[serde(default)]
                label: String,
                #[serde(default = "default_tunnel_mode")]
                mode: String,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .tunnels
                    .start(&input.server_id, input.local_port, &input.remote_host, input.remote_port, &input.label, &input.mode)
                    .await
                    .map(|t| serde_json::to_value(t).unwrap_or(Value::Null)),
            )
        }
        "stop_tunnel" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { tunnel_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.tunnels.stop(&input.tunnel_id).map(|()| json!({ "stopped": true })))
        }
        "get_host_diagnostics" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                diagnostics::collect_host_diagnostics(&state.data_dir, &state.store, &state.observations, &input.server_id)
                    .await
                    .map(|d| serde_json::to_value(d).unwrap_or(Value::Null)),
            )
        }
        "list_remote_dir" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, path: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                files::list_remote_dir(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.path)
                    .await
                    .map(|d| serde_json::to_value(d).unwrap_or(Value::Null)),
            )
        }
        "preview_remote_file" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, path: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                files::preview_remote_file(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.path)
                    .await
                    .map(|f| serde_json::to_value(f).unwrap_or(Value::Null)),
            )
        }
        "list_snippets" => Some(state.prefs.list_snippets().map(|v| serde_json::to_value(v).unwrap_or(Value::Array(vec![])))),
        "get_metric_history" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, #[serde(default = "default_range")] range: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(metrics_history::query_metric_history(&state.store, &input.server_id, &input.range).map(|h| serde_json::to_value(h).unwrap_or(Value::Null)))
        }
        "list_tunnel_presets" => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: Option<String> }
            let input: Input = serde_json::from_value(args).unwrap_or_default();
            Some(state.prefs.list_tunnel_presets(input.server_id.as_deref()).map(|v| serde_json::to_value(v).unwrap_or(Value::Array(vec![]))))
        }
        "save_tunnel_preset" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                local_port: u16,
                #[serde(default)]
                remote_host: String,
                #[serde(default)]
                remote_port: u16,
                #[serde(default)]
                label: String,
                #[serde(default = "default_tunnel_mode")]
                mode: String,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            if let Err(e) = state.store.get_server(&input.server_id) { return Some(Err(e)); }
            Some(
                state
                    .prefs
                    .save_tunnel_preset(&input.server_id, input.local_port, &input.remote_host, input.remote_port, &input.label, &input.mode)
                    .map(|p| serde_json::to_value(p).unwrap_or(Value::Null)),
            )
        }
        "delete_tunnel_preset" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.prefs.delete_tunnel_preset(&input.id).map(|()| json!({ "deleted": true })))
        }
        "save_snippet" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { title: String, #[serde(default)] category: String, command: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.prefs.save_snippet(&input.title, &input.category, &input.command).map(|s| {
                state.emit("snippets-changed", json!({}));
                serde_json::to_value(s).unwrap_or(Value::Null)
            }))
        }
        "update_snippet" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { id: String, title: String, #[serde(default)] category: String, command: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.prefs.update_snippet(&input.id, &input.title, &input.category, &input.command).map(|s| {
                state.emit("snippets-changed", json!({}));
                serde_json::to_value(s).unwrap_or(Value::Null)
            }))
        }
        "delete_snippet" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.prefs.delete_snippet(&input.id).map(|()| {
                state.emit("snippets-changed", json!({}));
                json!({ "deleted": true })
            }))
        }
        "get_alert_thresholds" => Some(state.prefs.get_thresholds().map(|t| serde_json::to_value(t).unwrap_or(Value::Null))),
        "set_alert_thresholds" => {
            let input: AlertThresholds = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.prefs.set_thresholds(input).map(|t| serde_json::to_value(t).unwrap_or(Value::Null)))
        }
        "list_server_tags" => Some(state.prefs.list_tags().map(|t| serde_json::to_value(t).unwrap_or(Value::Null))),
        "set_server_tag" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, tag: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            if let Err(e) = state.store.get_server(&input.server_id) {
                return Some(Err(e));
            }
            Some(state.prefs.set_tag(&input.server_id, &input.tag).map(|t| serde_json::to_value(t).unwrap_or(Value::Null)))
        }
        "get_checks" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(checks::read_checks(&state.store, &input.server_id).map(|d| serde_json::to_value(d).unwrap_or(Value::Null)))
        }
        "add_check_endpoint" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                name: String,
                url: String,
                workload_id: Option<String>,
                #[serde(default = "default_status")]
                expected_status: u16,
                #[serde(default = "default_timeout")]
                timeout_ms: u64,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                checks::add_endpoint(
                    &state.store,
                    &input.server_id,
                    &input.name,
                    &input.url,
                    input.workload_id,
                    input.expected_status,
                    input.timeout_ms,
                )
                .map(|d| serde_json::to_value(d).unwrap_or(Value::Null)),
            )
        }
        "remove_check_endpoint" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, endpoint_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(checks::remove_endpoint(&state.store, &input.server_id, &input.endpoint_id).map(|d| serde_json::to_value(d).unwrap_or(Value::Null)))
        }
        "save_recovery" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, recovery: Vec<checks::RecoveryAttestation> }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(checks::save_recovery(&state.store, &input.server_id, input.recovery).map(|d| serde_json::to_value(d).unwrap_or(Value::Null)))
        }
        "run_checks" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(checks::run_all_checks(&state.store, &input.server_id).await.map(|d| serde_json::to_value(d).unwrap_or(Value::Null)))
        }
        "get_retention" => {
            let days = state.extensions.metric_retention_days(&state.extension_context());
            Some(state.store.retention_status_days(days).map(|r| serde_json::to_value(r).unwrap_or(Value::Null)))
        }
        "get_web_access" => Some(Ok(serde_json::to_value(state.web_access.status()).unwrap_or(Value::Null))),
        "set_web_access" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { enabled: bool, port: u16 }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .web_access
                    .apply(input.enabled, input.port, make_dispatch(state.clone()))
                    .await
                    .map(|s| serde_json::to_value(s).unwrap_or(Value::Null)),
            )
        }
        "rotate_web_access_token" => Some(state.web_access.rotate_token().map(|s| serde_json::to_value(s).unwrap_or(Value::Null))),
        "open_web_access_in_browser" => {
            let status = state.web_access.status();
            let Some(url) = status.url else {
                return Some(Err(AppError::bad_request("webAccessDisabled", "Enable 'Serve in browser' first.")));
            };
            Some(open_url_in_browser(&url).map(|()| json!({ "opened": true })))
        }
        "get_edition_info" => Some(Ok(
            serde_json::to_value(state.extensions.edition_info(&state.extension_context()))
                .unwrap_or(Value::Null),
        )),
        "open_external_link" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { key: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(edition::open_external_link(&input.key).map(|url| json!({ "opened": true, "url": url })))
        }
        "get_extensions" => {
            let list = state.extensions.descriptors(&state.extension_context());
            Some(Ok(serde_json::to_value(list).unwrap_or(Value::Array(vec![]))))
        }
        _ => None,
    }
}

fn default_range() -> String { "1h".into() }
fn default_tunnel_mode() -> String { "local".into() }
fn default_status() -> u16 { 200 }
fn default_timeout() -> u64 { 3000 }

fn parse<T: for<'de> Deserialize<'de>>(args: Value) -> AppResult<T> {
    serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid command arguments: {e}")))
}

fn open_url_in_browser(url: &str) -> AppResult<()> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| AppError::forbidden("unsafeUrl", "Invalid loopback URL."))?;
    let safe_chars = !url.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '&' | '|' | '<' | '>' | '^' | '%' | '"' | '\'' | '\\')
    });
    if parsed.scheme() != "http"
        || parsed.host_str() != Some("127.0.0.1")
        || parsed.port().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !safe_chars
    {
        return Err(AppError::forbidden("unsafeUrl", "Only loopback URLs can be opened."));
    }
    crate::edition::launch_browser_url(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_url_in_browser_rejects_non_loopback_urls() {
        for bad in [
            "https://example.com",
            "http://localhost:8080",
            "https://127.0.0.1:8080",
            "http://0.0.0.0:8080",
        ] {
            let err = open_url_in_browser(bad).unwrap_err();
            assert_eq!(err.code, "unsafeUrl");
        }
    }
}
