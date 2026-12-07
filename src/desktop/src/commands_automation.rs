//! Desktop-only Tauri IPC commands for configuring Local Automation (`#settings-automation`).
//! Every command here is registered in `DESKTOP_ONLY_COMMANDS` and blocked over Web Access.

use crate::automation_types::{AutomationScope, ClientKind};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> AppResult<T> {
    serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid command arguments: {e}")))
}

pub async fn dispatch_automation(
    state: Arc<AppState>,
    cmd: &str,
    args: Value,
) -> Option<AppResult<Value>> {
    match cmd {
        "automation_get_status" => Some(Ok(
            serde_json::to_value(state.automation.status()).unwrap_or(Value::Null),
        )),
        "automation_set_config" => Some(async {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Input {
                enabled: bool,
                #[serde(default)]
                allow_pro_mcp: Option<bool>,
                #[serde(default)]
                default_rate_limit_per_min: Option<u32>,
                #[serde(default)]
                max_concurrent_requests_per_client: Option<u32>,
                #[serde(default)]
                audit_retention_days: Option<u32>,
            }
            let input: Input = parse_args(args)?;
            let status = state
                .automation
                .apply_config_update(state.clone(), move |mut cfg| {
                    cfg.enabled = input.enabled;
                    if let Some(v) = input.allow_pro_mcp {
                        cfg.allow_pro_mcp = v;
                    }
                    if let Some(v) = input.default_rate_limit_per_min {
                        cfg.default_rate_limit_per_min = v;
                    }
                    if let Some(v) = input.max_concurrent_requests_per_client {
                        cfg.max_concurrent_requests_per_client = v;
                    }
                    if let Some(v) = input.audit_retention_days {
                        cfg.audit_retention_days = v;
                    }
                    cfg
                })
                .await?;
            Ok(serde_json::to_value(status).unwrap_or(Value::Null))
        }.await),
        "automation_list_clients" => Some(Ok(json!({
            "clients": state.automation.store().list_clients(),
        }))),
        "automation_start_pairing" => Some((|| {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Input {
                kind: ClientKind,
                slug: String,
                label: String,
                scopes: Vec<AutomationScope>,
                #[serde(default)]
                allowed_asset_ids: Vec<String>,
                #[serde(default)]
                allowed_tags: Vec<String>,
                #[serde(default)]
                require_session_prompt: Option<bool>,
                #[serde(default)]
                rate_limit_per_min: Option<u32>,
            }
            let input: Input = parse_args(args)?;
            let started = state.automation.start_pairing(
                input.kind,
                &input.slug,
                &input.label,
                &input.scopes,
                &input.allowed_asset_ids,
                &input.allowed_tags,
                input.require_session_prompt,
                input.rate_limit_per_min,
            )?;
            Ok(serde_json::to_value(started).unwrap_or(Value::Null))
        })()),
        "automation_cancel_pairing" => Some({
            state.automation.store().cancel_pairing();
            state.emit("automation-state-changed", json!({ "reason": "pairing-cancelled" }));
            Ok(serde_json::to_value(state.automation.status()).unwrap_or(Value::Null))
        }),
        "automation_issue_script_token" => Some((|| {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Input {
                slug: String,
                label: String,
                scopes: Vec<AutomationScope>,
                #[serde(default)]
                allowed_asset_ids: Vec<String>,
                #[serde(default)]
                allowed_tags: Vec<String>,
                #[serde(default)]
                ttl_minutes: Option<u32>,
                #[serde(default)]
                rate_limit_per_min: Option<u32>,
            }
            let input: Input = parse_args(args)?;
            let issued = state.automation.issue_cli_script_token(
                &input.slug,
                &input.label,
                &input.scopes,
                &input.allowed_asset_ids,
                &input.allowed_tags,
                input.ttl_minutes,
                input.rate_limit_per_min,
            )?;
            Ok(serde_json::to_value(issued).unwrap_or(Value::Null))
        })()),
        "automation_update_client" => Some((|| {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Input {
                client_id: String,
                #[serde(default)]
                label: Option<String>,
                #[serde(default)]
                scopes: Option<Vec<AutomationScope>>,
                #[serde(default)]
                allowed_asset_ids: Option<Vec<String>>,
                #[serde(default)]
                allowed_tags: Option<Vec<String>>,
                #[serde(default)]
                require_session_prompt: Option<bool>,
                #[serde(default)]
                rate_limit_per_min: Option<u32>,
            }
            let input: Input = parse_args(args)?;
            let updated = state.automation.update_client(
                &state,
                &input.client_id,
                crate::automation_store::ClientUpdatePatch {
                    label: input.label.as_deref(),
                    scopes: input.scopes.as_deref(),
                    allowed_asset_ids: input.allowed_asset_ids.as_deref(),
                    allowed_tags: input.allowed_tags.as_deref(),
                    require_session_prompt: input.require_session_prompt,
                    rate_limit_per_min: input.rate_limit_per_min,
                },
            )?;
            Ok(serde_json::to_value(updated).unwrap_or(Value::Null))
        })()),
        "automation_revoke_client" => Some((|| {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Input {
                client_id: String,
            }
            let input: Input = parse_args(args)?;
            let view = state.automation.revoke_client(&state, &input.client_id)?;
            Ok(serde_json::to_value(view).unwrap_or(Value::Null))
        })()),
        "automation_delete_client" => Some((|| {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Input {
                client_id: String,
            }
            let input: Input = parse_args(args)?;
            state.automation.delete_client(&state, &input.client_id)?;
            Ok(json!({ "deleted": true }))
        })()),
        "automation_list_audit" => Some((|| {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Input {
                #[serde(default)]
                limit: Option<usize>,
            }
            let input: Input = if args.is_null() { Input::default() } else { parse_args(args)? };
            let entries = state.automation.store().list_audit(input.limit.unwrap_or(100));
            Ok(json!({ "entries": entries }))
        })()),
        "automation_clear_audit" => Some((|| {
            state.automation.store().clear_audit()?;
            state.emit("automation-state-changed", json!({ "reason": "audit-cleared" }));
            Ok(json!({ "cleared": true }))
        })()),
        "automation_verify_unlock" => Some({
            let epoch_before = state.automation.lifecycle_epoch();
            let unlocked = crate::power::is_workstation_unlocked();
            state
                .automation
                .mark_workstation_unlocked_if_epoch(unlocked, epoch_before);
            Ok(serde_json::to_value(state.automation.status()).unwrap_or(Value::Null))
        }),
        _ => None,
    }
}
