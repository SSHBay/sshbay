//! Unified command dispatcher for Wave 3 features:
//! Zero-Secret Identity Profiles, SSH key discovery/loading, PuTTY session import,
//! Wake-on-LAN, Windows Credential Manager, server SSH options, and standalone JSON catalogs.

use crate::backup;
use crate::error::{AppError, AppResult};
use crate::identity_store::IdentityProfileInput;
use crate::putty_import;
use crate::rdp_file;
use crate::ssh_identities;
use crate::state::AppState;
use crate::storage_v3::{self, ServerSshOptions};
use crate::wol;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn dispatch_wave3(state: Arc<AppState>, cmd: &str, args: Value) -> Option<AppResult<Value>> {
    match cmd {
        "list_identity_profiles" => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct Input { kind: Option<String> }
            let input: Input = if args.is_null() {
                Input::default()
            } else {
                match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) }
            };
            Some(
                state
                    .identity_store
                    .list(input.kind.as_deref())
                    .map(|v| serde_json::to_value(v).unwrap_or(Value::Array(vec![]))),
            )
        }
        "save_identity_profile" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                id: Option<String>,
                #[serde(flatten)]
                profile: IdentityProfileInput,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                state
                    .identity_store
                    .save_with_affected(input.id.as_deref(), input.profile)
                    .map(|(saved, sids, rids)| {
                        for sid in &sids {
                            state.teardown_server_sessions(sid);
                        }
                        for rid in &rids {
                            state.rdp.stop_for_profile(rid);
                        }
                        state.emit("identities-changed", json!({ "identityId": saved.id }));
                        if !sids.is_empty() {
                            state.emit("fleet-changed", json!({}));
                            state.emit("assets-changed", json!({}));
                        }
                        if !rids.is_empty() {
                            state.emit("rdp-profiles-changed", json!({}));
                        }
                        serde_json::to_value(saved).unwrap_or(Value::Null)
                    }),
            )
        }
        "delete_identity_profile" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.identity_store.delete_with_affected(&input.id).map(|(deleted, sids, rids)| {
                for sid in &sids {
                    state.teardown_server_sessions(sid);
                }
                for rid in &rids {
                    state.rdp.stop_for_profile(rid);
                }
                if deleted {
                    state.emit("identities-changed", json!({ "identityId": input.id }));
                    state.emit("fleet-changed", json!({}));
                    state.emit("assets-changed", json!({}));
                    state.emit("rdp-profiles-changed", json!({}));
                }
                json!({ "deleted": deleted })
            }))
        }
        "scan_local_ssh_keys" => {
            Some(
                ssh_identities::scan_local_ssh_keys()
                    .await
                    .map(|list| serde_json::to_value(list).unwrap_or(Value::Array(vec![]))),
            )
        }
        "browse_ssh_key_file" => {
            Some(
                ssh_identities::browse_ssh_key_file()
                    .await
                    .map(|opt| json!({ "path": opt })),
            )
        }
        "ssh_agent_add_key" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { path: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                ssh_identities::ssh_agent_add_key(&input.path)
                    .await
                    .map(|res| serde_json::to_value(res).unwrap_or(Value::Null)),
            )
        }
        "open_windows_credman" => {
            Some(rdp_file::open_windows_credential_manager().map(|_| json!({ "opened": true })))
        }
        "discover_putty_sessions" => {
            Some(
                putty_import::discover_putty_sessions()
                    .await
                    .map(|res| serde_json::to_value(res).unwrap_or(Value::Null)),
            )
        }
        "set_server_ssh_options" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                #[serde(flatten)]
                options: ServerSshOptions,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let db_path = state.store.db_path();
            let res = storage_v3::set_server_ssh_options_with_change(db_path, &input.server_id, &input.options)
                .map(|(p, ident_changed, rids)| {
                    if ident_changed {
                        state.teardown_server_sessions(&input.server_id);
                        for rid in rids {
                            state.rdp.stop_for_profile(&rid);
                        }
                    }
                    state.emit("fleet-changed", json!({ "serverId": input.server_id }));
                    state.emit("assets-changed", json!({ "serverId": input.server_id }));
                    serde_json::to_value(p).unwrap_or(Value::Null)
                });
            Some(res)
        }
        "send_wake_on_lan" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: Option<String>,
                mac_address: Option<String>,
                broadcast_addr: Option<String>,
                port: Option<u16>,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let mac = if let Some(m) = input.mac_address.filter(|s| !s.trim().is_empty()) {
                m
            } else if let Some(sid) = input.server_id {
                match state.store.get_server(&sid) {
                    Ok(p) => match p.ssh_options.mac_address {
                        Some(m) => m,
                        None => return Some(Err(AppError::bad_request("missingMacAddress", "Configure a MAC address on this server before sending Wake-on-LAN."))),
                    },
                    Err(e) => return Some(Err(e)),
                }
            } else {
                return Some(Err(AppError::bad_request("missingMacAddress", "Provide a serverId or macAddress.")));
            };
            let bcast = input.broadcast_addr;
            let port = input.port;
            Some(
                tokio::task::spawn_blocking(move || wol::send_wake_on_lan(&mac, bcast.as_deref(), port))
                    .await
                    .map_err(|e| AppError::internal(format!("Wake-on-LAN failed: {e}")))
                    .and_then(|r| r)
                    .map(|res| serde_json::to_value(res).unwrap_or(Value::Null)),
            )
        }
        "export_snippets_catalog" => Some(backup::export_snippets_catalog(&state.prefs)),
        "import_snippets_catalog" => {
            let (raw, mode) = unwrap_catalog_args(args);
            let res = backup::import_snippets_catalog(&state.prefs, raw, &mode)
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null));
            if res.is_ok() {
                state.emit("snippets-changed", json!({}));
            }
            Some(res)
        }
        "export_rdp_catalog" => Some(backup::export_rdp_catalog(&state.store, state.store.db_path())),
        "get_ssh_client_kex_info" => {
            Some(Ok(serde_json::to_value(crate::ssh_kex::probe_default_client_kex().await).unwrap_or(Value::Null)))
        }
        "import_rdp_catalog" => {
            let db_path = state.store.db_path();
            let (raw, mode) = unwrap_catalog_args(args);
            let res = backup::import_rdp_catalog(&state.store, db_path, raw, &mode).map(|r| {
                if mode.eq_ignore_ascii_case("update") && r.rdp_profiles_updated > 0 {
                    state.rdp.stop_all("rdp-import-update");
                }
                state.emit("rdp-profiles-changed", json!({}));
                state.emit("assets-changed", json!({}));
                serde_json::to_value(r).unwrap_or(Value::Null)
            });
            Some(res)
        }
        _ => None,
    }
}

fn unwrap_catalog_args(args: Value) -> (Value, String) {
    if let Some(obj) = args.as_object() {
        if let Some(inner) = obj.get("catalog").or_else(|| obj.get("backup")) {
            let mode = obj.get("conflictMode").and_then(Value::as_str).unwrap_or("skip").to_string();
            return (inner.clone(), mode);
        }
    }
    (args, "skip".into())
}

fn parse<T: serde::de::DeserializeOwned>(args: Value) -> AppResult<T> {
    serde_json::from_value(args).map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid arguments: {e}")))
}
