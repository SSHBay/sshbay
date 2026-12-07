//! Core `OS-14` local automation capability handlers enforcing per-server `access.view`,
//! asset ID allowlists, and tag allowlists consistently across single- and multi-transport assets.

use crate::asset_model::ManagedAsset;
pub use crate::automation_policy::{
    asset_visible_to_caller, load_allowed_assets, primary_ssh_server_id,
    primary_visible_ssh_server_id, server_visible_to_caller, visible_ssh_server_ids,
    AllowedAssetBundle,
};
use crate::checks;
use crate::error::{AppError, AppResult};
use crate::extensions::AutomationCallContext;
use crate::state::AppState;
use crate::storage::ServerProfile;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

struct AllowedSingleAsset {
    asset: ManagedAsset,
    servers: HashMap<String, ServerProfile>,
    tags: HashMap<String, String>,
}

fn require_allowed_asset(
    state: &AppState,
    caller: &AutomationCallContext,
    asset_id: &str,
) -> AppResult<AllowedSingleAsset> {
    let clean_id = asset_id.trim();
    if clean_id.is_empty() {
        return Err(AppError::bad_request("invalidArguments", "assetId is required."));
    }
    // Check explicit asset ID allowlist BEFORE hitting SQLite so disallowed UUIDs cannot be probed.
    if !caller.allowed_asset_ids.is_empty()
        && !caller
            .allowed_asset_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(clean_id))
    {
        return Err(AppError::forbidden(
            "assetNotAllowed",
            "This automation client is not permitted to access the requested asset.",
        ));
    }
    let asset = state.asset_store.get_asset(clean_id)?;
    let servers: HashMap<String, ServerProfile> = state
        .store
        .list_servers()?
        .into_iter()
        .map(|s| (s.id.clone(), s))
        .collect();
    let tags = state.prefs.list_tags()?;
    if !asset_visible_to_caller(&asset, &servers, &tags, caller) {
        return Err(AppError::forbidden(
            "assetNotAllowed",
            "This automation client is not permitted to access the requested asset.",
        ));
    }
    Ok(AllowedSingleAsset { asset, servers, tags })
}

fn project_asset_summary(
    asset: &ManagedAsset,
    servers: &HashMap<String, ServerProfile>,
    tags: &HashMap<String, String>,
    caller: &AutomationCallContext,
) -> Value {
    let ssh_id = primary_visible_ssh_server_id(asset, servers, tags, caller);
    let tag = ssh_id.and_then(|sid| tags.get(sid)).cloned();
    let alias = ssh_id.and_then(|sid| servers.get(sid)).map(|s| s.alias.clone());
    let transport_kinds: Vec<&str> = asset
        .transports
        .iter()
        .filter(|t| {
            t.transport_kind != "ssh"
                || t.ssh_server_id
                    .as_deref()
                    .and_then(|sid| servers.get(sid))
                    .is_some_and(|srv| server_visible_to_caller(srv, tags, caller))
        })
        .map(|t| t.transport_kind.as_str())
        .collect();
    json!({
        "id": asset.id,
        "displayName": asset.display_name,
        "osFamily": asset.os_family,
        "osDistro": asset.os_distro,
        "osVersion": asset.os_version,
        "arch": asset.arch,
        "osSource": asset.os_source,
        "identityEpoch": asset.identity_epoch,
        "managementState": asset.management_state,
        "managementStateLabel": asset.management_state_label,
        "tag": tag,
        "primarySshServerId": ssh_id,
        "primarySshAlias": alias,
        "transportKinds": transport_kinds,
        "updatedAt": asset.updated_at,
    })
}

fn parse_opt_input<T: for<'de> Deserialize<'de> + Default>(args: Value) -> AppResult<T> {
    if args.is_null() {
        Ok(T::default())
    } else {
        serde_json::from_value(args)
            .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid arguments: {e}")))
    }
}

fn allowed_server_ids_for_scope(
    state: &AppState,
    caller: &AutomationCallContext,
    asset_id: Option<&str>,
) -> AppResult<Vec<String>> {
    let mut ids = HashSet::new();
    if let Some(aid) = asset_id {
        let single = require_allowed_asset(state, caller, aid)?;
        for sid in visible_ssh_server_ids(&single.asset, &single.servers, &single.tags, caller) {
            ids.insert(sid.to_string());
        }
    } else {
        let bundle = load_allowed_assets(&state.store, &state.asset_store, &state.prefs, caller)?;
        for asset in &bundle.assets {
            for sid in visible_ssh_server_ids(asset, &bundle.servers, &bundle.tags, caller) {
                ids.insert(sid.to_string());
            }
        }
    }
    Ok(ids.into_iter().collect())
}

pub async fn dispatch_core_capability(
    state: Arc<AppState>,
    caller: &AutomationCallContext,
    capability: &str,
    args: Value,
) -> Option<AppResult<Value>> {
    match capability {
        "auth.whoami" => Some(handle_whoami(&state, caller)),
        "core.status" => Some(handle_status(&state, caller)),
        "core.assets.list" => Some(handle_assets_list(&state, caller, args)),
        "core.assets.get" => Some(handle_assets_get(&state, caller, args)),
        "core.assets.status" => Some(handle_assets_status(&state, caller, args)),
        "core.checks.list" => Some(handle_checks_list(&state, caller, args)),
        "core.checks.run" => Some(handle_checks_run(&state, caller, args).await),
        "core.tunnels.list" => Some(handle_tunnels_list(&state, caller, args)),
        "core.operations.list" => Some(handle_operations_list(&state, caller, args)),
        "core.operations.status" => Some(handle_operations_status(&state, caller, args)),
        _ => None,
    }
}

fn handle_whoami(state: &AppState, caller: &AutomationCallContext) -> AppResult<Value> {
    let edition = state.extensions.edition_info(&state.extension_context());
    Ok(json!({
        "clientId": caller.client_id,
        "clientSlug": caller.client_slug,
        "clientKind": caller.client_kind,
        "scopes": caller.scopes,
        "allowedAssetIds": caller.allowed_asset_ids,
        "allowedTags": caller.allowed_tags,
        "requireSessionPrompt": caller.require_session_prompt,
        "lifecycleEpoch": caller.lifecycle_epoch,
        "edition": edition.edition,
        "editionName": edition.edition_name,
        "version": edition.version,
    }))
}

fn handle_status(state: &AppState, caller: &AutomationCallContext) -> AppResult<Value> {
    let edition = state.extensions.edition_info(&state.extension_context());
    let bundle = load_allowed_assets(&state.store, &state.asset_store, &state.prefs, caller)?;
    let visible_server_ids: HashSet<String> = bundle
        .assets
        .iter()
        .flat_map(|a| visible_ssh_server_ids(a, &bundle.servers, &bundle.tags, caller))
        .map(str::to_string)
        .collect();
    let connected_ssh = visible_server_ids
        .iter()
        .filter(|sid| state.observations.connection_state(sid).state == "connected")
        .count();
    let active_tunnels = state
        .tunnels
        .list(None)
        .into_iter()
        .filter(|t| visible_server_ids.contains(&t.server_id))
        .count();
    let auto_status = state.automation.status();
    let is_scoped = !caller.allowed_asset_ids.is_empty() || !caller.allowed_tags.is_empty();
    let mut auto_obj = json!({
        "enabled": auto_status.enabled,
        "ready": auto_status.ready,
        "workstationLocked": auto_status.workstation_locked,
        "lifecycleEpoch": auto_status.lifecycle_epoch,
    });
    if !is_scoped {
        if let Some(m) = auto_obj.as_object_mut() {
            m.insert("activeClientCount".into(), json!(auto_status.active_client_count));
        }
    }
    Ok(json!({
        "edition": edition.edition,
        "editionName": edition.edition_name,
        "version": edition.version,
        "schemaVersion": state.store.schema_version()?,
        "scoped": is_scoped,
        "assetCount": bundle.assets.len(),
        "sshServerCount": visible_server_ids.len(),
        "connectedSshCount": connected_ssh,
        "activeTunnelCount": active_tunnels,
        "automation": auto_obj,
    }))
}

fn handle_assets_list(state: &AppState, caller: &AutomationCallContext, args: Value) -> AppResult<Value> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Input {
        #[serde(default)]
        tag: Option<String>,
        #[serde(default)]
        os_family: Option<String>,
    }
    let input: Input = parse_opt_input(args)?;
    let AllowedAssetBundle { assets: visible, servers, tags } =
        load_allowed_assets(&state.store, &state.asset_store, &state.prefs, caller)?;
    let mut rows = Vec::new();
    for asset in &visible {
        if let Some(ref os) = input.os_family {
            if !asset.os_family.eq_ignore_ascii_case(os.trim()) {
                continue;
            }
        }
        if let Some(ref req_tag) = input.tag {
            let any_visible_tag = visible_ssh_server_ids(asset, &servers, &tags, caller).iter().any(|sid| {
                tags.get(*sid)
                    .is_some_and(|t| t.eq_ignore_ascii_case(req_tag.trim()))
            });
            if !any_visible_tag {
                continue;
            }
        }
        rows.push(project_asset_summary(asset, &servers, &tags, caller));
    }
    Ok(json!({ "assets": rows, "count": rows.len() }))
}

fn handle_assets_get(state: &AppState, caller: &AutomationCallContext, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Input { asset_id: String }
    let input: Input = serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid arguments: {e}")))?;
    let AllowedSingleAsset { asset, servers, tags } = require_allowed_asset(state, caller, &input.asset_id)?;
    let mut summary = project_asset_summary(&asset, &servers, &tags, caller);
    let transports: Vec<Value> = asset
        .transports
        .iter()
        .filter(|t| {
            t.transport_kind != "ssh"
                || t.ssh_server_id
                    .as_deref()
                    .and_then(|sid| servers.get(sid))
                    .is_some_and(|srv| server_visible_to_caller(srv, &tags, caller))
        })
        .map(|t| {
            json!({
                "id": t.id,
                "transportKind": t.transport_kind,
                "sshServerId": t.ssh_server_id,
                "rdpProfileId": t.rdp_profile_id,
                "profileLabel": t.profile_label,
                "profileEndpoint": t.profile_endpoint,
                "isPrimary": t.is_primary,
                "boundGeneration": t.bound_generation,
            })
        })
        .collect();
    if let Some(obj) = summary.as_object_mut() {
        obj.insert("osBuild".into(), json!(asset.os_build));
        obj.insert("osVerifiedAt".into(), json!(asset.os_verified_at));
        obj.insert("transports".into(), Value::Array(transports));
    }
    Ok(summary)
}

fn handle_assets_status(state: &AppState, caller: &AutomationCallContext, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Input { asset_id: String }
    let input: Input = serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid arguments: {e}")))?;
    let AllowedSingleAsset { asset, servers, tags } = require_allowed_asset(state, caller, &input.asset_id)?;
    let ssh_id = primary_visible_ssh_server_id(&asset, &servers, &tags, caller);
    let snapshot = ssh_id
        .and_then(|sid| servers.get(sid).cloned())
        .map(|prof| state.observations.snapshot(prof));
    let (conn, metrics, workloads_count, updates_summary) = match snapshot {
        Some(snap) => {
            let w_count = snap.workloads.as_ref().map(|w| w.items.len());
            let reboot_req = snap.metrics.as_ref().and_then(|m| m.reboot_required);
            let upd = snap.updates.as_ref().map(|u| {
                let sec = u.items.iter().filter(|p| p.category.eq_ignore_ascii_case("security")).count();
                json!({
                    "state": u.state,
                    "totalUpdates": u.items.len(),
                    "securityUpdates": sec,
                    "rebootRequired": reboot_req,
                    "observedAt": u.identity.observed_at,
                })
            });
            (Some(snap.connection), snap.metrics, w_count, upd)
        }
        None => (None, None, None, None),
    };
    Ok(json!({
        "asset": project_asset_summary(&asset, &servers, &tags, caller),
        "cached": true,
        "connection": conn,
        "metrics": metrics,
        "workloadCount": workloads_count,
        "updates": updates_summary,
    }))
}

fn handle_checks_list(state: &AppState, caller: &AutomationCallContext, args: Value) -> AppResult<Value> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Input { #[serde(default)] asset_id: Option<String> }
    let input: Input = parse_opt_input(args)?;
    let bundle = if let Some(ref aid) = input.asset_id {
        let s = require_allowed_asset(state, caller, aid)?;
        AllowedAssetBundle { assets: vec![s.asset], servers: s.servers, tags: s.tags }
    } else {
        load_allowed_assets(&state.store, &state.asset_store, &state.prefs, caller)?
    };
    let mut items = Vec::new();
    for asset in &bundle.assets {
        for sid in visible_ssh_server_ids(asset, &bundle.servers, &bundle.tags, caller) {
            let doc = checks::read_checks(&state.store, sid)?;
            items.push(json!({
                "assetId": asset.id,
                "displayName": asset.display_name,
                "serverId": sid,
                "revision": doc.revision,
                "endpoints": doc.endpoints,
                "recoveryCount": doc.recovery.len(),
            }));
        }
    }
    Ok(json!({ "checks": items, "count": items.len() }))
}

async fn handle_checks_run(state: &AppState, caller: &AutomationCallContext, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Input { asset_id: String }
    let input: Input = serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid arguments: {e}")))?;
    let AllowedSingleAsset { asset, servers, tags } = require_allowed_asset(state, caller, &input.asset_id)?;
    if asset.os_source == "conflicting" {
        return Err(AppError::conflict(
            "conflictingOs",
            "Asset has a conflicting OS identity; resolve it in SSHBay Desktop before running checks.",
        ));
    }
    let sid = primary_visible_ssh_server_id(&asset, &servers, &tags, caller).ok_or_else(|| {
        AppError::forbidden(
            "assetNotAllowed",
            "No visible, allowlisted SSH server is attached to this asset for health checks.",
        )
    })?;
    let doc = checks::run_all_checks(&state.store, sid).await?;
    Ok(json!({
        "assetId": asset.id,
        "displayName": asset.display_name,
        "serverId": sid,
        "doc": doc,
    }))
}

fn handle_tunnels_list(state: &AppState, caller: &AutomationCallContext, args: Value) -> AppResult<Value> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Input { #[serde(default)] asset_id: Option<String> }
    let input: Input = parse_opt_input(args)?;
    let allowed: HashSet<String> =
        allowed_server_ids_for_scope(state, caller, input.asset_id.as_deref())?.into_iter().collect();
    let active: Vec<_> = state.tunnels.list(None).into_iter().filter(|t| allowed.contains(&t.server_id)).collect();
    let presets: Vec<_> = state.prefs.list_tunnel_presets(None)?.into_iter().filter(|p| allowed.contains(&p.server_id)).collect();
    Ok(json!({ "active": active, "presets": presets }))
}

fn handle_operations_list(state: &AppState, caller: &AutomationCallContext, args: Value) -> AppResult<Value> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Input {
        #[serde(default)]
        asset_id: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
    }
    let input: Input = parse_opt_input(args)?;
    let allowed = allowed_server_ids_for_scope(state, caller, input.asset_id.as_deref())?;
    let limit = input.limit.unwrap_or(30).clamp(1, 200);
    let raw = state.store.list_operations_for_servers(&allowed, limit)?;
    let ops: Vec<Value> = raw.into_iter().filter_map(|s| serde_json::from_str::<Value>(&s).ok()).collect();
    Ok(json!({ "operations": ops, "count": ops.len() }))
}

fn handle_operations_status(state: &AppState, caller: &AutomationCallContext, args: Value) -> AppResult<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Input { operation_id: String }
    let input: Input = serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid arguments: {e}")))?;
    let Some((server_id, payload)) = state.store.get_operation(input.operation_id.trim())? else {
        return Err(AppError::not_found("operationNotFound", "Operation not found."));
    };
    let allowed: HashSet<String> = allowed_server_ids_for_scope(state, caller, None)?.into_iter().collect();
    if !allowed.contains(&server_id) {
        return Err(AppError::not_found("operationNotFound", "Operation not found."));
    }
    serde_json::from_str(&payload).map_err(|_| AppError::internal("Stored operation payload is invalid JSON."))
}
