//! Unified command dispatcher shared by Tauri desktop IPC and optional Web Access HTTP API.

use crate::error::{AppError, AppResult};
use crate::helper;
use crate::ssh_discovery::{discover_ssh_config_hosts, list_ssh_config_aliases, DirectSshConfig};
use crate::state::AppState;
use crate::storage::ServerAccess;
use crate::web_server::DispatchFn;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;

pub fn make_dispatch(state: Arc<AppState>) -> DispatchFn {
    Arc::new(move |cmd, args| {
        let state = state.clone();
        Box::pin(async move {
            dispatch_command_with_origin(state, &cmd, args, crate::extensions::CallerOrigin::WebAccess).await
        })
    })
}

pub async fn dispatch_command(state: Arc<AppState>, cmd: &str, args: Value) -> AppResult<Value> {
    dispatch_command_with_origin(state, cmd, args, crate::extensions::CallerOrigin::Desktop).await
}

pub async fn dispatch_command_with_origin(
    state: Arc<AppState>,
    cmd: &str,
    args: Value,
    origin: crate::extensions::CallerOrigin,
) -> AppResult<Value> {
    if state.recovering.load(std::sync::atomic::Ordering::SeqCst) && cmd != "confirm_recovery_exit" {
        return Err(AppError::unavailable(
            "databaseMaintenanceLocked",
            "SSHBay is in database recovery mode. Exit and restart SSHBay to continue.",
        ));
    }
    if origin == crate::extensions::CallerOrigin::WebAccess
        && (crate::commands_assets::is_core_desktop_only_command(cmd)
            || state.extensions.is_desktop_only_command(cmd))
    {
        return Err(AppError::forbidden(
            "desktopOnlyCommand",
            "Desktop-only operation is blocked in browser Web Access.",
        ));
    }
    if let Some(res) = crate::commands_assets::dispatch_assets(state.clone(), cmd, args.clone()).await {
        return res;
    }
    if let Some(res) = crate::commands_extra::dispatch_extra(state.clone(), cmd, args.clone()).await {
        return res;
    }
    if let Some(res) = crate::commands_tools::dispatch_tools(state.clone(), cmd, args.clone()).await {
        return res;
    }
    if let Some(res) = crate::commands_commander::dispatch_commander(state.clone(), cmd, args.clone()).await {
        return res;
    }
    if let Some(res) = crate::commands_wave2::dispatch_wave2(state.clone(), cmd, args.clone()).await {
        return res;
    }
    if let Some(res) = crate::commands_wave3::dispatch_wave3(state.clone(), cmd, args.clone()).await {
        return res;
    }
    match cmd {
        "list_ssh_aliases" => {
            let list = tokio::task::spawn_blocking(list_ssh_config_aliases)
                .await
                .map_err(|e| AppError::internal(format!("SSH alias discovery task failed: {e}")))?;
            Ok(json!(list))
        }
        "discover_ssh_hosts" => {
            let registered: HashSet<String> = state
                .store
                .list_servers()?
                .into_iter()
                .map(|p| p.alias.to_ascii_lowercase())
                .collect();
            let list = tokio::task::spawn_blocking(move || discover_ssh_config_hosts(&registered))
                .await
                .map_err(|e| AppError::internal(format!("SSH host discovery task failed: {e}")))?;
            Ok(json!(list))
        }
        "list_fleet" => {
            let profiles = state.store.list_servers()?;
            let entries: Vec<_> = profiles
                .into_iter()
                .map(|p| state.observations.snapshot(p))
                .collect();
            Ok(serde_json::to_value(entries).unwrap_or(Value::Array(vec![])))
        }
        "get_server_detail" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
            }
            let input: Input = parse_args(args)?;
            let profile = state.store.get_server(&input.server_id)?;
            let mut snap = state.observations.snapshot(profile.clone());
            let caps = if profile.access.guided_actions && snap.connection.state == "connected" {
                state
                    .actions
                    .read_capabilities(&input.server_id, false, false)
                    .await
            } else {
                None
            };
            if let Some(ref c) = caps {
                let allowed: HashSet<&str> = c.allowed_services.iter().map(String::as_str).collect();
                if let Some(ref mut w) = snap.workloads {
                    for item in &mut w.items {
                        if item.kind == "systemd" && item.owner == "Systemd" && allowed.contains(item.id.as_str()) {
                            item.guided_restart = true;
                            item.detail = "Allowlisted systemd service. Preview verifies unit identity and root policy.".into();
                        }
                    }
                }
                if c.package_update {
                    if let Some(ref mut u) = snap.updates {
                        for pkg in &mut u.items {
                            if matches!(pkg.category.as_str(), "security" | "ubuntu" | "vendor")
                                && pkg.candidate.is_some()
                            {
                                pkg.eligible = true;
                                pkg.reason = "Preview verifies exact version-pinned upgrade, holds and dpkg state.".into();
                            }
                        }
                    }
                }
            }
            let operations = state.actions.list_operations(&input.server_id)?;
            Ok(json!({
                "snapshot": snap,
                "capabilities": caps,
                "operations": operations,
            }))
        }
        "add_server" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                display_name: String, alias: String, direct: Option<DirectSshConfig>, tag: Option<String>,
                #[serde(default)] interactive_shell: bool,
                notes: Option<String>, ssh_options: Option<crate::storage_v3::ServerSshOptions>,
            }
            let input: Input = parse_args(args)?;
            let mut profile = state.store.add_server_with_direct(&input.display_name, &input.alias, input.direct)?;
            if let Some(updated) = crate::storage_v3::apply_optional_server_extras(
                state.store.db_path(), &profile.id, input.notes.as_deref(), input.ssh_options.as_ref(),
            )? { profile = updated; }
            profile = apply_initial_shell(&state.store, profile, input.interactive_shell)?;
            if let Some(tag) = input.tag.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
                let _ = state.prefs.set_tag(&profile.id, tag);
            }
            state.emit("fleet-changed", json!({ "serverId": profile.id }));
            state.emit("assets-changed", json!({ "serverId": profile.id }));
            Ok(serde_json::to_value(profile).unwrap_or(Value::Null))
        }
        "import_servers" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct ImportItem {
                display_name: String, alias: String, direct: Option<DirectSshConfig>, tag: Option<String>,
                #[serde(default)] interactive_shell: bool,
                notes: Option<String>, ssh_options: Option<crate::storage_v3::ServerSshOptions>,
            }
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { items: Vec<ImportItem> }
            let input: Input = parse_args(args)?;
            if input.items.is_empty() || input.items.len() > 128 {
                return Err(AppError::bad_request("invalidImportBatch", "Provide between 1 and 128 servers to import."));
            }
            let mut imported = Vec::new();
            let mut skipped = Vec::new();
            for item in input.items {
                match state.store.add_server_with_direct(&item.display_name, &item.alias, item.direct) {
                    Ok(mut prof) => {
                        if let Ok(Some(updated)) = crate::storage_v3::apply_optional_server_extras(
                            state.store.db_path(), &prof.id, item.notes.as_deref(), item.ssh_options.as_ref(),
                        ) { prof = updated; }
                        prof = apply_initial_shell(&state.store, prof, item.interactive_shell)?;
                        if let Some(tag) = item.tag.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
                            let _ = state.prefs.set_tag(&prof.id, tag);
                        }
                        imported.push(prof);
                    }
                    Err(e) => skipped.push(json!({ "alias": item.alias, "reason": e.message })),
                }
            }
            if !imported.is_empty() {
                state.emit("fleet-changed", json!({ "imported": imported.len() }));
                state.emit("assets-changed", json!({}));
            }
            Ok(json!({ "imported": imported, "skipped": skipped }))
        }
        "edit_server" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String, generation: i64, display_name: String, alias: String,
                direct: Option<DirectSshConfig>,
                notes: Option<String>, ssh_options: Option<crate::storage_v3::ServerSshOptions>,
            }
            let input: Input = parse_args(args)?;
            let (profile, teardown, affected_rdp) = crate::storage_v3::edit_server_atomic(
                state.store.db_path(),
                &input.server_id,
                input.generation,
                &input.display_name,
                &input.alias,
                input.direct,
                input.notes.as_deref(),
                input.ssh_options.as_ref(),
            )?;
            if teardown {
                state.teardown_server_sessions(&input.server_id);
                for rid in affected_rdp {
                    state.rdp.stop_for_profile(&rid);
                }
            }
            state.emit("fleet-changed", json!({ "serverId": profile.id }));
            state.emit("assets-changed", json!({ "serverId": profile.id }));
            Ok(serde_json::to_value(profile).unwrap_or(Value::Null))
        }
        "delete_server" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                generation: i64,
                #[serde(default)]
                dependent_rdp_action: Option<String>,
            }
            let input: Input = parse_args(args)?;
            let strategy = crate::commands_assets::parse_dependent_rdp_strategy(input.dependent_rdp_action.as_deref())?;
            let affected_rdp = state.store.delete_server_with_strategy(&input.server_id, input.generation, strategy)?;
            state.teardown_server_sessions(&input.server_id);
            for rid in affected_rdp {
                state.rdp.stop_for_profile(&rid);
            }
            if let Some(app) = state.app_handle.get() {
                state.windows.close_for_server(app, &input.server_id);
            }
            state.emit("fleet-changed", json!({ "serverId": input.server_id }));
            state.emit("assets-changed", json!({ "serverId": input.server_id }));
            state.emit("rdp-profiles-changed", json!({ "serverId": input.server_id }));
            Ok(json!({ "deleted": true }))
        }
        "set_access" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                generation: i64,
                policy_revision: i64,
                access: ServerAccess,
            }
            let input: Input = parse_args(args)?;
            let profile = state.store.set_access(
                &input.server_id,
                input.generation,
                input.policy_revision,
                input.access,
            )?;
            // Fix #7: keep live monitoring connected when View stays enabled; only revoke disallowed surfaces.
            state.actions.invalidate_plans_for(&input.server_id);
            if !profile.access.view {
                state.teardown_server_sessions(&input.server_id);
            } else if !profile.access.interactive_shell {
                state.terminals.close_for_server(&input.server_id);
                state.tunnels.stop_non_local_for_server(&input.server_id);
                state.transfers.cancel_for_server(&input.server_id);
            }
            state.emit("fleet-changed", json!({ "serverId": profile.id }));
            state.emit("assets-changed", json!({ "serverId": profile.id }));
            Ok(serde_json::to_value(profile).unwrap_or(Value::Null))
        }
        "connect_server" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                generation: i64,
            }
            let input: Input = parse_args(args)?;
            let snap = state
                .observations
                .connect(&input.server_id, input.generation)
                .await?;
            Ok(serde_json::to_value(snap).unwrap_or(Value::Null))
        }
        "disconnect_server" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
            }
            let input: Input = parse_args(args)?;
            state.teardown_server_sessions(&input.server_id);
            Ok(json!({ "disconnected": true }))
        }
        "refresh_server" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                #[serde(default = "default_true")]
                metrics: bool,
                #[serde(default = "default_true")]
                workloads: bool,
                #[serde(default = "default_true")]
                updates: bool,
            }
            let input: Input = parse_args(args)?;
            crate::asset_query::require_linux_server(state.store.db_path(), &input.server_id, "Telemetry refresh")?;
            state
                .observations
                .trigger_refresh(&input.server_id, input.metrics, input.workloads, input.updates);
            Ok(json!({ "queued": true }))
        }
        "read_workload_logs" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                kind: String,
                target_id: String,
                #[serde(default = "default_lines")]
                lines: u16,
            }
            let input: Input = parse_args(args)?;
            let logs = state
                .observations
                .read_workload_logs(&input.server_id, &input.kind, &input.target_id, input.lines)
                .await?;
            Ok(serde_json::to_value(logs).unwrap_or(Value::Null))
        }
        "preview_action" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                generation: i64,
                kind: String,
                targets: Vec<String>,
            }
            let input: Input = parse_args(args)?;
            let plan = state
                .actions
                .create_plan(&input.server_id, input.generation, &input.kind, input.targets)
                .await?;
            Ok(serde_json::to_value(plan).unwrap_or(Value::Null))
        }
        "cancel_action" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                plan_id: String,
                manifest_hash: String,
            }
            let input: Input = parse_args(args)?;
            let op = state
                .actions
                .cancel_plan(&input.server_id, &input.plan_id, &input.manifest_hash)?;
            Ok(serde_json::to_value(op).unwrap_or(Value::Null))
        }
        "approve_action" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                plan_id: String,
                manifest_hash: String,
            }
            let input: Input = parse_args(args)?;
            let op = state
                .actions
                .approve_plan(&input.server_id, &input.plan_id, &input.manifest_hash)
                .await?;
            Ok(serde_json::to_value(op).unwrap_or(Value::Null))
        }
        "get_production_helper" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                #[serde(default)]
                refresh: bool,
            }
            let input: Input = parse_args(args)?;
            let status = helper::get_helper_status(
                &state.data_dir,
                &state.store,
                &state.observations,
                &state.actions,
                &input.server_id,
                input.refresh,
            )
            .await?;
            Ok(serde_json::to_value(status).unwrap_or(Value::Null))
        }
        "install_production_helper" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                generation: i64,
                allowed_services: Vec<String>,
                #[serde(default)]
                allow_sshd_pq_kex: Option<bool>,
            }
            let input: Input = parse_args(args)?;
            let result = helper::try_install_helper(
                &state.data_dir,
                &state.store,
                &state.observations,
                &state.actions,
                helper::HelperInstallParams {
                    server_id: &input.server_id,
                    generation: input.generation,
                    requested_services: &input.allowed_services,
                    allow_sshd_pq_kex: input.allow_sshd_pq_kex,
                },
            )
            .await?;
            Ok(serde_json::to_value(result).unwrap_or(Value::Null))
        }
        _ => {
            if let Some(res) = state.extensions.dispatch(state.extension_context(), cmd, args).await {
                res
            } else {
                Err(AppError::not_found("unknownCommand", format!("Unknown command: {cmd}")))
            }
        }
    }
}

fn apply_initial_shell(store: &crate::storage::Store, profile: crate::storage::ServerProfile, interactive_shell: bool) -> AppResult<crate::storage::ServerProfile> {
    if !interactive_shell {
        return Ok(profile);
    }
    store.set_access(
        &profile.id,
        profile.generation,
        profile.policy_revision,
        ServerAccess { view: true, guided_actions: false, interactive_shell: true },
    )
}

fn default_true() -> bool { true }
fn default_lines() -> u16 { 60 }

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> AppResult<T> {
    serde_json::from_value(args)
        .map_err(|e| AppError::bad_request("invalidArguments", format!("Invalid command arguments: {e}")))
}

#[cfg(test)]
mod tests {
    use super::apply_initial_shell;
    use crate::storage::Store;

    #[test]
    fn initial_shell_flag_unlocks_terminal_only_and_keeps_guided_off() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("control.sqlite3")).unwrap();
        let prof_default = store.add_server("Default Host", "def-host").unwrap();
        let unchanged = apply_initial_shell(&store, prof_default, false).unwrap();
        assert!(!unchanged.access.interactive_shell && !unchanged.access.guided_actions);

        let prof_shell = store.add_server("Wsl Dev", "wsl-dev").unwrap();
        let enabled = apply_initial_shell(&store, prof_shell, true).unwrap();
        assert!(enabled.access.interactive_shell && !enabled.access.guided_actions);
    }
}
