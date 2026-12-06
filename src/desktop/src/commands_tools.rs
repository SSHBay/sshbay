//! Extended Open Source tool commands (SSH connection tests, downloads, backup, notes, prefs, updater).

use crate::backup;
use crate::containers;
use crate::error::{AppError, AppResult};
use crate::file_transfer;
use crate::processes;
use crate::ssh_diagnostics;
use crate::ssh_discovery::DirectSshConfig;
use crate::state::AppState;
use crate::storage_v3;
use crate::updater;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, OnceLock};

pub async fn dispatch_tools(state: Arc<AppState>, cmd: &str, args: Value) -> Option<AppResult<Value>> {
    match cmd {
        "test_ssh_connection" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                #[serde(default)]
                alias: String,
                direct: Option<DirectSshConfig>,
                auth_mode: Option<String>,
            }
            let input: Input = match parse(args) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let mode = match input.auth_mode.as_deref() {
                Some(raw) if !raw.trim().is_empty() => match crate::ssh_auth::SshAuthMode::parse(raw) {
                    Ok(m) => m,
                    Err(e) => return Some(Err(e)),
                },
                _ => crate::ssh_auth::SshAuthMode::Auto,
            };
            let alias = if input.alias.trim().is_empty() && input.direct.is_some() {
                "direct-probe".to_string()
            } else {
                input.alias.trim().to_string()
            };
            Some(
                ssh_diagnostics::test_connection_spec_with_mode(&state.data_dir, &alias, input.direct, mode)
                    .await
                    .map(|d| serde_json::to_value(d).unwrap_or(Value::Null)),
            )
        }
        "download_remote_file" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, path: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                file_transfer::download_remote_file(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.path)
                    .await
                    .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
            )
        }
        "set_server_notes" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, notes: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let db_path = state.store.db_path();
            let res = storage_v3::set_server_notes(db_path, &input.server_id, &input.notes)
                .map(|p| serde_json::to_value(p).unwrap_or(Value::Null));
            if res.is_ok() { state.emit("fleet-changed", json!({})); }
            Some(res)
        }
        "export_workspace_backup" => {
            let db_path = state.store.db_path();
            let sections: backup::BackupSections = if args.is_null() {
                backup::BackupSections::all()
            } else if let Some(sec) = args.get("sections") {
                serde_json::from_value(sec.clone()).unwrap_or_default()
            } else {
                serde_json::from_value(args).unwrap_or_default()
            };
            Some(backup::export_workspace_backup_selective(&state.store, &state.prefs, db_path, &sections))
        }
        "import_workspace_backup" => {
            let db_path = state.store.db_path();
            let (raw_backup, sections, conflict_mode) = if let Some(inner) = args.get("backup") {
                let sec: backup::BackupSections = args
                    .get("sections")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let mode = args.get("conflictMode").and_then(Value::as_str).unwrap_or("skip").to_string();
                (inner.clone(), sec, mode)
            } else {
                (args, backup::BackupSections::all(), "skip".to_string())
            };
            let mut res = backup::WorkspaceBackupImportResult::default();
            let outcome =
                backup::import_workspace_backup_into(&state.store, &state.prefs, db_path, raw_backup, &sections, &conflict_mode, &mut res);
            // A failing later section does not undo what the earlier sections committed.
            if res.changed_live_targets() {
                state.teardown_all_sessions("backup-import");
            }
            state.emit("fleet-changed", json!({}));
            state.emit("assets-changed", json!({}));
            state.emit("identities-changed", json!({}));
            state.emit("rdp-profiles-changed", json!({}));
            state.emit("snippets-changed", json!({}));
            Some(outcome.map(|()| serde_json::to_value(res).unwrap_or(Value::Null)))
        }
        "get_ui_prefs" => Some(read_ui_prefs_json(state.store.db_path())),
        "set_ui_prefs" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                timezone: Option<String>,
                locale: Option<String>,
                theme: Option<String>,
                terminal_font_size: Option<u16>,
                commander_hotlist: Option<Value>,
                custom_locales: Option<Value>,
                prefer_program_files_openssh: Option<bool>,
                commander_classic_tab: Option<bool>,
                layout_width: Option<String>,
                sidebar_mode: Option<String>,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let db_path = state.store.db_path();
            let res = (|| {
                if let Some(ref tz) = input.timezone {
                    if tz != "utc" && tz != "local" {
                        return Err(AppError::bad_request("invalidTimezone", "Timezone must be local or utc."));
                    }
                    storage_v3::set_meta_string(db_path, "ui_timezone", tz)?;
                }
                if let Some(ref loc) = input.locale {
                    let clean = loc.trim();
                    if !is_valid_locale_tag(clean) {
                        return Err(AppError::bad_request("invalidLocale", "Invalid BCP-47 locale tag."));
                    }
                    storage_v3::set_meta_string(db_path, "ui_locale", clean)?;
                }
                if let Some(ref th) = input.theme {
                    if !matches!(th.as_str(), "dark" | "light" | "system") {
                        return Err(AppError::bad_request("invalidTheme", "Theme must be dark, light, or system."));
                    }
                    storage_v3::set_meta_string(db_path, "ui_theme", th)?;
                }
                if let Some(sz) = input.terminal_font_size {
                    if !(10..=24).contains(&sz) {
                        return Err(AppError::bad_request("invalidFontSize", "Terminal font size must be between 10 and 24."));
                    }
                    storage_v3::set_meta_string(db_path, "ui_terminal_font_size", &sz.to_string())?;
                }
                if let Some(ref hot) = input.commander_hotlist {
                    let arr = hot.as_array().ok_or_else(|| AppError::bad_request("invalidHotlist", "Commander hotlist must be an array."))?;
                    if arr.len() > 64 {
                        return Err(AppError::bad_request("invalidHotlist", "Commander hotlist supports up to 64 entries."));
                    }
                    let encoded = serde_json::to_string(arr).map_err(|e| AppError::internal(e.to_string()))?;
                    storage_v3::set_meta_string(db_path, "commander_hotlist", &encoded)?;
                }
                if let Some(ref packs) = input.custom_locales {
                    let map = packs.as_object().ok_or_else(|| AppError::bad_request("invalidLocale", "Custom locales must be an object."))?;
                    if map.len() > 16 {
                        return Err(AppError::bad_request("invalidLocale", "Up to 16 custom language packs are supported."));
                    }
                    let encoded = serde_json::to_string(map).map_err(|e| AppError::internal(e.to_string()))?;
                    if encoded.len() > 512 * 1024 {
                        return Err(AppError::bad_request("invalidLocale", "Custom language packs exceed size limit."));
                    }
                    storage_v3::set_meta_string(db_path, "ui_custom_locales", &encoded)?;
                }
                if let Some(pref_pf) = input.prefer_program_files_openssh {
                    storage_v3::set_meta_string(
                        db_path,
                        "prefer_program_files_openssh",
                        if pref_pf { "true" } else { "false" },
                    )?;
                    crate::ssh_win32_verify::set_prefer_program_files_openssh(pref_pf);
                }
                if let Some(classic_tab) = input.commander_classic_tab {
                    storage_v3::set_meta_string(
                        db_path,
                        "ui_commander_classic_tab",
                        if classic_tab { "true" } else { "false" },
                    )?;
                }
                if let Some(ref width) = input.layout_width {
                    if !matches!(width.as_str(), "comfortable" | "wide" | "full") {
                        return Err(AppError::bad_request("invalidLayoutWidth", "Layout width must be comfortable, wide, or full."));
                    }
                    storage_v3::set_meta_string(db_path, "ui_layout_width", width)?;
                }
                if let Some(ref mode) = input.sidebar_mode {
                    if !matches!(mode.as_str(), "pinned" | "collapsed") {
                        return Err(AppError::bad_request("invalidSidebarMode", "Sidebar mode must be pinned or collapsed."));
                    }
                    storage_v3::set_meta_string(db_path, "ui_sidebar_mode", mode)?;
                }
                read_ui_prefs_json(db_path)
            })();
            Some(res)
        }
        "get_update_settings" => {
            let db_path = state.store.db_path();
            let supported = state.extensions.supports_core_updater();
            Some(updater::get_settings_for_edition(db_path, supported).map(|s| serde_json::to_value(s).unwrap_or(Value::Null)))
        }
        "set_update_settings" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { auto_check_updates: bool }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let db_path = state.store.db_path();
            let supported = state.extensions.supports_core_updater();
            let res = updater::set_auto_check(db_path, supported && input.auto_check_updates)
                .and_then(|_| updater::get_settings_for_edition(db_path, supported))
                .map(|s| serde_json::to_value(s).unwrap_or(Value::Null));
            Some(res)
        }
        "check_app_update" => Some(updater::check_for_update(&state).await.map(|r| serde_json::to_value(r).unwrap_or(Value::Null))),
        "install_app_update" => Some(updater::install_update(&state).await),
        "inspect_process" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, pid: u32 }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                processes::inspect_process(&state.data_dir, &state.store, &state.observations, &input.server_id, input.pid)
                    .await
                    .map(|d| serde_json::to_value(d).unwrap_or(Value::Null)),
            )
        }
        "signal_process" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                generation: Option<i64>,
                pid: u32,
                action: String,
                nice_value: Option<i32>,
                expected_start_time: Option<String>,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                processes::signal_process(
                    &state.data_dir,
                    &state.store,
                    &state.observations,
                    &input.server_id,
                    input.generation,
                    input.pid,
                    &input.action,
                    input.nice_value,
                    input.expected_start_time.as_deref(),
                )
                .await
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
            )
        }
        "list_containers" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                containers::list_containers(&state.data_dir, &state.store, &state.observations, &input.server_id)
                    .await
                    .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
            )
        }
        "inspect_container" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, runtime: String, container_id: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                containers::inspect_container(&state.data_dir, &state.store, &state.observations, &input.server_id, &input.runtime, &input.container_id)
                    .await
                    .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
            )
        }
        "read_container_logs" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                runtime: String,
                container_id: String,
                #[serde(default = "default_tail")]
                tail: u16,
                #[serde(default)]
                timestamps: bool,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                containers::read_container_logs(&state, &input.server_id, &input.runtime, &input.container_id, input.tail, input.timestamps)
                    .await
                    .map(|r| serde_json::to_value(r).unwrap_or(Value::Null)),
            )
        }
        "container_action" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                generation: Option<i64>,
                runtime: String,
                container_id: String,
                action: String,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(
                containers::run_container_action(&state.data_dir, &state.store, &state.observations, &input.server_id, input.generation, &input.runtime, &input.container_id, &input.action)
                    .await,
            )
        }
        "run_local_probe" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input { server_id: String, url: String }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            Some(state.actions.run_local_probe(&input.server_id, &input.url).await)
        }
        "open_container_exec" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Input {
                server_id: String,
                generation: i64,
                runtime: String,
                container_id: String,
                cols: Option<u16>,
                rows: Option<u16>,
            }
            let input: Input = match parse(args) { Ok(v) => v, Err(e) => return Some(Err(e)) };
            let res = async {
                crate::asset_query::require_linux_server(state.store.db_path(), &input.server_id, "Container exec")?;
                let remote_cmd = containers::build_exec_remote_cmd(&input.runtime, &input.container_id)?;
                let suffix = format!("exec:{}", input.container_id.trim());
                let info = state
                    .terminals
                    .open_with_command(
                        &input.server_id,
                        input.generation,
                        input.cols.unwrap_or(110),
                        input.rows.unwrap_or(32),
                        Some(&remote_cmd),
                        Some(&suffix),
                    )
                    .await?;
                Ok(serde_json::to_value(info).unwrap_or(Value::Null))
            }
            .await;
            Some(res)
        }
        _ => None,
    }
}

fn read_ui_prefs_json(db_path: &std::path::Path) -> AppResult<Value> {
    let tz = storage_v3::get_meta_string(db_path, "ui_timezone")?.unwrap_or_else(|| "local".into());
    let locale = storage_v3::get_meta_string(db_path, "ui_locale")?.unwrap_or_else(|| "en".into());
    let theme_raw = storage_v3::get_meta_string(db_path, "ui_theme")?;
    let theme_explicit = theme_raw.is_some();
    let theme = theme_raw.unwrap_or_else(|| "dark".into());
    let term_font = storage_v3::get_meta_string(db_path, "ui_terminal_font_size")?
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(13);
    let hotlist: Value = storage_v3::get_meta_string(db_path, "commander_hotlist")?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!([]));
    let custom_locales: Value = storage_v3::get_meta_string(db_path, "ui_custom_locales")?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    let prefer_pf = storage_v3::get_meta_string(db_path, "prefer_program_files_openssh")?
        .as_deref()
        == Some("true");
    let commander_classic_tab = storage_v3::get_meta_string(db_path, "ui_commander_classic_tab")?
        .as_deref()
        == Some("true");
    let layout_width = storage_v3::get_meta_string(db_path, "ui_layout_width")?
        .filter(|w| matches!(w.as_str(), "comfortable" | "wide" | "full"))
        .unwrap_or_else(|| "wide".into());
    let sidebar_mode = storage_v3::get_meta_string(db_path, "ui_sidebar_mode")?
        .filter(|m| matches!(m.as_str(), "pinned" | "collapsed"))
        .unwrap_or_else(|| "pinned".into());
    Ok(json!({
        "timezone": tz,
        "locale": locale,
        "theme": theme,
        "themeExplicit": theme_explicit,
        "terminalFontSize": term_font,
        "commanderHotlist": hotlist,
        "customLocales": custom_locales,
        "preferProgramFilesOpenSsh": prefer_pf,
        "commanderClassicTab": commander_classic_tab,
        "layoutWidth": layout_width,
        "sidebarMode": sidebar_mode,
    }))
}

fn default_tail() -> u16 { 120 }

fn is_valid_locale_tag(tag: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8}){0,3}$").unwrap());
    tag.len() <= 24 && re.is_match(tag)
}

fn parse<T: serde::de::DeserializeOwned>(args: Value) -> AppResult<T> {
    serde_json::from_value(args).map_err(|e| AppError::bad_request("invalidInput", format!("Invalid arguments: {e}")))
}
