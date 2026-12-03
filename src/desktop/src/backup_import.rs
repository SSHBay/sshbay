//! Selective Workspace Backup v2 (v1-compatible) & standalone catalog importers with secret stripping.

use crate::backup::{
    strip_secrets_recursive, BackupSections, BACKUP_FORMAT, RDP_CATALOG_FORMAT,
    SNIPPETS_CATALOG_FORMAT,
};
use crate::error::{AppError, AppResult};
use crate::identity_store::{IdentityProfileInput, IdentityStore};
use crate::rdp_store::{RdpProfileInput, RdpStore};
use crate::snippets::{AlertThresholds, WorkspacePrefs, MAX_CUSTOM_SNIPPETS};
use crate::ssh_discovery::DirectSshConfig;
use crate::storage::{ServerAccess, Store};
use crate::storage_v3::{set_meta_string, set_server_notes, set_server_ssh_options, ServerSshOptions};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceBackupImportResult {
    pub servers_imported: usize,
    #[serde(default)]
    pub servers_updated: usize,
    pub servers_skipped: usize,
    #[serde(default)]
    pub identities_imported: usize,
    #[serde(default)]
    pub identities_updated: usize,
    pub snippets_imported: usize,
    #[serde(default)]
    pub snippets_updated: usize,
    pub presets_imported: usize,
    #[serde(default)]
    pub rdp_profiles_imported: usize,
    #[serde(default)]
    pub rdp_profiles_updated: usize,
    #[serde(default)]
    pub checks_imported: usize,
    #[serde(default)]
    pub hotlist_imported: usize,
    #[serde(default)]
    pub assets_imported: usize,
    #[serde(default)]
    pub assets_updated: usize,
    pub stripped_secret_fields: usize,
}

pub fn import_workspace_backup(
    store: &Store,
    prefs: &WorkspacePrefs,
    db_path: &Path,
    raw: Value,
) -> AppResult<WorkspaceBackupImportResult> {
    import_workspace_backup_selective(store, prefs, db_path, raw, &BackupSections::all(), "skip")
}

pub fn import_workspace_backup_selective(
    store: &Store,
    prefs: &WorkspacePrefs,
    db_path: &Path,
    raw: Value,
    sections: &BackupSections,
    conflict_mode: &str,
) -> AppResult<WorkspaceBackupImportResult> {
    let update_existing = conflict_mode.eq_ignore_ascii_case("update");
    let mut res = WorkspaceBackupImportResult::default();
    let clean = strip_secrets_recursive(raw, &mut res.stripped_secret_fields);
    let obj = clean
        .as_object()
        .ok_or_else(|| AppError::bad_request("invalidBackup", "Workspace backup must be a JSON object."))?;
    let fmt = obj.get("format").and_then(Value::as_str).unwrap_or("");
    if fmt != BACKUP_FORMAT {
        return Err(AppError::bad_request("invalidBackup", "Unrecognized backup format (expected sshbay-workspace-backup)."));
    }

    if sections.ui_and_thresholds {
        apply_ui_and_thresholds(prefs, db_path, obj);
    }

    let id_store = IdentityStore::open(db_path)?;
    if sections.identities {
        if let Some(arr) = obj.get("identities").and_then(Value::as_array) {
            import_identities(&id_store, arr, update_existing, &mut res);
        }
    }
    let ident_map: HashMap<(String, String), String> = id_store
        .list(None)?
        .into_iter()
        .map(|i| ((i.kind, i.name.to_ascii_lowercase()), i.id))
        .collect();

    let mut alias_to_id: HashMap<String, String> = store
        .list_servers()?
        .into_iter()
        .map(|s| (s.alias.to_ascii_lowercase(), s.id))
        .collect();

    if sections.servers || sections.tunnel_presets || sections.checks_and_recovery {
        if let Some(arr) = obj.get("servers").and_then(Value::as_array) {
            import_servers_block(
                store, prefs, db_path, arr, sections, update_existing,
                &ident_map, &mut alias_to_id, &mut res,
            );
        }
    }

    if sections.snippets {
        if let Some(sarr) = obj.get("snippets").and_then(Value::as_array) {
            let (imp, upd) = import_snippets_array(prefs, sarr, update_existing)?;
            res.snippets_imported = imp;
            res.snippets_updated = upd;
        }
    }

    if sections.rdp_profiles {
        if let Some(rarr) = obj.get("rdpProfiles").and_then(Value::as_array) {
            let (imp, upd) = import_rdp_array(db_path, rarr, &alias_to_id, &ident_map, update_existing)?;
            res.rdp_profiles_imported = imp;
            res.rdp_profiles_updated = upd;
        }
    }

    if sections.commander_hotlist {
        if let Some(harr) = obj.get("commanderHotlist").and_then(Value::as_array) {
            res.hotlist_imported = import_commander_hotlist(db_path, harr);
        }
    }

    if sections.assets {
        if let Some(aarr) = obj.get("assets").and_then(Value::as_array) {
            let (imp, upd) = crate::asset_backup::import_assets_section(db_path, aarr, update_existing)?;
            res.assets_imported = imp;
            res.assets_updated = upd;
        }
    }

    Ok(res)
}

pub fn import_snippets_catalog(
    prefs: &WorkspacePrefs,
    raw: Value,
    conflict_mode: &str,
) -> AppResult<WorkspaceBackupImportResult> {
    let mut res = WorkspaceBackupImportResult::default();
    let clean = strip_secrets_recursive(raw, &mut res.stripped_secret_fields);
    let obj = clean
        .as_object()
        .ok_or_else(|| AppError::bad_request("invalidCatalog", "Snippets catalog must be a JSON object."))?;
    let fmt = obj.get("format").and_then(Value::as_str).unwrap_or("");
    if fmt != SNIPPETS_CATALOG_FORMAT && fmt != BACKUP_FORMAT {
        return Err(AppError::bad_request("invalidCatalog", "Unrecognized snippets catalog format."));
    }
    let arr = obj
        .get("snippets")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::bad_request("invalidCatalog", "Snippets catalog is missing the snippets array."))?;
    let (imp, upd) = import_snippets_array(prefs, arr, conflict_mode.eq_ignore_ascii_case("update"))?;
    res.snippets_imported = imp;
    res.snippets_updated = upd;
    Ok(res)
}

pub fn import_rdp_catalog(
    store: &Store,
    db_path: &Path,
    raw: Value,
    conflict_mode: &str,
) -> AppResult<WorkspaceBackupImportResult> {
    let mut res = WorkspaceBackupImportResult::default();
    let clean = strip_secrets_recursive(raw, &mut res.stripped_secret_fields);
    let obj = clean
        .as_object()
        .ok_or_else(|| AppError::bad_request("invalidCatalog", "RDP catalog must be a JSON object."))?;
    let fmt = obj.get("format").and_then(Value::as_str).unwrap_or("");
    if fmt != RDP_CATALOG_FORMAT && fmt != BACKUP_FORMAT {
        return Err(AppError::bad_request("invalidCatalog", "Unrecognized RDP catalog format."));
    }
    let arr = obj
        .get("rdpProfiles")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::bad_request("invalidCatalog", "RDP catalog is missing the rdpProfiles array."))?;
    let alias_to_id: HashMap<String, String> = store
        .list_servers()?
        .into_iter()
        .map(|s| (s.alias.to_ascii_lowercase(), s.id))
        .collect();
    let ident_map: HashMap<(String, String), String> = IdentityStore::open(db_path)?
        .list(None)?
        .into_iter()
        .map(|i| ((i.kind, i.name.to_ascii_lowercase()), i.id))
        .collect();
    let (imp, upd) = import_rdp_array(db_path, arr, &alias_to_id, &ident_map, conflict_mode.eq_ignore_ascii_case("update"))?;
    res.rdp_profiles_imported = imp;
    res.rdp_profiles_updated = upd;
    Ok(res)
}

fn apply_ui_and_thresholds(prefs: &WorkspacePrefs, db_path: &Path, obj: &Map<String, Value>) {
    let ui = obj.get("uiPrefs").and_then(Value::as_object);
    let tz = ui.and_then(|u| u.get("timezone")).or_else(|| obj.get("timezone")).and_then(Value::as_str);
    if matches!(tz, Some("local" | "utc")) {
        let _ = set_meta_string(db_path, "ui_timezone", tz.unwrap());
    }
    let loc = ui.and_then(|u| u.get("locale")).or_else(|| obj.get("locale")).and_then(Value::as_str);
    if let Some(l) = loc.map(str::trim).filter(|s| !s.is_empty() && s.len() <= 24 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
        let _ = set_meta_string(db_path, "ui_locale", l);
    }
    if let Some(theme) = ui.and_then(|u| u.get("theme")).and_then(Value::as_str) {
        if matches!(theme, "dark" | "light" | "system") {
            let _ = set_meta_string(db_path, "ui_theme", theme);
        }
    }
    if let Some(sz) = ui.and_then(|u| u.get("terminalFontSize")).and_then(Value::as_u64) {
        if (10..=24).contains(&sz) {
            let _ = set_meta_string(db_path, "ui_terminal_font_size", &sz.to_string());
        }
    }
    if let Some(packs) = ui.and_then(|u| u.get("customLocales")).and_then(Value::as_object) {
        if packs.len() <= 16 {
            if let Ok(encoded) = serde_json::to_string(packs) {
                if encoded.len() <= 512 * 1024 {
                    let _ = set_meta_string(db_path, "ui_custom_locales", &encoded);
                }
            }
        }
    }
    if let Some(pref_pf) = ui.and_then(|u| u.get("preferProgramFilesOpenSsh")).and_then(Value::as_bool) {
        let _ = set_meta_string(db_path, "prefer_program_files_openssh", if pref_pf { "true" } else { "false" });
        crate::ssh_win32_verify::set_prefer_program_files_openssh(pref_pf);
    }
    if let Some(th_val) = obj.get("alertThresholds") {
        if let Ok(th) = serde_json::from_value::<AlertThresholds>(th_val.clone()) {
            let _ = prefs.set_thresholds(th);
        }
    }
}

fn import_identities(
    id_store: &IdentityStore,
    arr: &[Value],
    update_existing: bool,
    res: &mut WorkspaceBackupImportResult,
) {
    for entry in arr.iter().take(128) {
        let Ok(input) = serde_json::from_value::<IdentityProfileInput>(entry.clone()) else { continue };
        let existing = id_store.find_by_name(&input.kind, &input.name).ok().flatten();
        match existing {
            Some(ex) if update_existing => {
                if id_store.save(Some(&ex.id), input).is_ok() {
                    res.identities_updated += 1;
                }
            }
            Some(_) => {}
            None => {
                if id_store.save(None, input).is_ok() {
                    res.identities_imported += 1;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn import_servers_block(
    store: &Store,
    prefs: &WorkspacePrefs,
    db_path: &Path,
    arr: &[Value],
    sections: &BackupSections,
    update_existing: bool,
    ident_map: &HashMap<(String, String), String>,
    alias_to_id: &mut HashMap<String, String>,
    res: &mut WorkspaceBackupImportResult,
) {
    for entry in arr.iter().take(128) {
        let Some(eobj) = entry.as_object() else { continue };
        let Some(display_name) = eobj.get("displayName").and_then(Value::as_str) else { continue };
        let Some(alias) = eobj.get("alias").and_then(Value::as_str) else { continue };
        let key = alias.trim().to_ascii_lowercase();
        let direct: Option<DirectSshConfig> = match eobj.get("direct").filter(|v| !v.is_null()) {
            Some(v) => match serde_json::from_value(v.clone()) {
                Ok(cfg) => Some(cfg),
                Err(_) => { res.servers_skipped += 1; continue; }
            },
            None => None,
        };
        let target_id = if let Some(existing_id) = alias_to_id.get(&key).cloned() {
            if sections.servers && update_existing {
                if let Ok(cur) = store.get_server(&existing_id) {
                    if let Ok((updated, _)) = store.edit_server_with_direct(&cur.id, cur.generation, display_name, alias, direct) {
                        apply_server_meta(store, prefs, db_path, &updated.id, updated.generation, updated.policy_revision, eobj, ident_map);
                        res.servers_updated += 1;
                    }
                }
            } else if sections.servers {
                res.servers_skipped += 1;
            }
            existing_id
        } else if sections.servers {
            match store.add_server_with_direct(display_name, alias, direct) {
                Ok(saved) => {
                    res.servers_imported += 1;
                    apply_server_meta(store, prefs, db_path, &saved.id, saved.generation, saved.policy_revision, eobj, ident_map);
                    alias_to_id.insert(saved.alias.to_ascii_lowercase(), saved.id.clone());
                    saved.id
                }
                Err(_) => { res.servers_skipped += 1; continue; }
            }
        } else {
            continue;
        };

        if sections.tunnel_presets {
            if let Some(parr) = eobj.get("tunnelPresets").and_then(Value::as_array) {
                for p in parr.iter().take(32) {
                    let Some(lp) = p.get("localPort").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()) else { continue };
                    let rh = p.get("remoteHost").and_then(Value::as_str).unwrap_or("127.0.0.1");
                    let rp = p.get("remotePort").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
                    let lbl = p.get("label").and_then(Value::as_str).unwrap_or("");
                    let mode = p.get("mode").and_then(Value::as_str).unwrap_or("local");
                    if prefs.save_tunnel_preset(&target_id, lp, rh, rp, lbl, mode).is_ok() {
                        res.presets_imported += 1;
                    }
                }
            }
        }
        if sections.checks_and_recovery {
            if let Some(chk) = eobj.get("checksConfig").filter(|v| v.is_object()) {
                let exists = store.read_checks_json(&target_id).ok().flatten().is_some();
                if (!exists || update_existing) && serde_json::to_string(chk).is_ok_and(|j| store.save_checks_json(&target_id, &j).is_ok()) {
                    res.checks_imported += 1;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_server_meta(
    store: &Store,
    prefs: &WorkspacePrefs,
    db_path: &Path,
    server_id: &str,
    mut generation: i64,
    mut policy_revision: i64,
    eobj: &Map<String, Value>,
    ident_map: &HashMap<(String, String), String>,
) {
    if let Some(notes) = eobj.get("notes").and_then(Value::as_str) {
        let _ = set_server_notes(db_path, server_id, notes);
    }
    if let Some(tag) = eobj.get("tag").and_then(Value::as_str) {
        if !tag.trim().is_empty() {
            let _ = prefs.set_tag(server_id, tag);
        }
    }
    if let Some(so) = eobj.get("sshOptions").and_then(Value::as_object) {
        let mut opts: ServerSshOptions = serde_json::from_value(Value::Object(so.clone())).unwrap_or_default();
        if let Some(iname) = so.get("identityProfileName").and_then(Value::as_str) {
            opts.identity_profile_id = ident_map.get(&("ssh".into(), iname.trim().to_ascii_lowercase())).cloned();
        }
        if let Ok(updated) = set_server_ssh_options(db_path, server_id, &opts) {
            generation = updated.generation;
            policy_revision = updated.policy_revision;
        }
    }
    if let Some(acc_val) = eobj.get("access") {
        if let Ok(acc) = serde_json::from_value::<ServerAccess>(acc_val.clone()) {
            let _ = store.set_access(server_id, generation, policy_revision, acc);
        }
    }
}

fn import_snippets_array(
    prefs: &WorkspacePrefs,
    arr: &[Value],
    update_existing: bool,
) -> AppResult<(usize, usize)> {
    let mut existing: HashMap<String, (String, String)> = prefs
        .list_snippets()?
        .into_iter()
        .filter(|s| !s.builtin)
        .map(|s| (s.title.trim().to_ascii_lowercase(), (s.id, s.command)))
        .collect();
    let (mut imported, mut updated) = (0usize, 0usize);
    for s in arr.iter().take(MAX_CUSTOM_SNIPPETS) {
        let (Some(title), Some(cmd)) = (s.get("title").and_then(Value::as_str), s.get("command").and_then(Value::as_str)) else {
            continue;
        };
        let cat = s.get("category").and_then(Value::as_str).unwrap_or("Custom");
        let key = title.trim().to_ascii_lowercase();
        if let Some((id, prev_cmd)) = existing.get(&key) {
            if update_existing && prev_cmd.trim() != cmd.trim() && prefs.update_snippet(id, title, cat, cmd).is_ok() {
                updated += 1;
            }
        } else if let Ok(saved) = prefs.save_snippet(title, cat, cmd) {
            existing.insert(key, (saved.id, saved.command));
            imported += 1;
        }
    }
    Ok((imported, updated))
}

fn import_rdp_array(
    db_path: &Path,
    arr: &[Value],
    alias_to_id: &HashMap<String, String>,
    ident_map: &HashMap<(String, String), String>,
    update_existing: bool,
) -> AppResult<(usize, usize)> {
    let rdp_store = RdpStore::open(db_path)?;
    let mut existing: HashMap<String, String> = rdp_store
        .list_profiles(None)?
        .into_iter()
        .map(|r| (r.name.trim().to_ascii_lowercase(), r.id))
        .collect();
    let (mut imported, mut updated) = (0usize, 0usize);
    for r in arr.iter().take(512) {
        let Some(robj) = r.as_object() else { continue };
        let Ok(mut input) = serde_json::from_value::<RdpProfileInput>(Value::Object(robj.clone())) else {
            continue;
        };
        input.bastion_server_id = match robj.get("bastionAlias").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            Some(al) => match alias_to_id.get(&al.to_ascii_lowercase()) {
                Some(sid) => Some(sid.clone()),
                None => continue,
            },
            None => None,
        };
        if let Some(iname) = robj.get("identityProfileName").and_then(Value::as_str) {
            input.identity_profile_id = ident_map.get(&("rdp".into(), iname.trim().to_ascii_lowercase())).cloned();
        }
        let key = input.name.trim().to_ascii_lowercase();
        if let Some(existing_id) = existing.get(&key) {
            if update_existing && rdp_store.save_profile(Some(existing_id), input).is_ok() {
                updated += 1;
            }
        } else if let Ok(saved) = rdp_store.save_profile(None, input) {
            existing.insert(key, saved.id);
            imported += 1;
        }
    }
    Ok((imported, updated))
}

fn import_commander_hotlist(db_path: &Path, arr: &[Value]) -> usize {
    let clean: Vec<Value> = arr
        .iter()
        .take(64)
        .filter_map(|v| {
            let label = v.get("label").and_then(Value::as_str)?.trim();
            let path = v.get("path").and_then(Value::as_str)?.trim();
            if label.is_empty() || path.is_empty() || label.len() > 80 || path.len() > 260 {
                return None;
            }
            Some(serde_json::json!({ "label": label, "path": path }))
        })
        .collect();
    if let Ok(encoded) = serde_json::to_string(&clean) {
        let _ = set_meta_string(db_path, "commander_hotlist", &encoded);
    }
    clean.len()
}
