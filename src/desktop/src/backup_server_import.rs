//! Backup v2 `servers` section import: profiles, tunnel presets, checks, notes, tags, SSH
//! options and access.

use crate::backup::BackupSections;
use crate::backup_import::WorkspaceBackupImportResult;
use crate::snippets::WorkspacePrefs;
use crate::ssh_discovery::DirectSshConfig;
use crate::storage::{ServerAccess, Store};
use crate::storage_v3::{set_server_notes, set_server_ssh_options, ServerSshOptions};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::Path;

#[allow(clippy::too_many_arguments)]
pub(crate) fn import_servers_block(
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
