//! Backup v2 `servers` section import: profiles, tunnel presets, checks, notes, tags, SSH
//! options and access.

use crate::backup::BackupSections;
use crate::backup_import::WorkspaceBackupImportResult;
use crate::error::AppResult;
use crate::snippets::WorkspacePrefs;
use crate::ssh_discovery::DirectSshConfig;
use crate::storage::{ServerAccess, ServerProfile, Store};
use crate::storage_v3::{set_server_notes, set_server_ssh_options, validate_server_ssh_options, ServerSshOptions};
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
) -> AppResult<()> {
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
                        // Counted first: the edit is committed even if a detail below fails.
                        res.servers_updated += 1;
                        apply_server_meta(store, prefs, db_path, &updated, Some(cur.generation), eobj, ident_map)?;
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
                    apply_server_meta(store, prefs, db_path, &saved, None, eobj, ident_map)?;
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
    Ok(())
}

/// Applies a backup entry's notes, tag, SSH options and access to `server`. `prior_generation` is
/// the generation the server had before this import touched it (`None` when the import created
/// it). When the import ends on another generation, the backup's grants were never given for
/// this target, so guided actions and the interactive shell stay off. A detail that cannot be
/// stored fails the import instead of being dropped without notice.
fn apply_server_meta(
    store: &Store,
    prefs: &WorkspacePrefs,
    db_path: &Path,
    server: &ServerProfile,
    prior_generation: Option<i64>,
    eobj: &Map<String, Value>,
    ident_map: &HashMap<(String, String), String>,
) -> AppResult<()> {
    if let Some(notes) = eobj.get("notes").and_then(Value::as_str) {
        set_server_notes(db_path, &server.id, notes)?;
    }
    if let Some(tag) = eobj.get("tag").and_then(Value::as_str) {
        if !tag.trim().is_empty() {
            prefs.set_tag(&server.id, tag)?;
        }
    }
    let (mut generation, mut policy_revision) = (server.generation, server.policy_revision);
    if let Some(so) = eobj.get("sshOptions").and_then(Value::as_object) {
        let opts = merge_ssh_options(&server.ssh_options, so, ident_map);
        let updated = set_server_ssh_options(db_path, &server.id, &opts)?;
        generation = updated.generation;
        policy_revision = updated.policy_revision;
    }
    if let Some(acc_val) = eobj.get("access") {
        if let Ok(mut acc) = serde_json::from_value::<ServerAccess>(acc_val.clone()) {
            if prior_generation != Some(generation) {
                acc.guided_actions = false;
                acc.interactive_shell = false;
            }
            store.set_access(&server.id, generation, policy_revision, acc)?;
        }
    }
    Ok(())
}

/// Overlays each backup field on `current` that passes validation on its own; a malformed or
/// invalid field, or an omitted one, keeps the current value. The identity profile resolves by
/// name only: a raw `identityProfileId` in the file is never used, and an unknown name keeps the
/// current identity.
fn merge_ssh_options(
    current: &ServerSshOptions,
    so: &Map<String, Value>,
    ident_map: &HashMap<(String, String), String>,
) -> ServerSshOptions {
    let mut opts = current.clone();
    if let Some(v) = so.get("closeOnExit").and_then(Value::as_str) {
        overlay(&mut opts, |o| o.close_on_exit = v.to_string());
    }
    if let Some(v) = so.get("keepaliveInterval").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()) {
        overlay(&mut opts, |o| o.keepalive_interval = v);
    }
    if let Some(v) = so.get("defaultRemoteDir").and_then(optional_text) {
        overlay(&mut opts, |o| o.default_remote_dir = v.clone());
    }
    if let Some(v) = so.get("macAddress").and_then(optional_text) {
        overlay(&mut opts, |o| o.mac_address = v.clone());
    }
    match so.get("identityProfileName") {
        Some(Value::Null) => opts.identity_profile_id = None,
        Some(Value::String(name)) => {
            if let Some(id) = ident_map.get(&("ssh".into(), name.trim().to_ascii_lowercase())) {
                opts.identity_profile_id = Some(id.clone());
            }
        }
        _ => {}
    }
    opts
}

/// Applies `apply` to `opts` when the field it sets is valid; the validator checks every field
/// independently, so a default base isolates the one field.
fn overlay(opts: &mut ServerSshOptions, apply: impl Fn(&mut ServerSshOptions)) {
    let mut probe = ServerSshOptions::default();
    apply(&mut probe);
    if validate_server_ssh_options(&probe).is_ok() {
        apply(opts);
    }
}

/// A string sets the field, `null` clears it, any other type is malformed.
fn optional_text(v: &Value) -> Option<Option<String>> {
    match v {
        Value::Null => Some(None),
        Value::String(s) => Some(Some(s.clone())),
        _ => None,
    }
}
