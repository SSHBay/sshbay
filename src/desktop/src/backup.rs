//! Secret-free workspace backup export & import (never exports or imports passwords, passphrases, keys, or tokens).

use crate::error::{AppError, AppResult};
use crate::rdp_store::{RdpProfileInput, RdpStore};
use crate::snippets::{AlertThresholds, WorkspacePrefs, MAX_CUSTOM_SNIPPETS};
use crate::ssh_discovery::DirectSshConfig;
use crate::storage::Store;
use crate::storage_v3::{get_meta_string, set_meta_string, set_server_notes};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::path::Path;

const BACKUP_FORMAT: &str = "sshbay-workspace-backup";
const SECRET_KEYS: &[&str] = &[
    "password",
    "passphrase",
    "privatekey",
    "private_key",
    "token",
    "secret",
    "webaccesstoken",
    "web_access_token",
    "knownhosts",
    "known_hosts",
    "sudopassword",
    "sudo_password",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceBackupImportResult {
    pub servers_imported: usize,
    pub servers_skipped: usize,
    pub snippets_imported: usize,
    pub presets_imported: usize,
    #[serde(default)]
    pub rdp_profiles_imported: usize,
    pub stripped_secret_fields: usize,
}

pub fn export_workspace_backup(store: &Store, prefs: &WorkspacePrefs, db_path: &Path) -> AppResult<Value> {
    let servers = store.list_servers()?;
    let tags = prefs.list_tags()?;
    let snippets: Vec<_> = prefs
        .list_snippets()?
        .into_iter()
        .filter(|s| !s.builtin)
        .collect();
    let presets = prefs.list_tunnel_presets(None)?;
    let thresholds = prefs.get_thresholds()?;
    let timezone = get_meta_string(db_path, "ui_timezone")?.unwrap_or_else(|| "local".into());
    let locale = get_meta_string(db_path, "ui_locale")?.unwrap_or_else(|| "en".into());
    let rdp_store = RdpStore::open(db_path)?;
    let rdp_profiles = rdp_store.list_profiles(None)?;
    let id_to_alias: std::collections::HashMap<&str, &str> = servers
        .iter()
        .map(|s| (s.id.as_str(), s.alias.as_str()))
        .collect();
    let rdp_entries: Vec<Value> = rdp_profiles
        .into_iter()
        .map(|r| {
            let bastion_alias = r
                .bastion_server_id
                .as_deref()
                .and_then(|sid| id_to_alias.get(sid).copied());
            json!({
                "name": r.name,
                "bastionAlias": bastion_alias,
                "targetHost": r.target_host,
                "targetPort": r.target_port,
                "localPort": r.local_port,
                "username": r.username,
                "domain": r.domain,
                "screenMode": r.screen_mode,
                "width": r.width,
                "height": r.height,
                "adminSession": r.admin_session,
                "clipboard": r.clipboard,
            })
        })
        .collect();

    let server_entries: Vec<Value> = servers
        .into_iter()
        .map(|s| {
            let server_presets: Vec<Value> = presets
                .iter()
                .filter(|p| p.server_id == s.id)
                .map(|p| {
                    json!({
                        "label": p.label,
                        "mode": p.mode,
                        "localPort": p.local_port,
                        "remoteHost": p.remote_host,
                        "remotePort": p.remote_port,
                    })
                })
                .collect();
            json!({
                "displayName": s.display_name,
                "alias": s.alias,
                "direct": s.direct,
                "notes": s.notes,
                "tag": tags.get(&s.id).cloned().unwrap_or_default(),
                "tunnelPresets": server_presets,
            })
        })
        .collect();

    Ok(json!({
        "format": BACKUP_FORMAT,
        "version": 1,
        "exportedAt": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "timezone": timezone,
        "locale": locale,
        "alertThresholds": thresholds,
        "servers": server_entries,
        "rdpProfiles": rdp_entries,
        "snippets": snippets.into_iter().map(|s| json!({
            "title": s.title,
            "category": s.category,
            "command": s.command,
        })).collect::<Vec<_>>(),
    }))
}

fn strip_secrets_recursive(val: Value, count: &mut usize) -> Value {
    match val {
        Value::Object(map) => {
            let mut clean = Map::new();
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                let is_secret = SECRET_KEYS.iter().any(|s| lower == *s)
                    || [
                        "password", "passphrase", "token", "secret", "privatekey", "private_key",
                        "apikey", "api_key", "credential",
                    ]
                    .iter()
                    .any(|s| lower.contains(s));
                if is_secret {
                    *count += 1;
                } else {
                    clean.insert(k, strip_secrets_recursive(v, count));
                }
            }
            Value::Object(clean)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(|v| strip_secrets_recursive(v, count)).collect()),
        other => other,
    }
}

pub fn import_workspace_backup(
    store: &Store,
    prefs: &WorkspacePrefs,
    db_path: &Path,
    raw: Value,
) -> AppResult<WorkspaceBackupImportResult> {
    let mut stripped_secret_fields = 0usize;
    let clean = strip_secrets_recursive(raw, &mut stripped_secret_fields);
    let obj = clean
        .as_object()
        .ok_or_else(|| AppError::bad_request("invalidBackup", "Workspace backup must be a JSON object."))?;
    let fmt = obj.get("format").and_then(Value::as_str).unwrap_or("");
    if fmt != BACKUP_FORMAT {
        return Err(AppError::bad_request("invalidBackup", "Unrecognized backup format (expected sshbay-workspace-backup)."));
    }

    if let Some(tz) = obj.get("timezone").and_then(Value::as_str) {
        if tz == "local" || tz == "utc" {
            let _ = set_meta_string(db_path, "ui_timezone", tz);
        }
    }
    if let Some(loc) = obj.get("locale").and_then(Value::as_str) {
        let clean = loc.trim();
        if !clean.is_empty() && clean.len() <= 24 && clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            let _ = set_meta_string(db_path, "ui_locale", clean);
        }
    }
    if let Some(th_val) = obj.get("alertThresholds") {
        if let Ok(th) = serde_json::from_value::<AlertThresholds>(th_val.clone()) {
            let _ = prefs.set_thresholds(th);
        }
    }

    let mut existing = store.list_servers()?;
    let mut alias_to_id: std::collections::HashMap<String, String> = existing
        .drain(..)
        .map(|s| (s.alias.to_ascii_lowercase(), s.id))
        .collect();

    let mut servers_imported = 0usize;
    let mut servers_skipped = 0usize;
    let mut presets_imported = 0usize;

    if let Some(arr) = obj.get("servers").and_then(Value::as_array) {
        for entry in arr.iter().take(128) {
            let Some(eobj) = entry.as_object() else { continue };
            let Some(display_name) = eobj.get("displayName").and_then(Value::as_str) else { continue };
            let Some(alias) = eobj.get("alias").and_then(Value::as_str) else { continue };
            let key = alias.trim().to_ascii_lowercase();
            let target_id = if let Some(existing_id) = alias_to_id.get(&key) {
                servers_skipped += 1;
                existing_id.clone()
            } else {
                let direct: Option<DirectSshConfig> = match eobj.get("direct").filter(|v| !v.is_null()) {
                    Some(v) => match serde_json::from_value(v.clone()) {
                        Ok(cfg) => Some(cfg),
                        Err(_) => {
                            servers_skipped += 1;
                            continue;
                        }
                    },
                    None => None,
                };
                match store.add_server_with_direct(display_name, alias, direct) {
                    Ok(saved) => {
                        servers_imported += 1;
                        if let Some(notes) = eobj.get("notes").and_then(Value::as_str) {
                            let _ = set_server_notes(db_path, &saved.id, notes);
                        }
                        if let Some(tag) = eobj.get("tag").and_then(Value::as_str) {
                            if !tag.trim().is_empty() {
                                let _ = prefs.set_tag(&saved.id, tag);
                            }
                        }
                        alias_to_id.insert(saved.alias.to_ascii_lowercase(), saved.id.clone());
                        saved.id
                    }
                    Err(_) => {
                        servers_skipped += 1;
                        continue;
                    }
                }
            };

            if let Some(parr) = eobj.get("tunnelPresets").and_then(Value::as_array) {
                for p in parr.iter().take(32) {
                    let Some(lp) = p.get("localPort").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()) else { continue };
                    let rh = p.get("remoteHost").and_then(Value::as_str).unwrap_or("127.0.0.1");
                    let rp = p.get("remotePort").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
                    let lbl = p.get("label").and_then(Value::as_str).unwrap_or("");
                    let mode = p.get("mode").and_then(Value::as_str).unwrap_or("local");
                    if prefs.save_tunnel_preset(&target_id, lp, rh, rp, lbl, mode).is_ok() {
                        presets_imported += 1;
                    }
                }
            }
        }
    }

    let mut existing_cmds: HashSet<String> = prefs
        .list_snippets()?
        .into_iter()
        .map(|s| format!("{}\0{}", s.title, s.command))
        .collect();
    let mut snippets_imported = 0usize;
    if let Some(sarr) = obj.get("snippets").and_then(Value::as_array) {
        for s in sarr.iter().take(MAX_CUSTOM_SNIPPETS) {
            let (Some(title), Some(cmd)) = (
                s.get("title").and_then(Value::as_str),
                s.get("command").and_then(Value::as_str),
            ) else { continue };
            let cat = s.get("category").and_then(Value::as_str).unwrap_or("Custom");
            let sig = format!("{}\0{}", title.trim(), cmd.trim());
            if !existing_cmds.contains(&sig) && prefs.save_snippet(title, cat, cmd).is_ok() {
                existing_cmds.insert(sig);
                snippets_imported += 1;
            }
        }
    }

    let rdp_store = RdpStore::open(db_path)?;
    let mut existing_rdp: HashSet<(String, Option<String>, String, u16)> = rdp_store
        .list_profiles(None)?
        .into_iter()
        .map(|r| (r.name.to_ascii_lowercase(), r.bastion_server_id, r.target_host.to_ascii_lowercase(), r.target_port))
        .collect();
    let mut rdp_profiles_imported = 0usize;
    if let Some(rarr) = obj.get("rdpProfiles").and_then(Value::as_array) {
        for r in rarr.iter().take(512) {
            let Some(robj) = r.as_object() else { continue };
            let Some(name) = robj.get("name").and_then(Value::as_str) else { continue };
            let Some(target_host) = robj.get("targetHost").and_then(Value::as_str) else { continue };
            let bastion_server_id = match robj.get("bastionAlias").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                Some(al) => match alias_to_id.get(&al.to_ascii_lowercase()) {
                    Some(sid) => Some(sid.clone()),
                    None => continue,
                },
                None => None,
            };
            let target_port = robj.get("targetPort").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(3389);
            let sig = (name.trim().to_ascii_lowercase(), bastion_server_id.clone(), target_host.trim().to_ascii_lowercase(), target_port);
            if existing_rdp.contains(&sig) {
                continue;
            }
            let input = RdpProfileInput {
                name: name.into(),
                bastion_server_id,
                target_host: target_host.into(),
                target_port,
                local_port: robj.get("localPort").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(0),
                username: robj.get("username").and_then(Value::as_str).map(String::from),
                domain: robj.get("domain").and_then(Value::as_str).map(String::from),
                screen_mode: robj.get("screenMode").and_then(Value::as_str).unwrap_or("windowed").into(),
                width: robj.get("width").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(1600),
                height: robj.get("height").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(900),
                admin_session: robj.get("adminSession").and_then(Value::as_bool).unwrap_or(false),
                clipboard: robj.get("clipboard").and_then(Value::as_bool).unwrap_or(true),
            };
            if rdp_store.save_profile(None, input).is_ok() {
                existing_rdp.insert(sig);
                rdp_profiles_imported += 1;
            }
        }
    }

    Ok(WorkspaceBackupImportResult {
        servers_imported,
        servers_skipped,
        snippets_imported,
        presets_imported,
        rdp_profiles_imported,
        stripped_secret_fields,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_roundtrip_strips_secrets_and_skips_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let prefs = WorkspacePrefs::open(&db).unwrap();

        let s1 = store
            .add_server_with_direct(
                "Edge API",
                "edge-api",
                Some(DirectSshConfig {
                    host: "203.0.113.50".into(),
                    user: "ops".into(),
                    port: 2222,
                    identity_file: None,
                    proxy_jump: Some("bastion@203.0.113.2".into()),
                }),
            )
            .unwrap();
        set_server_notes(&db, &s1.id, "Primary ingress node").unwrap();
        prefs.set_tag(&s1.id, "Production").unwrap();
        prefs.save_tunnel_preset(&s1.id, 1080, "socks5", 0, "SOCKS5", "dynamic").unwrap();
        prefs.save_snippet("Uptime", "Ops", "uptime -p").unwrap();
        RdpStore::open(&db)
            .unwrap()
            .save_profile(
                None,
                RdpProfileInput {
                    name: "Win-AD-01".into(),
                    bastion_server_id: Some(s1.id.clone()),
                    target_host: "10.0.1.25".into(),
                    target_port: 3389,
                    local_port: 0,
                    username: Some("Administrator".into()),
                    domain: Some("CORP".into()),
                    screen_mode: "windowed".into(),
                    width: 1600,
                    height: 900,
                    admin_session: false,
                    clipboard: true,
                },
            )
            .unwrap();
        set_meta_string(&db, "ui_timezone", "utc").unwrap();

        let exported = export_workspace_backup(&store, &prefs, &db).unwrap();
        assert_eq!(exported.get("timezone").and_then(Value::as_str), Some("utc"));

        let dir2 = tempfile::tempdir().unwrap();
        let db2 = dir2.path().join("control.sqlite3");
        let store2 = Store::open(&db2).unwrap();
        let prefs2 = WorkspacePrefs::open(&db2).unwrap();

        let mut injected = exported.clone();
        injected["token"] = json!("should-be-stripped");
        injected["servers"][0]["password"] = json!("should-also-be-stripped");
        injected["rdpProfiles"][0]["password"] = json!("never-store-rdp-pass");

        let res = import_workspace_backup(&store2, &prefs2, &db2, injected).unwrap();
        assert_eq!(res.servers_imported, 1);
        assert_eq!(res.presets_imported, 1);
        assert_eq!(res.snippets_imported, 1);
        assert_eq!(res.rdp_profiles_imported, 1);
        assert_eq!(res.stripped_secret_fields, 3);

        let again = import_workspace_backup(&store2, &prefs2, &db2, exported).unwrap();
        assert_eq!(again.servers_imported, 0);
        assert_eq!(again.servers_skipped, 1);
        assert_eq!(again.rdp_profiles_imported, 0);
    }

    #[test]
    fn backup_exports_and_imports_beyond_64_custom_snippets() {
        let dir1 = tempfile::tempdir().unwrap();
        let db1 = dir1.path().join("control.sqlite3");
        let store1 = Store::open(&db1).unwrap();
        let prefs1 = WorkspacePrefs::open(&db1).unwrap();
        for i in 0..75 {
            prefs1
                .save_snippet(&format!("Snip {i}"), "Ops", &format!("echo {i}"))
                .unwrap();
        }
        let exported = export_workspace_backup(&store1, &prefs1, &db1).unwrap();

        let dir2 = tempfile::tempdir().unwrap();
        let db2 = dir2.path().join("control.sqlite3");
        let store2 = Store::open(&db2).unwrap();
        let prefs2 = WorkspacePrefs::open(&db2).unwrap();
        let res = import_workspace_backup(&store2, &prefs2, &db2, exported).unwrap();
        assert_eq!(res.snippets_imported, 75);
    }
}
