//! Secret-free Workspace Backup v2 export and standalone catalog exports (snippets & RDP).
//! Never exports or imports passwords, passphrases, private keys, or tokens.

use crate::error::AppResult;
use crate::identity_store::IdentityStore;
use crate::rdp_store::{RdpProfile, RdpStore};
use crate::snippets::{WorkspacePrefs, MAX_CUSTOM_SNIPPETS};
use crate::storage::Store;
use crate::storage_v3::get_meta_string;
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::Path;

pub use crate::backup_import::{
    import_rdp_catalog, import_snippets_catalog, import_workspace_backup, import_workspace_backup_into,
    import_workspace_backup_selective, WorkspaceBackupImportResult,
};

pub(crate) const BACKUP_FORMAT: &str = "sshbay-workspace-backup";
pub(crate) const SNIPPETS_CATALOG_FORMAT: &str = "sshbay-snippets-catalog";
pub(crate) const RDP_CATALOG_FORMAT: &str = "sshbay-rdp-catalog";

const SECRET_KEYS: &[&str] = &[
    "password", "passphrase", "privatekey", "private_key", "token", "secret",
    "webaccesstoken", "web_access_token", "knownhosts", "known_hosts",
    "sudopassword", "sudo_password",
];

fn default_true() -> bool { true }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSections {
    #[serde(default = "default_true")]
    pub servers: bool,
    #[serde(default = "default_true")]
    pub identities: bool,
    #[serde(default = "default_true")]
    pub rdp_profiles: bool,
    #[serde(default = "default_true")]
    pub snippets: bool,
    #[serde(default = "default_true")]
    pub tunnel_presets: bool,
    #[serde(default = "default_true")]
    pub checks_and_recovery: bool,
    #[serde(default = "default_true")]
    pub commander_hotlist: bool,
    #[serde(default = "default_true")]
    pub ui_and_thresholds: bool,
    #[serde(default = "default_true")]
    pub assets: bool,
}

impl Default for BackupSections {
    fn default() -> Self {
        Self::all()
    }
}

impl BackupSections {
    pub fn all() -> Self {
        Self {
            servers: true,
            identities: true,
            rdp_profiles: true,
            snippets: true,
            tunnel_presets: true,
            checks_and_recovery: true,
            commander_hotlist: true,
            ui_and_thresholds: true,
            assets: true,
        }
    }
}

pub(crate) fn strip_secrets_recursive(val: Value, count: &mut usize) -> Value {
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

pub(crate) fn serialize_rdp_entry(
    r: &RdpProfile,
    id_to_alias: &HashMap<&str, &str>,
    ident_id_to_name: &HashMap<&str, &str>,
) -> Value {
    let bastion_alias = r.bastion_server_id.as_deref().and_then(|sid| id_to_alias.get(sid).copied());
    let identity_name = r.identity_profile_id.as_deref().and_then(|iid| ident_id_to_name.get(iid).copied());
    json!({
        "name": r.name,
        "bastionAlias": bastion_alias,
        "targetHost": r.target_host,
        "targetPort": r.target_port,
        "localPort": r.local_port,
        "useDedicatedLoopback": r.use_dedicated_loopback,
        "dedicatedLoopbackIp": r.dedicated_loopback_ip,
        "username": r.username,
        "domain": r.domain,
        "screenMode": r.screen_mode,
        "width": r.width,
        "height": r.height,
        "resizeMode": r.resize_mode,
        "colorDepth": r.color_depth,
        "scaleFactor": r.scale_factor,
        "authLevel": r.auth_level,
        "restrictedAdmin": r.restricted_admin,
        "adminSession": r.admin_session,
        "clipboard": r.clipboard,
        "audioPlayback": r.audio_playback,
        "microphone": r.microphone,
        "printers": r.printers,
        "smartcards": r.smartcards,
        "keyboardHook": r.keyboard_hook,
        "driveRedirection": r.drive_redirection,
        "experienceProfile": r.experience_profile,
        "autoReconnect": r.auto_reconnect,
        "notes": r.notes,
        "identityProfileName": identity_name,
    })
}

pub fn export_workspace_backup(store: &Store, prefs: &WorkspacePrefs, db_path: &Path) -> AppResult<Value> {
    export_workspace_backup_selective(store, prefs, db_path, &BackupSections::all())
}

pub fn export_workspace_backup_selective(
    store: &Store,
    prefs: &WorkspacePrefs,
    db_path: &Path,
    sections: &BackupSections,
) -> AppResult<Value> {
    let servers = store.list_servers()?;
    let identities = IdentityStore::open(db_path)?.list(None)?;
    let id_to_alias: HashMap<&str, &str> = servers.iter().map(|s| (s.id.as_str(), s.alias.as_str())).collect();
    let ident_id_to_name: HashMap<&str, &str> = identities.iter().map(|i| (i.id.as_str(), i.name.as_str())).collect();

    let mut root = Map::new();
    root.insert("format".into(), json!(BACKUP_FORMAT));
    root.insert("version".into(), json!(2));
    root.insert("exportedAt".into(), json!(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)));

    if sections.ui_and_thresholds {
        let timezone = get_meta_string(db_path, "ui_timezone")?.unwrap_or_else(|| "local".into());
        let locale = get_meta_string(db_path, "ui_locale")?.unwrap_or_else(|| "en".into());
        let theme = get_meta_string(db_path, "ui_theme")?.unwrap_or_else(|| "dark".into());
        let term_font = get_meta_string(db_path, "ui_terminal_font_size")?
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(13);
        let custom_locales: Value = get_meta_string(db_path, "ui_custom_locales")?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({}));
        let prefer_pf = get_meta_string(db_path, "prefer_program_files_openssh")?.as_deref() == Some("true");
        let classic_tab = get_meta_string(db_path, "ui_commander_classic_tab")?.as_deref() == Some("true");
        let layout_width = get_meta_string(db_path, "ui_layout_width")?
            .filter(|w| matches!(w.as_str(), "comfortable" | "wide" | "full"))
            .unwrap_or_else(|| "wide".into());
        let sidebar_mode = get_meta_string(db_path, "ui_sidebar_mode")?
            .filter(|m| matches!(m.as_str(), "pinned" | "collapsed"))
            .unwrap_or_else(|| "pinned".into());
        let thresholds = prefs.get_thresholds()?;
        root.insert("timezone".into(), json!(timezone));
        root.insert("locale".into(), json!(locale));
        root.insert("alertThresholds".into(), serde_json::to_value(thresholds).unwrap_or(Value::Null));
        root.insert(
            "uiPrefs".into(),
            json!({
                "timezone": timezone,
                "locale": locale,
                "theme": theme,
                "terminalFontSize": term_font,
                "customLocales": custom_locales,
                "preferProgramFilesOpenSsh": prefer_pf,
                "commanderClassicTab": classic_tab,
                "layoutWidth": layout_width,
                "sidebarMode": sidebar_mode,
            }),
        );
    }

    if sections.identities {
        let ident_entries: Vec<Value> = identities
            .iter()
            .map(|i| {
                json!({
                    "name": i.name,
                    "kind": i.kind,
                    "username": i.username,
                    "domain": i.domain,
                    "identityFile": i.identity_file,
                    "keyFingerprint": i.key_fingerprint,
                    "authMode": i.auth_mode,
                })
            })
            .collect();
        root.insert("identities".into(), Value::Array(ident_entries));
    }

    if sections.servers || sections.tunnel_presets || sections.checks_and_recovery {
        let tags = prefs.list_tags()?;
        let auth_modes = crate::ssh_auth::load_server_auth_modes(db_path).unwrap_or_default();
        let transfer_protos = crate::ssh_auth::load_server_transfer_protocols(db_path).unwrap_or_default();
        let presets = if sections.tunnel_presets { prefs.list_tunnel_presets(None)? } else { Vec::new() };
        let server_entries: Vec<Value> = servers
            .iter()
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
                let checks_cfg: Value = if sections.checks_and_recovery {
                    store.read_checks_json(&s.id).ok().flatten().and_then(|j| serde_json::from_str(&j).ok()).unwrap_or(Value::Null)
                } else {
                    Value::Null
                };
                let ident_name = s.ssh_options.identity_profile_id.as_deref().and_then(|id| ident_id_to_name.get(id).copied());
                let mut obj = json!({
                    "displayName": s.display_name,
                    "alias": s.alias,
                    "direct": s.direct,
                    "access": s.access,
                    "notes": s.notes,
                    "tag": tags.get(&s.id).cloned().unwrap_or_default(),
                    "authMode": auth_modes.get(&s.id).copied().unwrap_or_default(),
                    "transferProtocol": transfer_protos.get(&s.id).copied().unwrap_or_default(),
                    "sshOptions": {
                        "closeOnExit": s.ssh_options.close_on_exit,
                        "keepaliveInterval": s.ssh_options.keepalive_interval,
                        "defaultRemoteDir": s.ssh_options.default_remote_dir,
                        "macAddress": s.ssh_options.mac_address,
                        "identityProfileName": ident_name,
                    },
                    "tunnelPresets": server_presets,
                });
                if !checks_cfg.is_null() {
                    obj["checksConfig"] = checks_cfg;
                }
                obj
            })
            .collect();
        root.insert("servers".into(), Value::Array(server_entries));
    }

    let rdp_profiles = if sections.rdp_profiles || sections.assets {
        RdpStore::open(db_path)?.list_profiles(None)?
    } else {
        Vec::new()
    };
    if sections.rdp_profiles {
        let entries: Vec<Value> = rdp_profiles
            .iter()
            .map(|r| serialize_rdp_entry(r, &id_to_alias, &ident_id_to_name))
            .collect();
        root.insert("rdpProfiles".into(), Value::Array(entries));
    }

    if sections.assets {
        let rdp_id_to_name: HashMap<&str, &str> =
            rdp_profiles.iter().map(|r| (r.id.as_str(), r.name.as_str())).collect();
        let asset_entries = crate::asset_backup::export_assets_section(db_path, &id_to_alias, &rdp_id_to_name)?;
        root.insert("assets".into(), Value::Array(asset_entries));
    }

    if sections.snippets {
        let snippets: Vec<Value> = prefs
            .list_snippets()?
            .into_iter()
            .filter(|s| !s.builtin)
            .take(MAX_CUSTOM_SNIPPETS)
            .map(|s| json!({ "title": s.title, "category": s.category, "command": s.command }))
            .collect();
        root.insert("snippets".into(), Value::Array(snippets));
        let templates = crate::transfer_templates::load_custom_templates(db_path).unwrap_or_default();
        root.insert("transferTemplates".into(), serde_json::to_value(templates).unwrap_or_else(|_| json!([])));
    }

    if sections.commander_hotlist {
        let hotlist: Value = get_meta_string(db_path, "commander_hotlist")?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!([]));
        root.insert("commanderHotlist".into(), hotlist);
    }

    Ok(Value::Object(root))
}

pub fn export_snippets_catalog(prefs: &WorkspacePrefs) -> AppResult<Value> {
    let snippets: Vec<Value> = prefs
        .list_snippets()?
        .into_iter()
        .filter(|s| !s.builtin)
        .take(MAX_CUSTOM_SNIPPETS)
        .map(|s| json!({ "title": s.title, "category": s.category, "command": s.command }))
        .collect();
    let templates = crate::transfer_templates::load_custom_templates(prefs.db_path()).unwrap_or_default();
    Ok(json!({
        "format": SNIPPETS_CATALOG_FORMAT,
        "version": 1,
        "exportedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        "snippets": snippets,
        "transferTemplates": templates,
    }))
}

pub fn export_rdp_catalog(store: &Store, db_path: &Path) -> AppResult<Value> {
    let servers = store.list_servers()?;
    let identities = IdentityStore::open(db_path)?.list(None)?;
    let id_to_alias: HashMap<&str, &str> = servers.iter().map(|s| (s.id.as_str(), s.alias.as_str())).collect();
    let ident_id_to_name: HashMap<&str, &str> = identities.iter().map(|i| (i.id.as_str(), i.name.as_str())).collect();
    let rdp_profiles = RdpStore::open(db_path)?.list_profiles(None)?;
    let entries: Vec<Value> = rdp_profiles
        .iter()
        .map(|r| serialize_rdp_entry(r, &id_to_alias, &ident_id_to_name))
        .collect();
    Ok(json!({
        "format": RDP_CATALOG_FORMAT,
        "version": 1,
        "exportedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        "rdpProfiles": entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_store::IdentityProfileInput;
    use crate::rdp_store::RdpProfileInput;
    use crate::ssh_discovery::DirectSshConfig;
    use crate::storage_v3::{set_meta_string, set_server_notes, set_server_ssh_options, ServerSshOptions};

    #[test]
    fn backup_v2_roundtrip_update_mode_and_standalone_catalogs() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let prefs = WorkspacePrefs::open(&db).unwrap();
        let ids = IdentityStore::open(&db).unwrap();

        let ssh_id = ids.save(None, IdentityProfileInput {
            name: "OpsKey".into(), kind: "ssh".into(), username: Some("ops".into()),
            domain: None, identity_file: Some("~/.ssh/id_ed25519".into()),
            key_fingerprint: Some("SHA256:aaa".into()), auth_mode: Some("keyFile".into()),
        }).unwrap();
        let rdp_id = ids.save(None, IdentityProfileInput {
            name: "WinAdmin".into(), kind: "rdp".into(), username: Some("Administrator".into()),
            domain: Some("CORP".into()), identity_file: None, key_fingerprint: None,
            auth_mode: Some("restrictedAdmin".into()),
        }).unwrap();

        let s1 = store.add_server_with_direct("Edge API", "edge-api", Some(DirectSshConfig {
            host: "203.0.113.50".into(), user: "ops".into(), port: 2222, identity_file: None, proxy_jump: None,
        })).unwrap();
        set_server_notes(&db, &s1.id, "Primary ingress").unwrap();
        set_server_ssh_options(&db, &s1.id, &ServerSshOptions {
            close_on_exit: "cleanOnly".into(), keepalive_interval: 30,
            default_remote_dir: Some("/srv/app".into()), mac_address: Some("aa-bb-cc-dd-ee-ff".into()),
            identity_profile_id: Some(ssh_id.id.clone()),
        }).unwrap();
        store.save_checks_json(&s1.id, r#"{"revision":1,"endpoints":[],"recovery":[]}"#).unwrap();
        prefs.set_tag(&s1.id, "Production").unwrap();
        prefs.save_tunnel_preset(&s1.id, 1080, "socks5", 0, "SOCKS5", "dynamic").unwrap();
        prefs.save_snippet("Uptime", "Ops", "uptime -p").unwrap();
        set_meta_string(&db, "ui_theme", "light").unwrap();
        set_meta_string(&db, "ui_terminal_font_size", "15").unwrap();
        set_meta_string(&db, "ui_layout_width", "full").unwrap();
        set_meta_string(&db, "ui_sidebar_mode", "collapsed").unwrap();
        set_meta_string(&db, "commander_hotlist", r#"[{"label":"Logs","path":"/var/log"}]"#).unwrap();

        let mut rdp_in = RdpProfileInput {
            name: "Win-AD-01".into(), bastion_server_id: Some(s1.id.clone()),
            target_host: "10.0.1.25".into(), identity_profile_id: Some(rdp_id.id.clone()),
            use_dedicated_loopback: true,
            ..Default::default()
        };
        rdp_in.auth_level = 1;
        rdp_in.drive_redirection = true;
        let orig_rdp = RdpStore::open(&db).unwrap().save_profile(None, rdp_in).unwrap();
        assert!(orig_rdp.dedicated_loopback_ip.is_some());

        let exported = export_workspace_backup(&store, &prefs, &db).unwrap();
        assert_eq!(exported["version"], json!(2));

        let dir2 = tempfile::tempdir().unwrap();
        let db2 = dir2.path().join("control.sqlite3");
        let store2 = Store::open(&db2).unwrap();
        let prefs2 = WorkspacePrefs::open(&db2).unwrap();
        let mut injected = exported.clone();
        injected["token"] = json!("strip-me");
        injected["servers"][0]["password"] = json!("strip-me-2");
        let r = import_workspace_backup(&store2, &prefs2, &db2, injected).unwrap();
        assert_eq!((r.identities_imported, r.servers_imported, r.rdp_profiles_imported, r.snippets_imported, r.checks_imported, r.hotlist_imported, r.stripped_secret_fields), (2, 1, 1, 1, 1, 1, 2));
        let imported_srv = &store2.list_servers().unwrap()[0];
        assert_eq!(imported_srv.ssh_options.close_on_exit, "cleanOnly");
        assert_eq!(imported_srv.ssh_options.mac_address.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert!(imported_srv.ssh_options.identity_profile_id.is_some());
        let imported_rdp = RdpStore::open(&db2).unwrap().list_profiles(None).unwrap();
        assert_eq!(imported_rdp[0].dedicated_loopback_ip, orig_rdp.dedicated_loopback_ip);
        assert_eq!(get_meta_string(&db2, "ui_layout_width").unwrap().as_deref(), Some("full"));
        assert_eq!(get_meta_string(&db2, "ui_sidebar_mode").unwrap().as_deref(), Some("collapsed"));

        let mut mod_exp = exported;
        mod_exp["snippets"][0]["command"] = json!("uptime -s");
        let upd = import_workspace_backup_selective(&store2, &prefs2, &db2, mod_exp, &BackupSections::all(), "update").unwrap();
        assert_eq!((upd.servers_updated, upd.snippets_updated, upd.rdp_profiles_updated), (1, 1, 1));

        let snip_cat = export_snippets_catalog(&prefs).unwrap();
        let rdp_cat = export_rdp_catalog(&store, &db).unwrap();
        assert_eq!(snip_cat["format"], json!(SNIPPETS_CATALOG_FORMAT));
        assert_eq!(rdp_cat["format"], json!(RDP_CATALOG_FORMAT));
    }

    #[test]
    fn backup_exports_and_imports_beyond_64_custom_snippets() {
        let dir1 = tempfile::tempdir().unwrap();
        let db1 = dir1.path().join("control.sqlite3");
        let store1 = Store::open(&db1).unwrap();
        let prefs1 = WorkspacePrefs::open(&db1).unwrap();
        for i in 0..75 {
            prefs1.save_snippet(&format!("Snip {i}"), "Ops", &format!("echo {i}")).unwrap();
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
