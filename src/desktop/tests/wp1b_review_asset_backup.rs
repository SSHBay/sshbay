//! WP-1b review remediation: the Backup v2 assets section must match standalone assets
//! unambiguously, skip ambiguous RDP names, keep repeated skip imports stable, never prune curated
//! assets, keep current metadata for omitted or invalid fields, and never truncate an export or
//! an import.

use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sshbay_lib::asset_backup::{export_assets_section, import_assets_section, MAX_BACKUP_ASSETS};
use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::backup::{import_workspace_backup_selective, BackupSections};
use sshbay_lib::rdp_store::RdpStore;
use sshbay_lib::rdp_types::RdpProfileInput;
use sshbay_lib::snippets::WorkspacePrefs;
use sshbay_lib::storage::Store;
use std::collections::HashMap;
use std::path::Path;

fn import(db: &Path, assets: Value, update_existing: bool) {
    import_assets_section(db, assets.as_array().unwrap(), update_existing).unwrap();
}

fn asset_of_rdp(db: &Path, profile_id: &str) -> String {
    let conn = Connection::open(db).unwrap();
    conn.query_row("SELECT asset_id FROM asset_transports WHERE rdp_profile_id = ?1", params![profile_id], |r| r.get(0))
        .unwrap()
}

fn set_notes(db: &Path, asset_id: &str, notes: &str) {
    let conn = Connection::open(db).unwrap();
    conn.execute("UPDATE managed_assets SET notes = ?1 WHERE id = ?2", params![notes, asset_id]).unwrap();
}

fn rdp_profile(db: &Path, name: &str, host: &str) -> String {
    let input: RdpProfileInput = serde_json::from_value(json!({ "name": name, "targetHost": host })).unwrap();
    RdpStore::open(db).unwrap().save_profile(None, input).unwrap().id
}

#[test]
fn update_mode_matches_standalone_assets_by_name_only_when_unambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();
    let web = store.add_server("Web", "web-1").unwrap();
    let web_asset = assets.get_asset_for_server(&web.id).unwrap();
    Connection::open(&db).unwrap().execute("UPDATE managed_assets SET display_name = 'Rack' WHERE id = ?1", params![&web_asset.id]).unwrap();
    let spare_a = assets.create_standalone_asset("Spare", None, None, None, None, None, Some("first")).unwrap();
    let spare_b = assets.create_standalone_asset("spare", None, None, None, None, None, Some("second")).unwrap();

    import(&db, json!([
        { "displayName": "Rack", "osFamily": "windows", "notes": "from backup", "sshTransports": [], "rdpTransports": [] },
        { "displayName": "Spare", "osFamily": "linux", "notes": "from backup", "sshTransports": [], "rdpTransports": [] },
    ]), true);

    let web_after = assets.get_asset(&web_asset.id).unwrap();
    assert_eq!((web_after.os_family.as_str(), web_after.notes.as_deref()), (web_asset.os_family.as_str(), None), "an asset with transports is never a standalone match");
    let all = assets.list_assets().unwrap();
    assert!(all.iter().any(|a| a.display_name == "Rack" && a.id != web_asset.id && a.os_family == "windows"), "the standalone entry is created");
    for spare in [&spare_a, &spare_b] {
        let after = assets.get_asset(&spare.id).unwrap();
        assert_eq!((after.os_family.as_str(), after.notes), ("unknown", spare.notes.clone()), "an ambiguous name updates nothing");
    }
}

#[test]
fn assets_import_skips_rdp_names_shared_by_several_profiles() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();
    let web = store.add_server("Web", "web-1").unwrap();
    let desk_a = rdp_profile(&db, "Desk", "10.0.0.20");
    let desk_b = rdp_profile(&db, "DESK", "10.0.0.21");
    let (before_a, before_b) = (asset_of_rdp(&db, &desk_a), asset_of_rdp(&db, &desk_b));

    import(&db, json!([{ "displayName": "Group", "sshTransports": [{ "alias": "web-1" }], "rdpTransports": [{ "name": "desk" }] }]), true);

    let web_asset = assets.get_asset_for_server(&web.id).unwrap().id;
    assert_eq!((asset_of_rdp(&db, &desk_a), asset_of_rdp(&db, &desk_b)), (before_a, before_b), "an ambiguous RDP name binds nothing");
    assert_ne!(asset_of_rdp(&db, &desk_a), web_asset);
}

#[test]
fn repeated_skip_imports_keep_the_asset_ids() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();
    let a = store.add_server("A", "node-a").unwrap();
    let b = store.add_server("B", "node-b").unwrap();
    let curated = assets.get_asset_for_server(&b.id).unwrap().id;
    set_notes(&db, &curated, "curated by hand");
    let section = json!([{ "displayName": "Pair", "sshTransports": [{ "alias": "node-a" }, { "alias": "node-b" }] }]);

    import(&db, section.clone(), false);
    let first = assets.get_asset_for_server(&a.id).unwrap().id;
    import(&db, section, false);
    assert_eq!(assets.get_asset_for_server(&a.id).unwrap().id, first, "a repeated skip import must not replace the asset");
    assert_eq!(assets.get_asset_for_server(&b.id).unwrap().id, curated, "skip mode never takes a curated transport");
}

#[test]
fn assets_import_never_prunes_a_curated_asset() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();
    let a = store.add_server("A", "node-a").unwrap();
    let b = store.add_server("B", "node-b").unwrap();
    let curated = assets.get_asset_for_server(&a.id).unwrap().id;
    set_notes(&db, &curated, "keep me");
    let placeholder = assets.get_asset_for_server(&b.id).unwrap().id;

    import(&db, json!([{ "displayName": "Pair", "sshTransports": [{ "alias": "node-a" }, { "alias": "node-b" }] }]), true);

    let kept = assets.get_asset(&curated).expect("the curated asset survives without transports");
    assert_eq!((kept.notes.as_deref(), kept.transports.len()), (Some("keep me"), 0));
    assert!(assets.get_asset(&placeholder).is_err(), "an emptied fresh placeholder is still pruned");
}

#[test]
fn update_mode_keeps_current_metadata_for_omitted_or_invalid_fields() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let assets = AssetStore::open(&db).unwrap();
    let boxed = assets.create_standalone_asset("Box", Some("linux"), Some("ubuntu"), Some("24.04"), None, Some("x86_64"), Some("n")).unwrap();

    import(&db, json!([{ "displayName": "Box", "osFamily": "plan9", "osDistro": "bad\u{7}distro", "arch": "sparc" }]), true);
    let after = assets.get_asset(&boxed.id).unwrap();
    assert_eq!(after.os_family, "linux", "an invalid family keeps the current one");
    assert_eq!(after.os_distro.as_deref(), Some("ubuntu"), "an invalid field keeps the current value");
    assert_eq!(after.os_version.as_deref(), Some("24.04"), "an omitted field keeps the current value");
    assert_eq!(after.arch.as_deref(), Some("x86_64"));
    assert_eq!(after.notes.as_deref(), Some("n"));

    import(&db, json!([{ "displayName": "Box", "osFamily": "linux", "osDistro": null, "notes": null }]), true);
    let after = assets.get_asset(&boxed.id).unwrap();
    assert_eq!((after.os_distro, after.notes), (None, None), "an explicit null clears the field");
    assert_eq!(after.os_version.as_deref(), Some("24.04"));
}

#[test]
fn asset_export_never_truncates_silently() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    AssetStore::open(&db).unwrap();
    let insert = |from: usize, to: usize| {
        let mut conn = Connection::open(&db).unwrap();
        let tx = conn.transaction().unwrap();
        for i in from..to {
            tx.execute(
                "INSERT INTO managed_assets (id, display_name, os_family, os_source, identity_epoch, created_at, updated_at)
                 VALUES (?1, ?2, 'unknown', 'unverified', 1, '2026-12-04T00:00:00Z', '2026-12-04T00:00:00Z')",
                params![format!("00000000-0000-4000-8000-{i:012}"), format!("Asset {i}")],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    };
    let (aliases, names) = (HashMap::new(), HashMap::new());

    insert(0, 1025);
    assert_eq!(export_assets_section(&db, &aliases, &names).unwrap().len(), 1025, "1025 assets export in full");
    insert(1025, 4097);
    let err = export_assets_section(&db, &aliases, &names).expect_err("an export past the limit fails");
    assert_eq!(err.code, "backupAssetLimitExceeded");
}

#[test]
fn asset_import_refuses_a_file_past_the_limit_instead_of_truncating_it() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let entries: Vec<Value> = (0..=MAX_BACKUP_ASSETS).map(|i| json!({ "displayName": format!("Asset {i}") })).collect();

    let err = import_assets_section(&db, &entries, false).expect_err("an import past the limit fails");
    assert_eq!(err.code, "backupAssetLimitExceeded");
    let raw = json!({
        "format": "sshbay-workspace-backup",
        "servers": [{ "displayName": "Web", "alias": "web-1" }],
        "assets": entries,
    });
    let prefs = WorkspacePrefs::open(&db).unwrap();
    let err = import_workspace_backup_selective(&store, &prefs, &db, raw, &BackupSections::all(), "skip")
        .expect_err("a backup past the limit fails");
    assert_eq!(err.code, "backupAssetLimitExceeded");
    assert!(store.list_servers().unwrap().is_empty(), "the file is refused before any section writes");
    assert!(AssetStore::open(&db).unwrap().list_assets().unwrap().is_empty());
}
