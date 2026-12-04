//! WP-1b review remediation: Backup v2 server import must never take guided-action or shell grants
//! from the file, must keep valid SSH options when other fields are malformed, must resolve identity
//! profiles by name only, must fail rather than drop details it could not store, and must tear
//! down sessions whenever it changed anything they use.

use serde_json::{json, Value};
use sshbay_lib::backup::{import_workspace_backup_selective, BackupSections, WorkspaceBackupImportResult};
use sshbay_lib::commands::dispatch_command_with_origin;
use sshbay_lib::extensions::CallerOrigin;
use sshbay_lib::identity_store::{IdentityProfile, IdentityProfileInput, IdentityStore};
use sshbay_lib::rdp_store::RdpStore;
use sshbay_lib::snippets::WorkspacePrefs;
use sshbay_lib::state::AppState;
use sshbay_lib::storage::{ServerAccess, ServerProfile, Store, VerifiedTarget};
use sshbay_lib::storage_v3::{set_server_ssh_options, ServerSshOptions, MAX_SERVER_NOTES_CHARS};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

const FULL: ServerAccess = ServerAccess { view: true, guided_actions: true, interactive_shell: true };

fn identity(ids: &IdentityStore, name: &str, kind: &str) -> IdentityProfile {
    let input = IdentityProfileInput {
        name: name.into(),
        kind: kind.into(),
        username: Some("ops".into()),
        domain: None,
        identity_file: None,
        key_fingerprint: None,
        auth_mode: None,
    };
    ids.save(None, input).unwrap()
}

/// Binds a verified target to the server and grants `access` on it.
fn bind_and_grant(store: &Store, server_id: &str, key: &str, access: ServerAccess) -> ServerProfile {
    let target = VerifiedTarget {
        host_key: format!("SHA256:{key}"),
        machine_id: format!("mid-{key}"),
        account: "ops".into(),
        endpoint: "10.0.0.5:22".into(),
    };
    store.bind_or_check_target(server_id, &target).unwrap();
    let s = store.get_server(server_id).unwrap();
    store.set_access(server_id, s.generation, s.policy_revision, access).unwrap()
}

fn by_alias(store: &Store, alias: &str) -> ServerProfile {
    store.list_servers().unwrap().into_iter().find(|s| s.alias == alias).unwrap()
}

fn backup(servers: Value) -> Value {
    json!({ "format": "sshbay-workspace-backup", "servers": servers })
}

fn import(store: &Store, db: &Path, raw: Value, mode: &str) {
    try_import(store, db, raw, mode).unwrap();
}

fn try_import(store: &Store, db: &Path, raw: Value, mode: &str) -> Result<WorkspaceBackupImportResult, String> {
    let prefs = WorkspacePrefs::open(db).unwrap();
    import_workspace_backup_selective(store, &prefs, db, raw, &BackupSections::all(), mode).map_err(|e| e.code)
}

#[test]
fn backup_import_fails_instead_of_dropping_server_details_it_could_not_store() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();

    let notes = "x".repeat(MAX_SERVER_NOTES_CHARS + 1);
    let raw = backup(json!([{ "displayName": "Web", "alias": "web-1", "notes": notes }]));
    assert_eq!(try_import(&store, &db, raw, "skip").unwrap_err(), "invalidNotes", "rejected notes must fail the import");

    // The tag cannot be stored; the import must say so instead of reporting success without it.
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch("CREATE TRIGGER test_fail_tag BEFORE INSERT ON server_tags BEGIN SELECT RAISE(ABORT, 'test failure'); END;")
        .unwrap();
    drop(conn);
    let raw = backup(json!([{ "displayName": "Db", "alias": "db-1", "tag": "prod" }]));
    assert!(try_import(&store, &db, raw, "skip").is_err(), "a tag that was not stored must fail the import");
}

#[test]
fn backup_import_counts_an_update_it_could_not_apply_as_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    store.add_server_with_direct("Web", "web-1", None).unwrap();

    let raw = backup(json!([{ "displayName": "x".repeat(500), "alias": "web-1" }]));
    let res = try_import(&store, &db, raw, "update").unwrap();
    assert_eq!(res.servers_updated, 0, "the rejected edit did not update the server");
    assert_eq!(res.servers_skipped, 1, "a server the import could not update is reported as skipped");
    assert_eq!(by_alias(&store, "web-1").display_name, "Web");
}

#[test]
fn backup_import_never_takes_guided_or_shell_grants_from_the_file_in_update_mode() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let ids = IdentityStore::open(&db).unwrap();
    let one = identity(&ids, "id-one", "ssh");
    identity(&ids, "id-two", "ssh");

    let web = store.add_server("Web", "web-1").unwrap();
    let opts = ServerSshOptions { identity_profile_id: Some(one.id.clone()), ..Default::default() };
    set_server_ssh_options(&db, &web.id, &opts).unwrap();
    let web = bind_and_grant(&store, &web.id, "w", FULL);
    let db_srv = store.add_server("Db", "db-1").unwrap();
    let db_srv = bind_and_grant(&store, &db_srv.id, "d", FULL);
    let keep = store.add_server("Keep", "keep-1").unwrap();
    let view_only = ServerAccess { view: true, guided_actions: false, interactive_shell: false };
    let keep = bind_and_grant(&store, &keep.id, "k", view_only.clone());
    let granted = store.add_server("Granted", "granted-1").unwrap();
    let granted = bind_and_grant(&store, &granted.id, "g", FULL);

    let full = json!({ "view": true, "guidedActions": true, "interactiveShell": true });
    let none = json!({ "view": true, "guidedActions": false, "interactiveShell": false });
    let raw = backup(json!([
        { "displayName": "Web", "alias": "web-1", "access": full, "sshOptions": { "identityProfileName": "id-two" } },
        { "displayName": "Db", "alias": "db-1", "access": full, "direct": { "host": "10.0.0.9", "user": "ops", "port": 22 } },
        { "displayName": "New", "alias": "new-host", "access": full },
        { "displayName": "Keep", "alias": "keep-1", "access": full },
        { "displayName": "Granted", "alias": "granted-1", "access": none },
    ]));
    import(&store, &db, raw, "update");

    let web_after = store.get_server(&web.id).unwrap();
    assert!(web_after.generation > web.generation, "the identity change is a target change");
    assert_eq!(web_after.access, view_only, "identity change: the import must not re-grant what it revoked");
    let db_after = store.get_server(&db_srv.id).unwrap();
    assert!(db_after.generation > db_srv.generation, "the direct config change is a target change");
    assert_eq!(db_after.access, view_only, "target edit: the import must not re-grant what it revoked");
    assert_eq!(by_alias(&store, "new-host").access, view_only, "a created server starts without guided or shell access");
    let keep_after = store.get_server(&keep.id).unwrap();
    assert_eq!(keep_after.generation, keep.generation);
    assert_eq!(keep_after.access, view_only, "an unchanged target keeps its grants; the file's grants are ignored");
    let granted_after = store.get_server(&granted.id).unwrap();
    assert_eq!(granted_after.generation, granted.generation);
    assert_eq!(granted_after.access, FULL, "the file cannot take grants away either");
}

#[test]
fn backup_import_never_takes_guided_or_shell_grants_from_the_file_in_skip_mode() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let view_only = ServerAccess { view: true, guided_actions: false, interactive_shell: false };
    let keep = store.add_server("Keep", "keep-1").unwrap();
    let keep = bind_and_grant(&store, &keep.id, "k", view_only.clone());
    let granted = store.add_server("Granted", "granted-1").unwrap();
    let granted = bind_and_grant(&store, &granted.id, "g", FULL);

    let full = json!({ "view": true, "guidedActions": true, "interactiveShell": true });
    let none = json!({ "view": true, "guidedActions": false, "interactiveShell": false });
    let raw = backup(json!([
        { "displayName": "Keep", "alias": "keep-1", "access": full },
        { "displayName": "Granted", "alias": "granted-1", "access": none },
        { "displayName": "New", "alias": "new-host", "access": full },
    ]));
    import(&store, &db, raw, "skip");

    assert_eq!(store.get_server(&keep.id).unwrap().access, keep.access, "an existing server keeps its grants");
    assert_eq!(store.get_server(&granted.id).unwrap().access, granted.access);
    assert_eq!(by_alias(&store, "new-host").access, ServerAccess::default(), "a new server gets the default grants");
}

#[test]
fn backup_import_keeps_valid_ssh_options_when_other_fields_are_malformed() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let ids = IdentityStore::open(&db).unwrap();
    let one = identity(&ids, "id-one", "ssh");
    let two = identity(&ids, "id-two", "ssh");

    let web = store.add_server("Web", "web-1").unwrap();
    let opts = ServerSshOptions {
        close_on_exit: "keep".into(),
        keepalive_interval: 30,
        default_remote_dir: Some("/srv/app".into()),
        mac_address: None,
        identity_profile_id: Some(one.id.clone()),
    };
    set_server_ssh_options(&db, &web.id, &opts).unwrap();
    let web = bind_and_grant(&store, &web.id, "w", FULL);

    // A malformed keepalive must not reset the other options to their defaults.
    let raw = backup(json!([{ "displayName": "Web", "alias": "web-1",
        "sshOptions": { "closeOnExit": "cleanOnly", "keepaliveInterval": "abc" } }]));
    import(&store, &db, raw, "update");
    let after = store.get_server(&web.id).unwrap();
    assert_eq!(after.ssh_options.close_on_exit, "cleanOnly", "a valid field is applied");
    assert_eq!(after.ssh_options.keepalive_interval, 30, "a malformed field keeps the current value");
    assert_eq!(after.ssh_options.default_remote_dir.as_deref(), Some("/srv/app"), "an omitted field keeps the current value");
    assert_eq!(after.ssh_options.identity_profile_id.as_deref(), Some(one.id.as_str()));
    assert_eq!((after.generation, after.access), (web.generation, FULL), "no option changed the target");

    // Identity profiles resolve by name only: a raw id from the file is ignored.
    let raw = backup(json!([{ "displayName": "Web", "alias": "web-1", "sshOptions": { "identityProfileId": two.id } }]));
    import(&store, &db, raw, "update");
    let after = store.get_server(&web.id).unwrap();
    assert_eq!(after.ssh_options.identity_profile_id.as_deref(), Some(one.id.as_str()), "raw identityProfileId must be ignored");
    assert_eq!((after.generation, after.access), (web.generation, FULL));
}

#[test]
fn rdp_import_resolves_identity_profiles_by_name_only() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let ids = IdentityStore::open(&db).unwrap();
    let rdp_ident = identity(&ids, "rdp-ops", "rdp");
    let raw = json!({
        "format": "sshbay-workspace-backup",
        "rdpProfiles": [
            { "name": "Desk", "targetHost": "10.0.0.20", "identityProfileId": rdp_ident.id },
            { "name": "Named", "targetHost": "10.0.0.21", "identityProfileName": "rdp-ops" },
        ],
    });
    import(&store, &db, raw, "skip");
    let profiles = RdpStore::open(&db).unwrap().list_profiles(None).unwrap();
    let ident_of = |name: &str| profiles.iter().find(|p| p.name == name).unwrap().identity_profile_id.clone();
    assert_eq!(ident_of("Desk"), None, "raw identityProfileId must be ignored");
    assert_eq!(ident_of("Named").as_deref(), Some(rdp_ident.id.as_str()), "the name still resolves");
}

async fn import_via_ipc(state: &Arc<AppState>, raw: Value, mode: &str) -> Result<Value, String> {
    let args = json!({ "backup": raw, "sections": {}, "conflictMode": mode });
    dispatch_command_with_origin(state.clone(), "import_workspace_backup", args, CallerOrigin::Desktop)
        .await
        .map_err(|e| e.code)
}

#[tokio::test]
async fn backup_import_tears_down_sessions_even_when_a_later_section_fails() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::initialize_in_dir(dir.path().to_path_buf(), dir.path().join("web"), None, Vec::new()).unwrap();
    let web = state.store.add_server("Web", "web-1").unwrap();
    let web = bind_and_grant(&state.store, &web.id, "w", FULL);
    // The assets section fails after the servers section has committed a target change.
    let conn = rusqlite::Connection::open(state.store.db_path()).unwrap();
    conn.execute_batch("CREATE TRIGGER test_fail_asset_insert BEFORE INSERT ON managed_assets BEGIN SELECT RAISE(ABORT, 'test failure'); END;")
        .unwrap();
    drop(conn);

    let before = state.teardown_epoch.load(Ordering::SeqCst);
    let raw = json!({
        "format": "sshbay-workspace-backup",
        "servers": [{ "displayName": "Web", "alias": "web-1", "direct": { "host": "10.0.0.9", "user": "ops", "port": 22 } }],
        "assets": [{ "displayName": "Standalone" }],
    });
    assert!(import_via_ipc(&state, raw, "update").await.is_err(), "the failing assets section fails the import");
    assert!(state.store.get_server(&web.id).unwrap().generation > web.generation, "the servers section committed");
    assert!(state.teardown_epoch.load(Ordering::SeqCst) > before, "a partial import that retargeted a server must tear sessions down");
}

#[tokio::test]
async fn skip_mode_asset_rebinding_tears_down_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::initialize_in_dir(dir.path().to_path_buf(), dir.path().join("web"), None, Vec::new()).unwrap();
    let a = state.store.add_server("A", "node-a").unwrap();
    let b = state.store.add_server("B", "node-b").unwrap();
    let before = state.teardown_epoch.load(Ordering::SeqCst);
    let raw = json!({
        "format": "sshbay-workspace-backup",
        "assets": [{ "displayName": "Pair", "sshTransports": [{ "alias": "node-a" }, { "alias": "node-b" }] }],
    });
    import_via_ipc(&state, raw, "skip").await.unwrap();
    let grouped = state.asset_store.get_asset_for_server(&a.id).unwrap();
    assert_eq!(grouped.id, state.asset_store.get_asset_for_server(&b.id).unwrap().id, "skip mode grouped the placeholders");
    assert!(state.teardown_epoch.load(Ordering::SeqCst) > before, "moving transports between assets must tear sessions down");
}
