//! WP-1b review remediation tests: case-only alias edits, atomic server creation, expected identity
//! epoch guards, the fail-closed Web Access command policy, probe metadata handling, and Backup v2
//! identity conflicts.

use serde_json::{json, Value};
use sshbay_lib::asset_backup::import_assets_section;
use sshbay_lib::asset_model::{compute_ssh_target_hash_on, ProbedOsMetadata};
use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::asset_target_bind::apply_probed_os_to_asset_on;
use sshbay_lib::commands::dispatch_command_with_origin;
use sshbay_lib::extensions::{CallerOrigin, ExtFuture, ExtensionContext, ExtensionDescriptor, SshbayExtension, WebAccessPolicy};
use sshbay_lib::identity_store::{IdentityProfileInput, IdentityStore};
use sshbay_lib::server_atomic::edit_server_atomic;
use sshbay_lib::state::AppState;
use sshbay_lib::storage::{ServerAccess, ServerProfile, Store, VerifiedTarget};
use std::sync::Arc;

fn app_state(dir: &std::path::Path, extensions: Vec<Arc<dyn SshbayExtension>>) -> Arc<AppState> {
    AppState::initialize_in_dir(dir.to_path_buf(), dir.join("web"), None, extensions).unwrap()
}

async fn run(state: &Arc<AppState>, origin: CallerOrigin, cmd: &str, args: Value) -> Result<Value, (u16, String)> {
    dispatch_command_with_origin(state.clone(), cmd, args, origin)
        .await
        .map_err(|e| (e.status, e.code))
}

fn assert_refused(res: Result<Value, (u16, String)>, status: u16, code: &str, what: &str) {
    match res {
        Ok(v) => panic!("{what}: expected {status} {code}, got success {v}"),
        Err((s, c)) => assert_eq!((s, c.as_str()), (status, code), "{what}"),
    }
}

/// `base` with every field of `extra` added or replaced.
fn with(base: &Value, extra: Value) -> Value {
    let mut out = base.clone();
    for (k, v) in extra.as_object().unwrap() {
        out[k.as_str()] = v.clone();
    }
    out
}

fn asset_epoch(state: &Arc<AppState>, asset_id: &str) -> i64 {
    state.asset_store.get_asset(asset_id).unwrap().identity_epoch
}

async fn all_assets(state: &Arc<AppState>) -> Value {
    run(state, CallerOrigin::Desktop, "list_assets", json!({})).await.unwrap()
}

fn bound_server_with_access(store: &Store, name: &str, alias: &str, key: &str) -> ServerProfile {
    let s = store.add_server(name, alias).unwrap();
    let target = VerifiedTarget {
        host_key: format!("SHA256:{key}"),
        machine_id: format!("mid-{key}"),
        account: "ops".into(),
        endpoint: "10.0.0.5:22".into(),
    };
    store.bind_or_check_target(&s.id, &target).unwrap();
    let s = store.get_server(&s.id).unwrap();
    store
        .set_access(&s.id, s.generation, s.policy_revision, ServerAccess { view: true, guided_actions: true, interactive_shell: true })
        .unwrap()
}

#[test]
fn case_only_alias_edit_saves_casing_without_bumping_generation_or_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();
    for (label, atomic) in [("store", false), ("atomic", true)] {
        let s = bound_server_with_access(&store, "Prod Web", &format!("prod-web-{label}"), label);
        let epoch_before = assets.get_asset_for_server(&s.id).unwrap().identity_epoch;
        let new_alias = format!("Prod-Web-{label}");
        let (updated, target_changed) = if atomic {
            let (u, changed, _) = edit_server_atomic(&db, &s.id, s.generation, "Prod Web", &new_alias, s.direct.clone(), None, None).unwrap();
            (u, changed)
        } else {
            store.edit_server(&s.id, s.generation, "Prod Web", &new_alias).unwrap()
        };
        assert!(!target_changed, "{label}: a case-only alias change is not a target change");
        assert_eq!(updated.alias, new_alias, "{label}: the new alias casing must be saved");
        assert_eq!(updated.generation, s.generation, "{label}: generation must not change");
        assert_eq!(updated.policy_revision, s.policy_revision, "{label}: policy revision must not change");
        assert!(updated.target.is_some(), "{label}: the verified target binding must stay");
        assert!(updated.access.guided_actions && updated.access.interactive_shell, "{label}: access must stay");
        assert_eq!(assets.get_asset_for_server(&s.id).unwrap().identity_epoch, epoch_before, "{label}: identity epoch must not change");
    }
}

/// Extension that dispatches three commands and states no Web Access decision for any of them.
struct UncategorizedExt;

impl SshbayExtension for UncategorizedExt {
    fn descriptor(&self, _ctx: &ExtensionContext) -> ExtensionDescriptor {
        ExtensionDescriptor { id: "policy-test".into(), name: "Policy Test".into(), version: "0.0.1".into(), capabilities: json!({}) }
    }

    fn dispatch(&self, _ctx: ExtensionContext, cmd: &str, _args: Value) -> Option<ExtFuture> {
        let cmd = cmd.to_string();
        matches!(cmd.as_str(), "ext_uncategorized").then(|| Box::pin(async move { Ok(json!({ "cmd": cmd })) }) as ExtFuture)
    }
}

#[tokio::test]
async fn web_access_fails_closed_for_uncategorized_and_unknown_commands() {
    let dir = tempfile::tempdir().unwrap();
    let state = app_state(dir.path(), vec![Arc::new(UncategorizedExt)]);
    assert!(run(&state, CallerOrigin::Desktop, "ext_uncategorized", json!({})).await.is_ok(), "desktop keeps full reach");
    assert_refused(
        run(&state, CallerOrigin::WebAccess, "ext_uncategorized", json!({})).await,
        403,
        "desktopOnlyCommand",
        "an extension command without an explicit Web Access decision",
    );
    assert_refused(run(&state, CallerOrigin::WebAccess, "no_such_command", json!({})).await, 403, "desktopOnlyCommand", "an unknown command over Web Access");
    assert_refused(run(&state, CallerOrigin::Desktop, "no_such_command", json!({})).await, 404, "unknownCommand", "an unknown command on the desktop");
    assert_refused(run(&state, CallerOrigin::WebAccess, "restore_schema_backup", json!({})).await, 403, "desktopOnlyCommand", "core desktop-only command");
    assert!(run(&state, CallerOrigin::WebAccess, "list_assets", json!({})).await.is_ok(), "core command allowed at d64b4ca stays allowed");
    assert!(run(&state, CallerOrigin::WebAccess, "list_schema_backups", json!({})).await.is_ok(), "backup listing stays web-reachable");
}

/// Extension with explicit Web Access decisions that echoes the caller origin it received.
struct OriginEchoExt;

impl SshbayExtension for OriginEchoExt {
    fn descriptor(&self, _ctx: &ExtensionContext) -> ExtensionDescriptor {
        ExtensionDescriptor { id: "origin-test".into(), name: "Origin Test".into(), version: "0.0.1".into(), capabilities: json!({}) }
    }

    fn web_access_policy(&self, cmd: &str) -> Option<WebAccessPolicy> {
        match cmd {
            "ext_allowed" => Some(WebAccessPolicy::Allowed),
            "ext_desktop" => Some(WebAccessPolicy::DesktopOnly),
            _ => None,
        }
    }

    fn dispatch(&self, ctx: ExtensionContext, cmd: &str, _args: Value) -> Option<ExtFuture> {
        let origin = format!("{:?}", ctx.origin);
        matches!(cmd, "ext_allowed" | "ext_desktop").then(|| Box::pin(async move { Ok(json!({ "origin": origin })) }) as ExtFuture)
    }
}

#[tokio::test]
async fn extensions_receive_the_caller_origin_and_explicit_web_decisions_apply() {
    let dir = tempfile::tempdir().unwrap();
    let state = app_state(dir.path(), vec![Arc::new(OriginEchoExt)]);
    let web = run(&state, CallerOrigin::WebAccess, "ext_allowed", json!({})).await.unwrap();
    assert_eq!(web["origin"], "WebAccess", "extension dispatch must see the Web Access origin");
    let desk = run(&state, CallerOrigin::Desktop, "ext_desktop", json!({})).await.unwrap();
    assert_eq!(desk["origin"], "Desktop");
    assert_refused(run(&state, CallerOrigin::WebAccess, "ext_desktop", json!({})).await, 403, "desktopOnlyCommand", "explicit DesktopOnly extension command");
}

/// A guarded asset mutation refuses a missing epoch (400) and a stale epoch (409, database
/// unchanged), then succeeds with the live epoch. `source` names a second guarded asset, whose
/// epoch (`expectedSourceIdentityEpoch`) is mandatory as well.
async fn assert_epoch_guarded(state: &Arc<AppState>, origin: CallerOrigin, cmd: &str, args: Value, asset_id: &str, source: Option<&str>) -> Value {
    let live = asset_epoch(state, asset_id);
    let before = all_assets(state).await;
    // The source epoch is live in every call below except the ones that test it.
    let base = match source {
        Some(src) => with(&args, json!({ "expectedSourceIdentityEpoch": asset_epoch(state, src) })),
        None => args.clone(),
    };
    assert_refused(run(state, origin, cmd, base.clone()).await, 400, "invalidArguments", &format!("{cmd} without expectedIdentityEpoch"));
    let stale = with(&base, json!({ "expectedIdentityEpoch": live + 1 }));
    assert_refused(run(state, origin, cmd, stale).await, 409, "staleGeneration", &format!("{cmd} with a stale epoch"));
    if let Some(src) = source {
        let no_src = with(&args, json!({ "expectedIdentityEpoch": live }));
        assert_refused(run(state, origin, cmd, no_src).await, 400, "invalidArguments", &format!("{cmd} without expectedSourceIdentityEpoch"));
        let stale_src = with(&args, json!({ "expectedIdentityEpoch": live, "expectedSourceIdentityEpoch": asset_epoch(state, src) + 1 }));
        assert_refused(run(state, origin, cmd, stale_src).await, 409, "staleGeneration", &format!("{cmd} with a stale source epoch"));
    }
    assert_eq!(all_assets(state).await, before, "{cmd}: refused calls must not change the database");
    let ok = with(&base, json!({ "expectedIdentityEpoch": live }));
    run(state, origin, cmd, ok).await.unwrap_or_else(|e| panic!("{cmd} with the live epoch: {e:?}"))
}

async fn epoch_guarded_asset_mutations(origin: CallerOrigin) {
    let dir = tempfile::tempdir().unwrap();
    let state = app_state(dir.path(), Vec::new());
    let assets: Vec<_> = (0..4)
        .map(|n| {
            let s = state.store.add_server(&format!("Host {n}"), &format!("host-{n}")).unwrap();
            state.asset_store.get_asset_for_server(&s.id).unwrap()
        })
        .collect();
    let (a, b, c, d) = (&assets[0], &assets[1], &assets[2], &assets[3]);

    let merge = json!({ "targetAssetId": a.id, "sourceAssetId": b.id });
    assert_epoch_guarded(&state, origin, "merge_assets", merge, &a.id, Some(&b.id)).await;
    assert!(state.asset_store.get_asset(&b.id).is_err(), "merge removes the source asset");

    let link = json!({ "assetId": a.id, "transportId": c.transports[0].id });
    let linked = assert_epoch_guarded(&state, origin, "link_asset_transport", link, &a.id, Some(&c.id)).await;
    assert_eq!(linked["transports"].as_array().unwrap().len(), 3, "link moves the transport onto the target");

    let split = json!({ "transportId": b.transports[0].id });
    assert_epoch_guarded(&state, origin, "split_asset_transport", split, &a.id, None).await;

    let delete = json!({ "assetId": d.id });
    assert_epoch_guarded(&state, origin, "delete_asset", delete, &d.id, None).await;
    assert!(state.asset_store.get_asset(&d.id).is_err(), "delete removes the asset");

    // The epoch stays optional on metadata edits and primary changes, but a stale one is refused.
    let live = asset_epoch(&state, &a.id);
    let before = all_assets(&state).await;
    let rename = json!({ "assetId": a.id, "displayName": "Renamed", "expectedIdentityEpoch": live + 1 });
    assert_refused(run(&state, origin, "update_asset_metadata", rename).await, 409, "staleGeneration", "stale metadata edit");
    let secondary = state.asset_store.get_asset(&a.id).unwrap().transports.into_iter().find(|t| !t.is_primary).unwrap();
    let primary = json!({ "assetId": a.id, "transportId": secondary.id, "expectedIdentityEpoch": live + 1 });
    assert_refused(run(&state, origin, "set_primary_asset_transport", primary).await, 409, "staleGeneration", "stale primary change");
    assert_eq!(all_assets(&state).await, before, "refused optional-epoch calls must not change the database");
    run(&state, origin, "update_asset_metadata", json!({ "assetId": a.id, "displayName": "Renamed" })).await.unwrap();
    let primary_ok = json!({ "assetId": a.id, "transportId": secondary.id, "expectedIdentityEpoch": live });
    run(&state, origin, "set_primary_asset_transport", primary_ok).await.unwrap();
}

#[tokio::test]
async fn desktop_asset_mutations_require_the_live_identity_epoch() {
    epoch_guarded_asset_mutations(CallerOrigin::Desktop).await;
}

#[tokio::test]
async fn web_access_asset_mutations_require_the_live_identity_epoch() {
    epoch_guarded_asset_mutations(CallerOrigin::WebAccess).await;
}

fn record_probe(db: &std::path::Path, asset_id: &str, family: &str, distro: Option<&str>, arch: Option<&str>) {
    let conn = rusqlite::Connection::open(db).unwrap();
    let probed = ProbedOsMetadata {
        os_family: family.into(),
        os_distro: distro.map(Into::into),
        os_version: None,
        os_build: None,
        arch: arch.map(Into::into),
        machine_id: None,
    };
    apply_probed_os_to_asset_on(&conn, asset_id, &probed, "2026-12-04T10:00:00+00:00").unwrap();
}

#[test]
fn a_probe_replaces_os_details_it_did_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();
    let s = store.add_server("Imported", "imported-host").unwrap();
    let asset_id = assets.get_asset_for_server(&s.id).unwrap().id;
    assets.update_asset_metadata(&asset_id, None, Some("linux"), Some("fake-distro"), Some("99"), None, Some("arm64"), None).unwrap();
    assert_eq!(assets.get_asset(&asset_id).unwrap().os_source, "user_declared");

    record_probe(&db, &asset_id, "linux", None, None);
    let a = assets.get_asset(&asset_id).unwrap();
    assert_eq!(a.os_source, "probe_verified");
    assert_eq!((a.os_distro, a.os_version, a.arch), (None, None, None), "a verified record carries only probed values");
}

#[test]
fn editing_os_details_of_a_probe_verified_asset_drops_the_verification() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();
    let s = store.add_server("Verified", "verified-host").unwrap();
    let asset_id = assets.get_asset_for_server(&s.id).unwrap().id;

    record_probe(&db, &asset_id, "linux", Some("ubuntu"), Some("x86_64"));
    assets
        .update_asset_metadata(&asset_id, Some("Renamed"), Some("linux"), Some("ubuntu"), None, None, Some("x86_64"), Some("rack 4"))
        .unwrap();
    let kept = assets.get_asset(&asset_id).unwrap();
    assert_eq!(kept.os_source, "probe_verified", "name, notes, and unchanged OS values keep the verification");
    assert!(kept.os_verified_at.is_some());

    let edits: [(&str, [Option<&str>; 4]); 4] = [
        ("distro", [Some("debian"), None, None, None]),
        ("version", [None, Some("13"), None, None]),
        ("build", [None, None, Some("b2"), None]),
        ("arch", [None, None, None, Some("arm64")]),
    ];
    for (field, [distro, version, build, arch]) in edits {
        record_probe(&db, &asset_id, "linux", Some("ubuntu"), Some("x86_64"));
        assert_eq!(assets.get_asset(&asset_id).unwrap().os_source, "probe_verified");
        assets.update_asset_metadata(&asset_id, None, None, distro, version, build, arch, None).unwrap();
        let edited = assets.get_asset(&asset_id).unwrap();
        assert_eq!(edited.os_source, "user_declared", "editing the {field} must drop the probe verification");
        assert!(edited.os_verified_at.is_none(), "{field}: os_verified_at must be cleared");
    }
}

#[test]
fn backup_groups_with_different_verified_ssh_identities_import_as_conflicting() {
    for update_existing in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let assets = AssetStore::open(&db).unwrap();
        let a = bound_server_with_access(&store, "Node A", "node-a", "a");
        let b = bound_server_with_access(&store, "Node B", "node-b", "b");
        let section = json!([{
            "displayName": "One Machine",
            "osFamily": "linux",
            "osSource": "probe_verified",
            "osDistro": "ubuntu",
            "sshTransports": [{ "alias": "node-a", "isPrimary": true }, { "alias": "node-b", "isPrimary": false }],
            "rdpTransports": [],
        }]);
        import_assets_section(&db, section.as_array().unwrap(), update_existing).unwrap();
        let grouped = assets.get_asset_for_server(&a.id).unwrap();
        assert_eq!(grouped.id, assets.get_asset_for_server(&b.id).unwrap().id, "update={update_existing}: the backup groups both");
        assert_eq!(grouped.os_source, "conflicting", "update={update_existing}: different verified identities are a conflict");
        assert!(grouped.os_verified_at.is_none(), "update={update_existing}");
        assert_eq!(grouped.os_distro, None, "update={update_existing}: a conflicting group carries no OS details");
    }
}

#[test]
fn backup_import_never_folds_a_different_verified_identity_into_an_asset_silently() {
    for update_existing in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let store = Store::open(&db).unwrap();
        let assets = AssetStore::open(&db).unwrap();
        let g1 = bound_server_with_access(&store, "G1", "g-one", "g");
        let g2 = bound_server_with_access(&store, "G2", "g-two", "g");
        let x = bound_server_with_access(&store, "X", "x-host", "x");
        let (ga, gb) = (assets.get_asset_for_server(&g1.id).unwrap(), assets.get_asset_for_server(&g2.id).unwrap());
        let group = assets.merge_assets(&ga.id, &gb.id, false, ga.identity_epoch, Some(gb.identity_epoch)).unwrap();
        record_probe(&db, &group.id, "linux", Some("ubuntu"), None);
        let x_asset = assets.get_asset_for_server(&x.id).unwrap().id;
        let section = json!([{
            "displayName": group.display_name,
            "osFamily": "linux",
            "sshTransports": [{ "alias": "g-one" }, { "alias": "g-two" }, { "alias": "x-host" }],
        }]);
        import_assets_section(&db, section.as_array().unwrap(), update_existing).unwrap();
        let after = assets.get_asset(&group.id).unwrap();
        if update_existing {
            assert_eq!(assets.get_asset_for_server(&x.id).unwrap().id, group.id, "update mode applies the backup grouping");
            assert_eq!(after.os_source, "conflicting", "the joined group reports different verified identities");
            assert!(after.os_verified_at.is_none());
        } else {
            assert_eq!(assets.get_asset_for_server(&x.id).unwrap().id, x_asset, "skip mode keeps the other machine apart");
            assert_eq!(after.transports.len(), 2);
            assert_eq!(after.os_source, "probe_verified", "skip mode leaves the existing asset as it was");
        }
    }
}

#[tokio::test]
async fn add_server_with_a_rejected_field_leaves_no_server_or_asset_behind() {
    let dir = tempfile::tempdir().unwrap();
    let state = app_state(dir.path(), vec![]);
    let base = json!({ "displayName": "Web 01", "alias": "web-01" });
    let cases = [
        (json!({ "notes": "x".repeat(2001) }), "invalidNotes"),
        (json!({ "sshOptions": { "keepaliveInterval": 3 } }), "invalidSshOptions"),
        (json!({ "sshOptions": { "identityProfileId": "no-such-identity" } }), "invalidIdentityProfile"),
    ];
    for (extra, code) in cases {
        assert_refused(run(&state, CallerOrigin::Desktop, "add_server", with(&base, extra)).await, 400, code, code);
        assert!(state.store.list_servers().unwrap().is_empty(), "{code}: no half-created server");
        assert!(state.asset_store.list_assets().unwrap().is_empty(), "{code}: no orphan asset");
    }
}

#[tokio::test]
async fn add_server_with_notes_and_an_identity_starts_at_the_first_generation() {
    let dir = tempfile::tempdir().unwrap();
    let state = app_state(dir.path(), vec![]);
    let identity = IdentityStore::open(state.store.db_path())
        .unwrap()
        .save(None, IdentityProfileInput {
            name: "Deploy key".into(),
            kind: "ssh".into(),
            username: Some("deploy".into()),
            domain: None,
            identity_file: Some("~/.ssh/id_deploy".into()),
            key_fingerprint: None,
            auth_mode: None,
        })
        .unwrap();
    let args = json!({ "displayName": "Web 01", "alias": "web-01", "notes": "Rack 4", "sshOptions": { "identityProfileId": identity.id } });
    let created = run(&state, CallerOrigin::Desktop, "add_server", args).await.unwrap();
    let server = state.store.get_server(created["id"].as_str().unwrap()).unwrap();
    assert_eq!((server.generation, server.policy_revision), (1, 1), "creation is one change");
    assert_eq!(server.notes.as_deref(), Some("Rack 4"));
    assert_eq!(server.ssh_options.identity_profile_id.as_deref(), Some(identity.id.as_str()));
    let asset = state.asset_store.get_asset_for_server(&server.id).unwrap();
    assert_eq!(asset.identity_epoch, 1, "a new asset starts at the first identity epoch");
    assert_eq!(asset.notes.as_deref(), Some("Rack 4"), "the new asset carries the server notes");
    let conn = rusqlite::Connection::open(state.store.db_path()).unwrap();
    assert_eq!(asset.transports[0].bound_target_hash, compute_ssh_target_hash_on(&conn, &server).unwrap());
    assert_eq!(asset.transports[0].bound_generation, Some(1));
}

#[tokio::test]
async fn import_servers_skips_an_item_whose_notes_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let state = app_state(dir.path(), vec![]);
    let items = json!({ "items": [
        { "displayName": "Good", "alias": "good", "notes": "Rack 1" },
        { "displayName": "Bad", "alias": "bad", "notes": "x".repeat(2001) },
    ] });
    let out = run(&state, CallerOrigin::Desktop, "import_servers", items).await.unwrap();
    assert_eq!(out["imported"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!(out["skipped"][0]["alias"], "bad", "{out}");
    let servers = state.store.list_servers().unwrap();
    assert_eq!(servers.len(), 1, "the rejected item is not created without its notes");
    assert_eq!(state.asset_store.get_asset_for_server(&servers[0].id).unwrap().notes.as_deref(), Some("Rack 1"));
}
