//! ADR-008 scenarios 11 to 16 with exact expectations: the SQLite extended result code of every
//! rejected `asset_transports` shape, the exact sibling a primary hands over to, exact
//! `identity_epoch` steps, the platform guard with a positive Linux control, collector fences
//! after Merge and Split, and a Backup v2 downgrade proof whose export really was verified.

use rusqlite::{ffi, params, Connection, ToSql};
use serde_json::{json, Value};
use sshbay_lib::asset_model::{ManagedAsset, ProbedOsMetadata};
use sshbay_lib::asset_query::{check_rdp_launch_allowed, require_linux_server};
use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::backup::{export_workspace_backup, import_workspace_backup_selective, BackupSections};
use sshbay_lib::collector_fence::{
    capture_ssh_collector_fence, record_metric_minute_fenced, save_checks_json_fenced,
    update_transport_capabilities_fenced, verify_collector_fence, CollectorFence,
};
use sshbay_lib::files;
use sshbay_lib::identity_store::{IdentityProfileInput, IdentityStore};
use sshbay_lib::observations::ObservationManager;
use sshbay_lib::rdp_store::{RdpProfileInput, RdpStore};
use sshbay_lib::snippets::WorkspacePrefs;
use sshbay_lib::ssh_discovery::DirectSshConfig;
use sshbay_lib::storage::{ServerAccess, Store, VerifiedTarget};
use sshbay_lib::storage_v3::{set_server_ssh_options_with_change, ServerSshOptions};
use sshbay_lib::storage_v4::open_hardened_connection_v4;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::broadcast;

fn epoch(assets: &AssetStore, asset_id: &str) -> i64 {
    assets.get_asset(asset_id).unwrap().identity_epoch
}

fn asset_of_rdp(assets: &AssetStore, rdp_id: &str) -> ManagedAsset {
    assets
        .list_assets()
        .unwrap()
        .into_iter()
        .find(|a| a.transports.iter().any(|t| t.rdp_profile_id.as_deref() == Some(rdp_id)))
        .expect("every RDP profile belongs to an asset")
}

fn rdp_input(name: &str, host: &str, bastion: Option<&str>) -> RdpProfileInput {
    RdpProfileInput {
        name: name.into(),
        bastion_server_id: bastion.map(str::to_string),
        target_host: host.into(),
        ..Default::default()
    }
}

fn transport_id(conn: &Connection, column: &str, profile_id: &str) -> String {
    conn.query_row(
        &format!("SELECT id FROM asset_transports WHERE {column} = ?1"),
        params![profile_id],
        |r| r.get(0),
    )
    .unwrap()
}

fn set_created_at(conn: &Connection, transport: &str, at: &str) {
    assert_eq!(conn.execute("UPDATE asset_transports SET created_at = ?1 WHERE id = ?2", params![at, transport]).unwrap(), 1);
}

/// The single primary transport of `kind` on `asset_id`.
fn primary(assets: &AssetStore, asset_id: &str, kind: &str) -> String {
    let asset = assets.get_asset(asset_id).unwrap();
    let prims: Vec<&str> =
        asset.transports.iter().filter(|t| t.transport_kind == kind && t.is_primary).map(|t| t.id.as_str()).collect();
    assert_eq!(prims.len(), 1, "{kind} on {asset_id} must have exactly one primary: {prims:?}");
    prims[0].to_string()
}

// ---------------------------------------------------------------------------------------------
// Scenario 11
// ---------------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn insert_transport(
    conn: &Connection,
    id: &str,
    asset: &str,
    kind: &str,
    ssh: Option<&str>,
    rdp: Option<&str>,
    generation: Option<i64>,
    hash: &dyn ToSql,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO asset_transports
         (id, asset_id, transport_kind, ssh_server_id, rdp_profile_id, is_primary, bound_generation,
          bound_target_hash, capabilities_json, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, '{}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        params![id, asset, kind, ssh, rdp, generation, hash],
    )
}

/// The SQLite extended result code of a rejected statement; panics unless it is a constraint violation.
fn constraint_code(res: rusqlite::Result<usize>, label: &str) -> i32 {
    match res {
        Err(rusqlite::Error::SqliteFailure(e, msg)) => {
            assert_eq!(e.code, rusqlite::ErrorCode::ConstraintViolation, "{label}: {msg:?}");
            e.extended_code
        }
        other => panic!("{label}: expected a constraint violation, got {other:?}"),
    }
}

#[test]
fn scenario_11_bound_target_hash_and_transport_shapes_fail_with_exact_constraint_codes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let srv = store.add_server("Shape SSH", "shape-ssh").unwrap();
    let rdp = RdpStore::open(&db).unwrap().save_profile(None, rdp_input("Shape RDP", "10.0.3.1", None)).unwrap();
    let asset = AssetStore::open(&db).unwrap().create_standalone_asset("Shape Host", None, None, None, None, None, None).unwrap();
    let conn = open_hardened_connection_v4(&db).unwrap();
    assert_eq!(conn.query_row("PRAGMA trusted_schema;", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    assert_eq!(conn.query_row("PRAGMA foreign_keys;", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    // Free both profiles so each negative insert can only trip the constraint under test.
    conn.execute("DELETE FROM asset_transports WHERE ssh_server_id = ?1 OR rdp_profile_id = ?2", params![&srv.id, &rdp.id]).unwrap();

    let ok_hash = "0123456789abcdef".repeat(4);
    let (s, r, a) = (srv.id.as_str(), rdp.id.as_str(), asset.id.as_str());
    let check = ffi::SQLITE_CONSTRAINT_CHECK;

    // Three distinct bad bound_target_hash values on an otherwise valid SSH row.
    let non_hex = "g".repeat(64);
    let with_nul = format!("{}\0{}", "a".repeat(31), "a".repeat(32));
    assert_eq!(with_nul.len(), 64, "the NUL value has the right length, so only the NUL rule can reject it");
    let blob: Vec<u8> = ok_hash.as_bytes().to_vec();
    assert_eq!(constraint_code(insert_transport(&conn, "neg-hex", a, "ssh", Some(s), None, Some(1), &non_hex), "non-hex"), check);
    assert_eq!(constraint_code(insert_transport(&conn, "neg-nul", a, "ssh", Some(s), None, Some(1), &with_nul), "NUL"), check);
    assert_eq!(
        constraint_code(insert_transport(&conn, "neg-blob", a, "ssh", Some(s), None, Some(1), &blob), "BLOB"),
        ffi::SQLITE_CONSTRAINT_DATATYPE,
        "a BLOB hash must be refused by the STRICT column type itself"
    );

    // Kind and profile-reference combinations.
    let shapes = [
        ("neg-kind-ftp", "ftp", Some(s), None, Some(1)),
        ("neg-ssh-both", "ssh", Some(s), Some(r), Some(1)),
        ("neg-ssh-rdp-ref", "ssh", None, Some(r), Some(1)),
        ("neg-ssh-no-ref", "ssh", None, None, Some(1)),
        ("neg-rdp-ssh-ref", "rdp", Some(s), None, None),
        ("neg-rdp-both", "rdp", Some(s), Some(r), None),
    ];
    for (id, kind, ssh, rdp_ref, generation) in shapes {
        assert_eq!(constraint_code(insert_transport(&conn, id, a, kind, ssh, rdp_ref, generation, &ok_hash), id), check, "{id}");
    }

    // Valid shapes that point at rows that do not exist fail the foreign keys, not a CHECK.
    let fk = ffi::SQLITE_CONSTRAINT_FOREIGNKEY;
    assert_eq!(constraint_code(insert_transport(&conn, "neg-fk-srv", a, "ssh", Some("ghost-server"), None, Some(1), &ok_hash), "fk srv"), fk);
    assert_eq!(constraint_code(insert_transport(&conn, "neg-fk-rdp", a, "rdp", None, Some("ghost-rdp"), None, &ok_hash), "fk rdp"), fk);
    assert_eq!(constraint_code(insert_transport(&conn, "neg-fk-asset", "ghost-asset", "ssh", Some(s), None, Some(1), &ok_hash), "fk asset"), fk);
    let landed: i64 = conn.query_row("SELECT COUNT(*) FROM asset_transports WHERE id LIKE 'neg-%'", [], |r| r.get(0)).unwrap();
    assert_eq!(landed, 0);

    // Positive controls: the same columns with valid values are accepted and stored as text.
    assert_eq!(insert_transport(&conn, "pos-ssh", a, "ssh", Some(s), None, Some(1), &ok_hash).unwrap(), 1);
    assert_eq!(insert_transport(&conn, "pos-rdp", a, "rdp", None, Some(r), None, &ok_hash).unwrap(), 1);
    let text_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM asset_transports WHERE id IN ('pos-ssh', 'pos-rdp') AND typeof(bound_target_hash) = 'text'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(text_rows, 2);
    // A profile is bound to at most one transport.
    assert_eq!(
        constraint_code(insert_transport(&conn, "neg-dup", a, "ssh", Some(s), None, Some(1), &ok_hash), "dup"),
        ffi::SQLITE_CONSTRAINT_UNIQUE
    );
}

// ---------------------------------------------------------------------------------------------
// Scenario 12
// ---------------------------------------------------------------------------------------------

#[test]
fn scenario_12_exact_promoted_sibling_after_delete_split_link_and_rdp_delete() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let rdp = RdpStore::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();
    let conn = open_hardened_connection_v4(&db).unwrap();

    let srv: Vec<(String, i64)> = (1..=5)
        .map(|i| {
            let p = store.add_server(&format!("Promo SSH {i}"), &format!("promo-ssh-{i}")).unwrap();
            (p.id, p.generation)
        })
        .collect();
    let rdp_ids: Vec<String> =
        (1..=3).map(|i| rdp.save_profile(None, rdp_input(&format!("Promo RDP {i}"), &format!("10.0.2.{i}"), None)).unwrap().id).collect();
    let host = assets.get_asset_for_server(&srv[0].0).unwrap().id;
    let merge_into = |target: &str, source: &str| {
        assets.merge_assets(target, source, false, epoch(&assets, target), None).unwrap();
    };
    for (sid, _) in &srv[1..3] {
        merge_into(&host, &assets.get_asset_for_server(sid).unwrap().id);
    }
    for rid in &rdp_ids {
        merge_into(&host, &asset_of_rdp(&assets, rid).id);
    }
    let ts: Vec<String> = srv.iter().map(|(sid, _)| sid.clone()).collect();
    let (ts1, ts2, ts3) = (transport_id(&conn, "ssh_server_id", &ts[0]), transport_id(&conn, "ssh_server_id", &ts[1]), transport_id(&conn, "ssh_server_id", &ts[2]));
    let tr: Vec<String> = rdp_ids.iter().map(|rid| transport_id(&conn, "rdp_profile_id", rid)).collect();
    assert_eq!(primary(&assets, &host, "ssh"), ts1, "the merge target keeps its own SSH primary");
    assert_eq!(primary(&assets, &host, "rdp"), tr[0], "the first merged RDP primary stays primary");

    // 1. delete_server: the oldest sibling wins, not the next one in insertion order.
    set_created_at(&conn, &ts1, "2026-01-01T00:00:00Z");
    set_created_at(&conn, &ts2, "2026-01-01T00:00:09Z");
    set_created_at(&conn, &ts3, "2026-01-01T00:00:05Z");
    store.delete_server(&srv[0].0, srv[0].1).unwrap();
    assert_eq!(primary(&assets, &host, "ssh"), ts3, "delete_server must promote the oldest remaining sibling");

    // 2. split: with a created_at tie the smaller id wins; the moved transport leads the new asset.
    merge_into(&host, &assets.get_asset_for_server(&srv[3].0).unwrap().id);
    let ts4 = transport_id(&conn, "ssh_server_id", &ts[3]);
    set_created_at(&conn, &ts2, "2026-01-01T00:00:07Z");
    set_created_at(&conn, &ts4, "2026-01-01T00:00:07Z");
    let tie_winner = if ts2 < ts4 { ts2.clone() } else { ts4.clone() };
    let tie_loser = if ts2 < ts4 { ts4.clone() } else { ts2.clone() };
    let (orig, split) = assets.split_asset_transport(&ts3, Some("Promo Split"), epoch(&assets, &host)).unwrap();
    assert_eq!(orig.id, host);
    assert_eq!(primary(&assets, &host, "ssh"), tie_winner, "a created_at tie is broken by the smaller id");
    assert_eq!(split.transports.len(), 1);
    assert_eq!((split.transports[0].id.as_str(), split.transports[0].is_primary), (ts3.as_str(), true));

    // 3. link: moving the primary away promotes the oldest of the two siblings left behind.
    merge_into(&host, &assets.get_asset_for_server(&srv[4].0).unwrap().id);
    let ts5 = transport_id(&conn, "ssh_server_id", &ts[4]);
    set_created_at(&conn, &tie_loser, "2026-01-01T00:00:08Z");
    set_created_at(&conn, &ts5, "2026-01-01T00:00:02Z");
    assets.link_transport_to_asset(&split.id, &tie_winner, epoch(&assets, &split.id)).unwrap();
    assert_eq!(primary(&assets, &host, "ssh"), ts5, "link must promote the oldest remaining sibling");
    assert_eq!(primary(&assets, &split.id, "ssh"), ts3, "the receiving asset keeps its own primary");

    // 4. RdpStore::delete_profile promotes the oldest remaining RDP transport.
    set_created_at(&conn, &tr[0], "2026-01-01T00:00:00Z");
    set_created_at(&conn, &tr[1], "2026-01-01T00:00:06Z");
    set_created_at(&conn, &tr[2], "2026-01-01T00:00:03Z");
    assert!(rdp.delete_profile(&rdp_ids[0]).unwrap());
    assert_eq!(primary(&assets, &host, "rdp"), tr[2], "delete_profile must promote the oldest remaining RDP sibling");
}

// ---------------------------------------------------------------------------------------------
// Scenario 13
// ---------------------------------------------------------------------------------------------

fn ident_input(identity_file: &str) -> IdentityProfileInput {
    IdentityProfileInput {
        name: "Epoch Key".into(),
        kind: "ssh".into(),
        username: Some("ops".into()),
        domain: None,
        identity_file: Some(identity_file.into()),
        key_fingerprint: None,
        auth_mode: Some("keyFile".into()),
    }
}

fn epoch_and_hash(asset: &ManagedAsset) -> (i64, String) {
    assert_eq!(asset.transports.len(), 1);
    (asset.identity_epoch, asset.transports[0].bound_target_hash.clone())
}

fn direct(host: &str) -> Option<DirectSshConfig> {
    Some(DirectSshConfig { host: host.into(), user: "ops".into(), port: 22, identity_file: None, proxy_jump: None })
}

#[test]
fn scenario_13_identity_rdp_and_same_ip_bastion_edits_step_the_epoch_by_exactly_one() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let idents = IdentityStore::open(&db).unwrap();
    let rdp = RdpStore::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();

    // IdentityStore save and delete.
    let ident = idents.save(None, ident_input("~/.ssh/id_epoch_a")).unwrap();
    let node = store.add_server("Ident Epoch Node", "ident-epoch-node").unwrap();
    set_server_ssh_options_with_change(&db, &node.id, &ServerSshOptions { identity_profile_id: Some(ident.id.clone()), ..Default::default() })
        .unwrap();
    let (e0, h0) = epoch_and_hash(&assets.get_asset_for_server(&node.id).unwrap());
    let (_, affected, _) = idents.save_with_affected(Some(&ident.id), ident_input("~/.ssh/id_epoch_b")).unwrap();
    assert_eq!(affected, vec![node.id.clone()]);
    let (e1, h1) = epoch_and_hash(&assets.get_asset_for_server(&node.id).unwrap());
    assert_eq!(e1, e0 + 1, "an identity key change must advance the epoch exactly once");
    assert_ne!(h1, h0);
    let (_, affected_del, _) = idents.delete_with_affected(&ident.id).unwrap();
    assert_eq!(affected_del, vec![node.id.clone()]);
    let (e2, h2) = epoch_and_hash(&assets.get_asset_for_server(&node.id).unwrap());
    assert_eq!(e2, e1 + 1, "deleting the identity must advance the epoch exactly once");
    assert_ne!(h2, h1);

    // RdpStore::save_profile: a target change steps the epoch once, a display-only edit never.
    let direct_rdp = rdp.save_profile(None, rdp_input("Epoch RDP", "10.0.0.60", None)).unwrap();
    let rdp_asset = asset_of_rdp(&assets, &direct_rdp.id).id;
    let (r0, rh0) = epoch_and_hash(&assets.get_asset(&rdp_asset).unwrap());
    let (_, changed) = rdp.save_profile_with_change(Some(&direct_rdp.id), rdp_input("Epoch RDP", "10.0.0.61", None)).unwrap();
    assert!(changed);
    let (r1, rh1) = epoch_and_hash(&assets.get_asset(&rdp_asset).unwrap());
    assert_eq!((r1, rh1 != rh0), (r0 + 1, true));
    let display_only = RdpProfileInput { width: 1920, height: 1080, ..rdp_input("Epoch RDP", "10.0.0.61", None) };
    let (saved, changed) = rdp.save_profile_with_change(Some(&direct_rdp.id), display_only).unwrap();
    assert_eq!((saved.width, saved.height), (1920, 1080), "precondition: the display edit was stored");
    assert!(!changed);
    assert_eq!(epoch_and_hash(&assets.get_asset(&rdp_asset).unwrap()), (r1, rh1), "a display-only edit keeps epoch and hash");

    // Bastion switch on the same target IP.
    let b1 = store.add_server_with_direct("Bastion One", "bastion-one", direct("10.0.0.11")).unwrap();
    let b2 = store.add_server_with_direct("Bastion Two", "bastion-two", direct("10.0.0.12")).unwrap();
    let behind = rdp.save_profile(None, rdp_input("Behind Bastion", "10.0.0.50", Some(&b1.id))).unwrap();
    let behind_asset = asset_of_rdp(&assets, &behind.id).id;
    let (be0, bh0) = epoch_and_hash(&assets.get_asset(&behind_asset).unwrap());
    let (_, changed) = rdp.save_profile_with_change(Some(&behind.id), rdp_input("Behind Bastion", "10.0.0.50", Some(&b2.id))).unwrap();
    assert!(changed, "switching the bastion is a target change even with the same target IP");
    let (be1, bh1) = epoch_and_hash(&assets.get_asset(&behind_asset).unwrap());
    assert_eq!((be1, bh1 != bh0), (be0 + 1, true));
    rdp.save_profile_with_change(Some(&behind.id), rdp_input("Behind Bastion", "10.0.0.50", Some(&b1.id))).unwrap();
    let (be2, bh2) = epoch_and_hash(&assets.get_asset(&behind_asset).unwrap());
    assert_eq!(be2, be1 + 1, "switching back is another identity step");
    assert_eq!(bh2, bh0, "the same bastion at the same generation gives the same hash");
    // Retargeting the bastion itself moves its generation, which the RDP hash includes.
    let b1_now = store.get_server(&b1.id).unwrap();
    store.edit_server_with_direct(&b1.id, b1_now.generation, "Bastion One", "bastion-one", direct("10.0.0.13")).unwrap();
    let (be3, bh3) = epoch_and_hash(&assets.get_asset(&behind_asset).unwrap());
    assert_eq!(be3, be2 + 1, "a bastion retarget must cascade one epoch step to the dependent RDP asset");
    assert_ne!(bh3, bh2);

    // Loose loopback spellings without a bastion cannot launch.
    for (i, host) in ["127.1", "2130706433", "0x7f000001", "0177.0.0.1", "0.0.0.0", "[::]"].into_iter().enumerate() {
        let p = rdp.save_profile(None, rdp_input(&format!("Loose Loopback {i}"), host, None)).unwrap();
        let err = check_rdp_launch_allowed(&db, &p.id).expect_err(host);
        assert_eq!((err.status, err.code.as_str()), (409, "loopbackTargetRequiresEdit"), "{host}");
    }
    // Controls: a routable direct target and a loopback target behind a bastion both launch.
    let routable = rdp.save_profile(None, rdp_input("Routable", "10.0.0.1", None)).unwrap();
    check_rdp_launch_allowed(&db, &routable.id).unwrap();
    let tunneled = rdp.save_profile(None, rdp_input("Tunneled Loopback", "127.0.0.1", Some(&b2.id))).unwrap();
    check_rdp_launch_allowed(&db, &tunneled.id).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Scenario 14
// ---------------------------------------------------------------------------------------------

fn linux_probe() -> ProbedOsMetadata {
    ProbedOsMetadata {
        os_family: "linux".into(),
        os_distro: Some("ubuntu".into()),
        os_version: Some("24.04".into()),
        os_build: None,
        arch: Some("x86_64".into()),
        machine_id: None,
    }
}

fn target(tag: &str) -> VerifiedTarget {
    VerifiedTarget {
        host_key: format!("SHA256:{tag}"),
        machine_id: format!("mid-{tag}"),
        account: "ops".into(),
        endpoint: "10.0.4.1:22".into(),
    }
}

#[tokio::test]
async fn scenario_14_require_linux_server_accepts_linux_and_refuses_macos_and_conflicting() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Arc::new(Store::open(&db).unwrap());
    let assets = AssetStore::open(&db).unwrap();
    let (events, _) = broadcast::channel(16);
    let observations = ObservationManager::new(dir.path().to_path_buf(), store.clone(), events);
    let refused = |server_id: &str| {
        let e = require_linux_server(&db, server_id, "Test").unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (403, "unsupportedPlatform"), "{}", e.message);
        e.message
    };

    let unknown = store.add_server("Unknown OS", "unknown-os").unwrap();
    assert!(refused(&unknown.id).contains("unknown"));

    // Positive controls: a declared Linux asset and a probe-verified Linux asset.
    let declared = store.add_server("Declared Linux", "declared-linux").unwrap();
    let declared_asset = assets.get_asset_for_server(&declared.id).unwrap().id;
    let upd = assets.update_asset_metadata(&declared_asset, None, Some("linux"), Some("ubuntu"), None, None, None, None).unwrap();
    assert_eq!((upd.os_family.as_str(), upd.os_source.as_str()), ("linux", "user_declared"));
    require_linux_server(&db, &declared.id, "Test").unwrap();
    let verified = store.add_server("Verified Linux", "verified-linux").unwrap();
    store.bind_or_check_target_fenced(&verified.id, Some(verified.generation), None, &target("verified"), Some(&linux_probe())).unwrap();
    assert_eq!(assets.get_asset_for_server(&verified.id).unwrap().os_source, "probe_verified");
    require_linux_server(&db, &verified.id, "Test").unwrap();

    // macOS is POSIX but not Linux.
    let mac = store.add_server("Mac Mini", "mac-mini").unwrap();
    let mac_asset = assets.get_asset_for_server(&mac.id).unwrap().id;
    assets.update_asset_metadata(&mac_asset, None, Some("macos"), None, Some("15.2"), None, Some("arm64"), None).unwrap();
    assert!(refused(&mac.id).contains("macos"));

    // A forced merge keeps the Linux family but marks the asset conflicting, which is refused too.
    let win = store.add_server("Win Box", "win-box").unwrap();
    let win_asset = assets.get_asset_for_server(&win.id).unwrap().id;
    assets.update_asset_metadata(&win_asset, None, Some("windows"), None, None, None, None, None).unwrap();
    let merged = assets.merge_assets(&declared_asset, &win_asset, true, epoch(&assets, &declared_asset), None).unwrap();
    assert_eq!((merged.os_family.as_str(), merged.os_source.as_str()), ("linux", "conflicting"));
    assert!(refused(&declared.id).contains("conflicting"));
    assert!(refused(&win.id).contains("conflicting"));

    let missing = require_linux_server(&db, "no-such-server", "Test").unwrap_err();
    assert_eq!((missing.status, missing.code.as_str()), (404, "serverNotFound"));

    // Through a real Linux-only RPC: Linux passes the platform guard and stops at the missing
    // session; macOS and the conflicting asset stop at the guard.
    let cur = store.get_server(&verified.id).unwrap();
    store
        .set_access(&verified.id, cur.generation, cur.policy_revision, ServerAccess { view: true, guided_actions: false, interactive_shell: false })
        .unwrap();
    let data_dir: PathBuf = dir.path().to_path_buf();
    let list = |id: String| {
        let (data_dir, store, observations) = (&data_dir, &store, &observations);
        async move { files::list_remote_dir(data_dir, store, observations, &id, "/etc").await.unwrap_err().code }
    };
    assert_eq!(list(verified.id.clone()).await, "serverNotConnected");
    assert_eq!(list(mac.id.clone()).await, "unsupportedPlatform");
    assert_eq!(list(declared.id.clone()).await, "unsupportedPlatform");
}

// ---------------------------------------------------------------------------------------------
// Scenario 15
// ---------------------------------------------------------------------------------------------

const CHECKS_DOC: &str = r#"{"endpoints":[],"recovery":[]}"#;

/// Every fenced writer and the full-fence bind refuse `fence`, and nothing lands.
fn assert_fence_refused(db: &Path, store: &Store, fence: &CollectorFence, server_id: &str, label: &str) {
    let caps_before: String = open_hardened_connection_v4(db)
        .unwrap()
        .query_row("SELECT capabilities_json FROM asset_transports WHERE ssh_server_id = ?1", params![server_id], |r| r.get(0))
        .unwrap();
    assert!(!verify_collector_fence(db, fence).unwrap(), "{label}: verify");
    assert!(
        !record_metric_minute_fenced(db, fence, server_id, "boot-1", "2026-12-01T00:00:00Z", Some(50.0), None, None, None).unwrap(),
        "{label}: metric"
    );
    assert!(!update_transport_capabilities_fenced(db, fence, server_id, r#"{"late":true}"#).unwrap(), "{label}: capabilities");
    assert!(!save_checks_json_fenced(db, fence, server_id, None, CHECKS_DOC).unwrap(), "{label}: checks");
    let err = store.bind_or_check_target_with_fence(server_id, Some(fence), &target(label), None).unwrap_err();
    assert_eq!(err.code, "staleCollectorFence", "{label}: bind");

    let conn = open_hardened_connection_v4(db).unwrap();
    let metrics: i64 = conn.query_row("SELECT COUNT(*) FROM metric_rollups WHERE server_id = ?1", params![server_id], |r| r.get(0)).unwrap();
    assert_eq!(metrics, 0, "{label}: no late metric row");
    let caps_after: String = conn
        .query_row("SELECT capabilities_json FROM asset_transports WHERE ssh_server_id = ?1", params![server_id], |r| r.get(0))
        .unwrap();
    assert_eq!(caps_after, caps_before, "{label}: no late capability write");
    let target_key: Option<String> =
        conn.query_row("SELECT target_host_key FROM servers WHERE id = ?1", params![server_id], |r| r.get(0)).unwrap();
    assert_eq!(target_key, None, "{label}: no late target binding");
}

/// A freshly captured fence passes every writer (positive control).
fn assert_fresh_fence_accepted(db: &Path, server_id: &str, label: &str) {
    let fence = capture_ssh_collector_fence(db, server_id, 99).unwrap();
    assert!(verify_collector_fence(db, &fence).unwrap(), "{label}: fresh verify");
    assert!(
        record_metric_minute_fenced(db, &fence, server_id, "boot-1", "2026-12-01T00:01:00Z", Some(5.0), None, None, None).unwrap(),
        "{label}: fresh metric"
    );
    assert!(update_transport_capabilities_fenced(db, &fence, server_id, r#"{"fresh":true}"#).unwrap(), "{label}: fresh capabilities");
    assert!(save_checks_json_fenced(db, &fence, server_id, None, CHECKS_DOC).unwrap(), "{label}: fresh checks");
}

#[test]
fn scenario_15_fences_captured_before_merge_or_split_are_refused_by_every_writer() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();

    // Merge: the target asset steps its epoch, the source transport changes asset.
    let keep = store.add_server("Fence Merge Target", "fence-merge-target").unwrap();
    let gone = store.add_server("Fence Merge Source", "fence-merge-source").unwrap();
    let f_keep = capture_ssh_collector_fence(&db, &keep.id, 11).unwrap();
    let f_gone = capture_ssh_collector_fence(&db, &gone.id, 12).unwrap();
    assert!(verify_collector_fence(&db, &f_keep).unwrap() && verify_collector_fence(&db, &f_gone).unwrap(), "precondition");
    let keep_asset = assets.get_asset_for_server(&keep.id).unwrap().id;
    let gone_asset = assets.get_asset_for_server(&gone.id).unwrap().id;
    assets.merge_assets(&keep_asset, &gone_asset, false, epoch(&assets, &keep_asset), None).unwrap();
    assert_eq!(f_keep.asset_id, keep_asset);
    assert_fence_refused(&db, &store, &f_keep, &keep.id, "merge target");
    assert_fence_refused(&db, &store, &f_gone, &gone.id, "merge source");
    assert_fresh_fence_accepted(&db, &keep.id, "merge target");
    assert_fresh_fence_accepted(&db, &gone.id, "merge source");

    // Split: the moved transport changes asset, the one left behind sees an epoch step.
    let stay = store.add_server("Fence Split Stay", "fence-split-stay").unwrap();
    let moved = store.add_server("Fence Split Move", "fence-split-move").unwrap();
    let pair = assets.get_asset_for_server(&stay.id).unwrap().id;
    assets.merge_assets(&pair, &assets.get_asset_for_server(&moved.id).unwrap().id, false, epoch(&assets, &pair), None).unwrap();
    let f_stay = capture_ssh_collector_fence(&db, &stay.id, 21).unwrap();
    let f_moved = capture_ssh_collector_fence(&db, &moved.id, 22).unwrap();
    assert_eq!(f_stay.asset_id, f_moved.asset_id, "precondition: one asset");
    assets.split_asset_transport(&f_moved.transport_id, Some("Fence Split New"), epoch(&assets, &pair)).unwrap();
    assert_fence_refused(&db, &store, &f_stay, &stay.id, "split remaining");
    assert_fence_refused(&db, &store, &f_moved, &moved.id, "split moved");
    assert_fresh_fence_accepted(&db, &stay.id, "split remaining");
    assert_fresh_fence_accepted(&db, &moved.id, "split moved");
}

// ---------------------------------------------------------------------------------------------
// Scenario 16 and M14
// ---------------------------------------------------------------------------------------------

struct Workspace {
    _dir: TempDir,
    db: PathBuf,
    store: Store,
    prefs: WorkspacePrefs,
    rdp: RdpStore,
    assets: AssetStore,
}

fn workspace() -> Workspace {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    Workspace {
        prefs: WorkspacePrefs::open(&db).unwrap(),
        rdp: RdpStore::open(&db).unwrap(),
        assets: AssetStore::open(&db).unwrap(),
        store,
        db,
        _dir: dir,
    }
}

impl Workspace {
    fn import(&self, backup: &Value, sections: &BackupSections, mode: &str) -> sshbay_lib::backup_import::WorkspaceBackupImportResult {
        import_workspace_backup_selective(&self.store, &self.prefs, &self.db, backup.clone(), sections, mode).unwrap()
    }

    fn caps(&self, column: &str, profile_id: &str) -> Value {
        let raw: String = open_hardened_connection_v4(&self.db)
            .unwrap()
            .query_row(&format!("SELECT capabilities_json FROM asset_transports WHERE {column} = ?1"), params![profile_id], |r| r.get(0))
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    fn set_caps(&self, column: &str, profile_id: &str, caps: &str) {
        let n = open_hardened_connection_v4(&self.db)
            .unwrap()
            .execute(&format!("UPDATE asset_transports SET capabilities_json = ?1 WHERE {column} = ?2"), params![caps, profile_id])
            .unwrap();
        assert_eq!(n, 1);
    }

    /// The SSH server `grouped-v` and the RDP profile `Grouped V RDP`, each on its own 1:1 asset.
    fn grouped_profiles(&self) -> (String, String) {
        let s = self.store.add_server("Grouped V Host", "grouped-v").unwrap().id;
        let r = self.rdp.save_profile(None, rdp_input("Grouped V RDP", "10.9.1.1", None)).unwrap().id;
        (s, r)
    }
}

/// Only the assets section, as an extension sync import runs it after inserting profiles itself.
fn assets_only() -> BackupSections {
    BackupSections { servers: false, rdp_profiles: false, snippets: false, ..BackupSections::all() }
}

/// Workspace A: a grouped SSH + RDP asset that is probe-verified at export time (the bind runs
/// after the merge, because a merge itself downgrades `probe_verified`), plus an SSH pair group.
fn export_source_workspace() -> Value {
    let a = workspace();
    let (s, r) = a.grouped_profiles();
    let host = a.assets.get_asset_for_server(&s).unwrap().id;
    a.assets.merge_assets(&host, &asset_of_rdp(&a.assets, &r).id, false, epoch(&a.assets, &host), None).unwrap();
    let gen = a.store.get_server(&s).unwrap().generation;
    a.store.bind_or_check_target_fenced(&s, Some(gen), None, &target("grouped-v"), Some(&linux_probe())).unwrap();
    let verified = a.assets.get_asset(&host).unwrap();
    assert_eq!(verified.os_source, "probe_verified", "precondition: the exported asset really is verified");
    assert!(verified.os_verified_at.is_some());

    let p1 = a.store.add_server("Pair Host", "pair-a").unwrap().id;
    let p2 = a.store.add_server("Pair B", "pair-b").unwrap().id;
    let pair = a.assets.get_asset_for_server(&p1).unwrap().id;
    a.assets.merge_assets(&pair, &a.assets.get_asset_for_server(&p2).unwrap().id, false, epoch(&a.assets, &pair), None).unwrap();

    let exported = export_workspace_backup(&a.store, &a.prefs, &a.db).unwrap();
    let entry = grouped_entry(&exported);
    assert_eq!(entry["osSource"], "probe_verified");
    assert_eq!((entry["osFamily"].as_str(), entry["osDistro"].as_str()), (Some("linux"), Some("ubuntu")));
    assert_eq!(entry["sshTransports"], json!([{ "alias": "grouped-v", "isPrimary": true }]));
    assert_eq!(entry["rdpTransports"], json!([{ "name": "Grouped V RDP", "isPrimary": true }]));
    exported
}

fn grouped_entry(backup: &Value) -> &Value {
    backup["assets"].as_array().unwrap().iter().find(|e| e["displayName"] == "Grouped V Host").expect("grouped entry exported")
}

#[test]
fn scenario_16_m14_import_downgrades_a_verified_export_and_resets_live_capabilities() {
    let exported = export_source_workspace();
    let b = workspace();
    let (s, r) = b.grouped_profiles();
    let fence = capture_ssh_collector_fence(&b.db, &s, 1).unwrap();
    assert!(update_transport_capabilities_fenced(&b.db, &fence, &s, r#"{"guidedHelper":true}"#).unwrap());
    b.set_caps("rdp_profile_id", &r, r#"{"rdpReachable":true}"#);
    assert_ne!(b.caps("ssh_server_id", &s), json!({}), "precondition: live SSH capabilities");
    assert_ne!(b.caps("rdp_profile_id", &r), json!({}), "precondition: live RDP capabilities");
    let (ph_s, ph_r) = (b.assets.get_asset_for_server(&s).unwrap().id, asset_of_rdp(&b.assets, &r).id);

    let res = b.import(&exported, &assets_only(), "skip");
    assert_eq!((res.assets_imported, res.assets_updated, res.transports_moved), (1, 0, 2));
    let grouped = b.assets.get_asset_for_server(&s).unwrap();
    assert_eq!(grouped.id, asset_of_rdp(&b.assets, &r).id, "SSH and RDP regroup into one asset");
    assert_eq!(grouped.display_name, "Grouped V Host");
    assert_eq!((grouped.os_family.as_str(), grouped.os_distro.as_deref()), ("linux", Some("ubuntu")));
    assert_eq!(grouped.os_source, "user_declared", "an exported probe_verified claim is untrusted on import");
    assert_eq!(grouped.os_verified_at, None);
    assert_eq!(grouped.identity_epoch, 1);
    assert_eq!((b.caps("ssh_server_id", &s), b.caps("rdp_profile_id", &r)), (json!({}), json!({})));
    assert!(b.assets.get_asset(&ph_s).is_err() && b.assets.get_asset(&ph_r).is_err(), "emptied placeholders are pruned");
    assert_eq!(b.assets.list_assets().unwrap().len(), 1);

    // Changed metadata: "skip" leaves the existing group alone, "update" applies it.
    let mut changed = exported.clone();
    let entry = changed["assets"].as_array_mut().unwrap().iter_mut().find(|e| e["displayName"] == "Grouped V Host").unwrap();
    entry["osVersion"] = json!("24.10");
    entry["notes"] = json!("updated by import");
    b.set_caps("ssh_server_id", &s, r#"{"guidedHelper":true}"#);
    b.set_caps("rdp_profile_id", &r, r#"{"rdpReachable":true}"#);
    let before = b.assets.get_asset(&grouped.id).unwrap();

    let res = b.import(&changed, &assets_only(), "skip");
    assert_eq!((res.assets_imported, res.assets_updated, res.transports_moved), (0, 0, 0));
    let after_skip = b.assets.get_asset(&grouped.id).unwrap();
    assert_eq!((after_skip.os_version, after_skip.identity_epoch), (before.os_version.clone(), before.identity_epoch));
    assert_eq!(b.caps("ssh_server_id", &s), json!({ "guidedHelper": true }), "skip mode keeps live capabilities");

    let res = b.import(&changed, &assets_only(), "update");
    assert_eq!((res.assets_imported, res.assets_updated, res.transports_moved), (0, 1, 0));
    let after_update = b.assets.get_asset(&grouped.id).unwrap();
    assert_eq!(after_update.os_version.as_deref(), Some("24.10"));
    assert_eq!(after_update.notes.as_deref(), Some("updated by import"));
    assert_eq!(after_update.os_source, "user_declared");
    assert_eq!(after_update.identity_epoch, before.identity_epoch + 1);
    assert_eq!((b.caps("ssh_server_id", &s), b.caps("rdp_profile_id", &r)), (json!({}), json!({})));
}

#[test]
fn scenario_16_update_mode_regroups_curated_profiles_and_keeps_the_curated_assets() {
    let exported = export_source_workspace();
    let c = workspace();
    let (s, r) = c.grouped_profiles();
    let (cs, cr) = (c.assets.get_asset_for_server(&s).unwrap().id, asset_of_rdp(&c.assets, &r).id);
    c.assets.update_asset_metadata(&cs, Some("Curated SSH"), None, None, None, None, None, Some("curated ssh")).unwrap();
    c.assets.update_asset_metadata(&cr, Some("Curated RDP"), None, None, None, None, None, Some("curated rdp")).unwrap();
    c.set_caps("ssh_server_id", &s, r#"{"guidedHelper":true}"#);
    c.set_caps("rdp_profile_id", &r, r#"{"rdpReachable":true}"#);

    let res = c.import(&exported, &assets_only(), "update");
    assert_eq!((res.assets_imported, res.assets_updated, res.transports_moved), (1, 0, 2));
    let grouped = c.assets.get_asset_for_server(&s).unwrap();
    assert_eq!(grouped.id, asset_of_rdp(&c.assets, &r).id);
    assert!(grouped.id != cs && grouped.id != cr, "update mode groups into a new asset");
    assert_eq!(grouped.os_source, "user_declared");
    assert_eq!((c.caps("ssh_server_id", &s), c.caps("rdp_profile_id", &r)), (json!({}), json!({})));
    for (id, notes) in [(&cs, "curated ssh"), (&cr, "curated rdp")] {
        let kept = c.assets.get_asset(id).expect("a curated asset is never pruned");
        assert_eq!((kept.notes.as_deref(), kept.transports.len()), (Some(notes), 0));
    }
}

#[test]
fn scenario_16_skip_mode_never_steals_from_curated_or_grouped_assets() {
    let exported = export_source_workspace();

    // (a) Both profiles sit on curated 1:1 assets.
    let d = workspace();
    let (s, r) = d.grouped_profiles();
    let (cs, cr) = (d.assets.get_asset_for_server(&s).unwrap().id, asset_of_rdp(&d.assets, &r).id);
    d.assets.update_asset_metadata(&cs, None, None, None, None, None, None, Some("curated ssh")).unwrap();
    d.assets.update_asset_metadata(&cr, None, None, None, None, None, None, Some("curated rdp")).unwrap();
    d.set_caps("ssh_server_id", &s, r#"{"guidedHelper":true}"#);
    let epochs = (epoch(&d.assets, &cs), epoch(&d.assets, &cr));
    let res = d.import(&exported, &assets_only(), "skip");
    assert_eq!((res.assets_imported, res.assets_updated, res.transports_moved), (0, 0, 0));
    assert_eq!(d.assets.get_asset_for_server(&s).unwrap().id, cs);
    assert_eq!(asset_of_rdp(&d.assets, &r).id, cr);
    assert_eq!((epoch(&d.assets, &cs), epoch(&d.assets, &cr)), epochs);
    assert_eq!(d.caps("ssh_server_id", &s), json!({ "guidedHelper": true }));

    // (b) The SSH profile sits on another multi-transport group, the RDP profile on a curated asset.
    let e = workspace();
    let (s, r) = e.grouped_profiles();
    let other = e.store.add_server("Other Group", "other-node").unwrap().id;
    let group = e.assets.get_asset_for_server(&other).unwrap().id;
    e.assets.merge_assets(&group, &e.assets.get_asset_for_server(&s).unwrap().id, false, epoch(&e.assets, &group), None).unwrap();
    let curated = asset_of_rdp(&e.assets, &r).id;
    e.assets.update_asset_metadata(&curated, None, None, None, None, None, None, Some("curated rdp")).unwrap();
    e.set_caps("ssh_server_id", &s, r#"{"guidedHelper":true}"#);
    e.set_caps("rdp_profile_id", &r, r#"{"rdpReachable":true}"#);
    let before = (e.assets.get_asset(&group).unwrap(), e.assets.get_asset(&curated).unwrap());
    let res = e.import(&exported, &assets_only(), "skip");
    assert_eq!((res.assets_imported, res.assets_updated, res.transports_moved), (0, 0, 0));
    let after = (e.assets.get_asset(&group).unwrap(), e.assets.get_asset(&curated).unwrap());
    assert_eq!((after.0.display_name.as_str(), after.0.transports.len()), ("Other Group", 2), "the group keeps its name and members");
    assert_eq!(after.1.transports.len(), 1, "the curated RDP asset keeps its profile");
    assert_eq!((after.0.identity_epoch, after.1.identity_epoch), (before.0.identity_epoch, before.1.identity_epoch));
    assert_eq!(e.caps("ssh_server_id", &s), json!({ "guidedHelper": true }));
    assert_eq!(e.caps("rdp_profile_id", &r), json!({ "rdpReachable": true }));
}

#[test]
fn scenario_16_full_import_of_a_group_with_different_host_keys_is_conflicting() {
    let exported = export_source_workspace();
    let w = workspace();
    let pa = w.store.add_server("Pair Host", "pair-a").unwrap();
    let pb = w.store.add_server("Pair B", "pair-b").unwrap();
    w.store.bind_or_check_target_fenced(&pa.id, Some(pa.generation), None, &target("pair-a"), None).unwrap();
    w.store.bind_or_check_target_fenced(&pb.id, Some(pb.generation), None, &target("pair-b"), None).unwrap();
    for id in [&pa.id, &pb.id] {
        let a = w.assets.get_asset_for_server(id).unwrap();
        assert_eq!((a.os_family.as_str(), a.os_source.as_str()), ("unknown", "unverified"), "precondition: fresh placeholder");
    }
    let res = w.import(&exported, &assets_only(), "skip");
    assert_eq!((res.assets_imported, res.transports_moved), (1, 2));
    let grouped = w.assets.get_asset_for_server(&pa.id).unwrap();
    assert_eq!(grouped.id, w.assets.get_asset_for_server(&pb.id).unwrap().id);
    assert_eq!(grouped.os_source, "conflicting", "two different verified host keys in one backup group are a conflict");
    assert_eq!(grouped.os_verified_at, None);
}

#[test]
fn scenario_16_legacy_backup_without_assets_imports_one_to_one() {
    let exported = export_source_workspace();
    let mut legacy = exported.clone();
    assert!(legacy.as_object_mut().unwrap().remove("assets").is_some());
    assert!(legacy["servers"].as_array().is_some_and(|s| s.len() == 3), "precondition: the legacy file still has its servers");

    let f = workspace();
    let res = f.import(&legacy, &BackupSections::all(), "skip");
    assert_eq!((res.assets_imported, res.assets_updated, res.transports_moved), (0, 0, 0));
    assert_eq!(f.store.list_servers().unwrap().len(), 3);
    let all = f.assets.list_assets().unwrap();
    assert_eq!(all.len(), 4, "three servers and one RDP profile, one asset each");
    assert!(all.iter().all(|a| a.transports.len() == 1 && a.os_source == "unverified"));
    let ssh_of = |alias: &str| {
        let id = f.store.list_servers().unwrap().into_iter().find(|s| s.alias == alias).unwrap().id;
        f.assets.get_asset_for_server(&id).unwrap().id
    };
    let rdp_id = f.rdp.list_profiles(None).unwrap().into_iter().find(|p| p.name == "Grouped V RDP").unwrap().id;
    assert_ne!(ssh_of("grouped-v"), asset_of_rdp(&f.assets, &rdp_id).id);
    assert_ne!(ssh_of("pair-a"), ssh_of("pair-b"));

    // Control: the same backup with its assets section restores both groups.
    let g = workspace();
    let res = g.import(&exported, &BackupSections::all(), "skip");
    assert_eq!((res.assets_imported, res.transports_moved), (2, 4));
    assert_eq!(g.assets.list_assets().unwrap().len(), 2);
}
