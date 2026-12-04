//! WP-1b review remediation: loose IPv4 forms of one host hash and group as that host, and
//! asset link and merge keep teardown, identity epochs and notes complete.

use rusqlite::{params, Connection};
use serde_json::json;
use sshbay_lib::asset_model::{compute_rdp_target_hash_on, normalize_target_host, ManagedAsset};
use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::rdp_store::RdpStore;
use sshbay_lib::rdp_types::RdpProfileInput;
use sshbay_lib::ssh_discovery::DirectSshConfig;
use sshbay_lib::storage::{ServerProfile, Store};

fn with_notes(assets: &AssetStore, asset: &ManagedAsset, notes: &str) -> ManagedAsset {
    assets.update_asset_metadata(&asset.id, None, None, None, None, None, None, Some(notes)).unwrap()
}

fn two_servers(db: &std::path::Path) -> (AssetStore, ServerProfile, ServerProfile) {
    let store = Store::open(db).unwrap();
    let s1 = store.add_server("Web 01", "web-01").unwrap();
    let s2 = store.add_server("Web 02", "web-02").unwrap();
    (AssetStore::open(db).unwrap(), s1, s2)
}

#[test]
fn linking_a_transport_away_tears_down_the_ssh_sessions_left_on_the_source_asset() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let (assets, s1, s2) = two_servers(&db);
    let s3 = Store::open(&db).unwrap().add_server("Db 01", "db-01").unwrap();
    let a1 = assets.get_asset_for_server(&s1.id).unwrap();
    let a2 = assets.get_asset_for_server(&s2.id).unwrap();
    let grouped = assets.merge_assets(&a1.id, &a2.id, false, a1.identity_epoch, Some(a2.identity_epoch)).unwrap();
    let a3 = assets.get_asset_for_server(&s3.id).unwrap();
    let moved = grouped.transports.iter().find(|t| t.ssh_server_id.as_deref() == Some(s1.id.as_str())).unwrap();
    let (_, affected) = assets
        .link_transport_to_asset_with_options(&a3.id, &moved.id, false, a3.identity_epoch, Some(grouped.identity_epoch))
        .unwrap();
    let left_behind = assets.get_asset(&grouped.id).unwrap();
    assert!(left_behind.identity_epoch > grouped.identity_epoch, "the source asset changed identity");
    assert!(affected.contains(&s2.id), "the SSH session left on the changed source asset must be torn down: {affected:?}");
    assert!(affected.contains(&s1.id) && affected.contains(&s3.id), "{affected:?}");
}

#[test]
fn an_exhausted_identity_epoch_fails_instead_of_overflowing() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let (assets, s1, s2) = two_servers(&db);
    let a1 = assets.get_asset_for_server(&s1.id).unwrap();
    let a2 = assets.get_asset_for_server(&s2.id).unwrap();
    Connection::open(&db)
        .unwrap()
        .execute("UPDATE managed_assets SET identity_epoch = ?1 WHERE id = ?2", params![i64::MAX, a1.id])
        .unwrap();
    let merge = assets.merge_assets(&a1.id, &a2.id, false, i64::MAX, Some(a2.identity_epoch));
    assert_eq!(merge.expect_err("a merge past the last epoch must fail").status, 500);
    let edit = assets.update_asset_metadata_with_affected(&a1.id, None, Some("linux"), None, None, None, None, None, Some(i64::MAX));
    assert_eq!(edit.expect_err("an OS change past the last epoch must fail").status, 500);
    let link = assets.link_transport_to_asset(&a1.id, &a2.transports[0].id, i64::MAX);
    assert_eq!(link.expect_err("a link past the last epoch must fail").status, 500);
    let unchanged = assets.get_asset(&a1.id).unwrap();
    assert_eq!((unchanged.identity_epoch, unchanged.os_family.as_str(), unchanged.transports.len()), (i64::MAX, "unknown", 1));
    assert!(assets.get_asset(&a2.id).is_ok(), "the failed merge and link must roll back");
}

#[test]
fn merging_keeps_the_notes_of_both_assets() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let (assets, s1, s2) = two_servers(&db);
    let a1 = with_notes(&assets, &assets.get_asset_for_server(&s1.id).unwrap(), "Rack 4");
    let a2 = with_notes(&assets, &assets.get_asset_for_server(&s2.id).unwrap(), "Owner: ops team");
    let merged = assets.merge_assets(&a1.id, &a2.id, false, a1.identity_epoch, Some(a2.identity_epoch)).unwrap();
    assert_eq!(merged.notes.as_deref(), Some("Rack 4\n\nOwner: ops team"));

    let store = Store::open(&db).unwrap();
    let s3 = store.add_server("Mail 01", "mail-01").unwrap();
    let s4 = store.add_server("Mail 02", "mail-02").unwrap();
    let a3 = assets.get_asset_for_server(&s3.id).unwrap();
    let a3 = assets.update_asset_metadata(&a3.id, None, Some("linux"), None, None, None, None, Some("Same note")).unwrap();
    let a4 = assets.get_asset_for_server(&s4.id).unwrap();
    let a4 = assets.update_asset_metadata(&a4.id, None, Some("windows"), None, None, None, None, Some("Same note")).unwrap();
    let forced = assets.merge_assets(&a3.id, &a4.id, true, a3.identity_epoch, Some(a4.identity_epoch)).unwrap();
    assert_eq!(forced.os_source, "conflicting");
    assert_eq!(forced.notes.as_deref(), Some("Same note"), "identical notes are kept once");
}

#[test]
fn merging_notes_too_long_together_fails_without_changes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let (assets, s1, s2) = two_servers(&db);
    let a1 = with_notes(&assets, &assets.get_asset_for_server(&s1.id).unwrap(), &"a".repeat(1500));
    let a2 = with_notes(&assets, &assets.get_asset_for_server(&s2.id).unwrap(), &"b".repeat(600));
    let err = assets
        .merge_assets(&a1.id, &a2.id, false, a1.identity_epoch, Some(a2.identity_epoch))
        .expect_err("notes over the limit together must stop the merge");
    assert_eq!((err.status, err.code.as_str()), (400, "mergedNotesTooLong"));
    assert!(assets.get_asset(&a2.id).is_ok(), "the source asset stays in place");
}

#[test]
fn loose_ipv4_forms_normalize_and_hash_as_one_host() {
    for host in ["10.1", "0x0A000001", "167772161", "012.0.0.1", "::ffff:10.0.0.1", "[::FFFF:10.0.0.1]"] {
        assert_eq!(normalize_target_host(host), "10.0.0.1", "{host} reaches 10.0.0.1");
    }
    assert_eq!(normalize_target_host("::1"), "::1");
    assert_eq!(normalize_target_host("Rdp.Example.COM"), "rdp.example.com");
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let canonical = compute_rdp_target_hash_on(&conn, "10.0.0.1", 3389, None).unwrap();
    assert_eq!(compute_rdp_target_hash_on(&conn, "10.1", 3389, None).unwrap(), canonical);
}

#[test]
fn loose_ipv4_forms_of_one_host_are_suggested_as_duplicates() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let direct = DirectSshConfig {
        host: "10.0.0.1".into(),
        user: "ops".into(),
        port: 22,
        identity_file: None,
        proxy_jump: None,
    };
    Store::open(&db).unwrap().add_server_with_direct("Web", "web", Some(direct)).unwrap();
    let input: RdpProfileInput = serde_json::from_value(json!({ "name": "Web desktop", "targetHost": "10.1" })).unwrap();
    RdpStore::open(&db).unwrap().save_profile(None, input).unwrap();
    let suggestions = AssetStore::open(&db).unwrap().suggest_duplicate_assets().unwrap();
    assert_eq!(suggestions.len(), 1, "both profiles reach 10.0.0.1: {suggestions:?}");
    assert_eq!(suggestions[0].shared_host, "10.0.0.1");
    assert_eq!(suggestions[0].asset_ids.len(), 2);
}
