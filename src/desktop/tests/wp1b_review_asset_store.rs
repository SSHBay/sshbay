//! WP-1b review remediation: loose IPv4 forms of one host hash and group as that host.

use serde_json::json;
use sshbay_lib::asset_model::{compute_rdp_target_hash_on, normalize_target_host};
use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::rdp_store::RdpStore;
use sshbay_lib::rdp_types::RdpProfileInput;
use sshbay_lib::ssh_discovery::DirectSshConfig;
use sshbay_lib::storage::Store;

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
