//! WP-1b review remediation: a session never falls back to the default SSH key or account when
//! the identity profile its server names cannot be read.

use rusqlite::{params, Connection};
use sshbay_lib::identity_store::{IdentityProfileInput, IdentityStore};
use sshbay_lib::ssh::resolve_profile_with_identity;
use sshbay_lib::storage::{ServerProfile, Store};
use sshbay_lib::storage_v3::{set_server_ssh_options, ServerSshOptions};
use std::path::Path;

fn server_with_identity(db: &Path) -> (ServerProfile, String) {
    let server = Store::open(db).unwrap().add_server("Web 01", "web-01").unwrap();
    let input = IdentityProfileInput {
        name: "Deploy key".into(),
        kind: "ssh".into(),
        username: Some("deploy".into()),
        domain: None,
        identity_file: Some("~/.ssh/id_deploy".into()),
        key_fingerprint: None,
        auth_mode: None,
    };
    let identity = IdentityStore::open(db).unwrap().save(None, input).unwrap();
    let opts = ServerSshOptions { identity_profile_id: Some(identity.id.clone()), ..ServerSshOptions::default() };
    (set_server_ssh_options(db, &server.id, &opts).unwrap(), identity.id)
}

#[tokio::test]
async fn an_identity_turned_into_an_rdp_identity_before_the_upgrade_blocks_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let (profile, identity_id) = server_with_identity(&db);
    // v0.1.3 saved a kind change without clearing the server reference, and migration keeps it.
    Connection::open(&db).unwrap().execute("UPDATE identity_profiles SET kind = 'rdp' WHERE id = ?1", params![identity_id]).unwrap();
    let err = resolve_profile_with_identity(&profile, &db).await.expect_err("the session must not fall back to the default key");
    assert_eq!(err.code, "invalidIdentityProfile");
}

#[tokio::test]
async fn an_identity_deleted_while_the_session_starts_blocks_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let (profile, identity_id) = server_with_identity(&db);
    Connection::open(&db).unwrap().execute("DELETE FROM identity_profiles WHERE id = ?1", params![identity_id]).unwrap();
    let err = resolve_profile_with_identity(&profile, &db).await.expect_err("the session must not fall back to the default key");
    assert_eq!(err.code, "invalidIdentityProfile");
}

#[tokio::test]
async fn an_unreadable_identity_store_blocks_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let (profile, _) = server_with_identity(&db);
    let missing = dir.path().join("moved.sqlite3");
    resolve_profile_with_identity(&profile, &missing).await.expect_err("a failed identity read must not fall back to the default key");
}
