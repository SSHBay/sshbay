//! WP-1b review remediation tests for late collector writes: guided-change operation records
//! and the SSH generation every fenced write is stored under.

use sshbay_lib::collector_fence::{
    capture_ssh_collector_fence, record_metric_minute_fenced, save_checks_json_fenced, save_operation_fenced,
};
use sshbay_lib::storage::Store;

fn payload(status: &str) -> String {
    format!(r#"{{"id":"op-1","status":"{status}"}}"#)
}

fn stored_payloads(store: &Store, server_id: &str) -> Vec<String> {
    store.list_operations(server_id).unwrap()
}

#[test]
fn an_operation_status_is_recorded_only_under_the_fence_it_ran_against() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let srv = store.add_server("Web", "web-1").unwrap();
    let fence = capture_ssh_collector_fence(&db, &srv.id, 1).unwrap();

    assert!(save_operation_fenced(&db, Some(&fence), &srv.id, "op-1", "plan-1", "verifying", &payload("verifying")).unwrap());
    assert_eq!(stored_payloads(&store, &srv.id), vec![payload("verifying")]);

    // The profile moves to another target while the change is still being confirmed.
    store.edit_server(&srv.id, srv.generation, "Web", "web-2").unwrap();
    assert!(
        !save_operation_fenced(&db, Some(&fence), &srv.id, "op-1", "plan-1", "succeeded", &payload("succeeded")).unwrap(),
        "a helper result must not be recorded once the server changed"
    );
    assert_eq!(stored_payloads(&store, &srv.id), vec![payload("verifying")]);

    // Without a fence the record only needs its server, so the stop reason can still be written.
    assert!(save_operation_fenced(&db, None, &srv.id, "op-1", "plan-1", "outcomeUnknown", &payload("outcomeUnknown")).unwrap());
    assert_eq!(stored_payloads(&store, &srv.id), vec![payload("outcomeUnknown")]);
}

#[test]
fn an_ssh_fence_without_a_generation_never_stores_a_sample() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let srv = store.add_server("Web", "web-1").unwrap();
    let mut fence = capture_ssh_collector_fence(&db, &srv.id, 1).unwrap();
    fence.profile_generation = None;

    assert!(!record_metric_minute_fenced(&db, &fence, &srv.id, "b1", "2026-12-04T00:00:00Z", Some(5.0), None, None, None).unwrap());
    assert!(!save_checks_json_fenced(&db, &fence, &srv.id, None, r#"{"revision":1,"endpoints":[],"recovery":[]}"#).unwrap());
    assert!(!save_operation_fenced(&db, Some(&fence), &srv.id, "op-1", "plan-1", "verifying", &payload("verifying")).unwrap());
    assert!(store.read_checks_json(&srv.id).unwrap().is_none());
    assert!(stored_payloads(&store, &srv.id).is_empty());
}

#[test]
fn an_operation_record_is_never_recreated_for_a_deleted_server() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let srv = store.add_server("Web", "web-1").unwrap();
    let fence = capture_ssh_collector_fence(&db, &srv.id, 1).unwrap();
    assert!(save_operation_fenced(&db, Some(&fence), &srv.id, "op-1", "plan-1", "verifying", &payload("verifying")).unwrap());

    store.delete_server(&srv.id, srv.generation).unwrap();
    assert!(!save_operation_fenced(&db, Some(&fence), &srv.id, "op-1", "plan-1", "succeeded", &payload("succeeded")).unwrap());
    assert!(!save_operation_fenced(&db, None, &srv.id, "op-1", "plan-1", "outcomeUnknown", &payload("outcomeUnknown")).unwrap());
    assert!(stored_payloads(&store, &srv.id).is_empty(), "delete_server removed the record; a late write must not bring it back");
}
