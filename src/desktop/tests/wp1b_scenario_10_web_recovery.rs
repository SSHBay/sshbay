//! ADR-008 scenario 10 end to end: the real loopback Web Access server wired to
//! `commands::make_dispatch` refuses every recovery and backup-deletion command with
//! `403 desktopOnlyCommand`, still lists backups, and the desktop restore path checks for an
//! external lock before it shuts anything down.

use rusqlite::Connection;
use serde_json::{json, Value};
use sshbay_lib::commands::{dispatch_command_with_origin, make_dispatch};
use sshbay_lib::extensions::CallerOrigin;
use sshbay_lib::state::AppState;
use sshbay_lib::storage_backup::{clear_downgrade_seal_for_test, has_downgrade_seal_marker, list_schema_backups};
use sshbay_lib::storage_schema::ensure_core_v1_to_v3_tables;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn seed_v3(db: &Path) {
    let c = Connection::open(db).unwrap();
    let _: String = c.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0)).unwrap();
    ensure_core_v1_to_v3_tables(&c).unwrap();
    c.execute_batch(
        "INSERT INTO servers (id, display_name, alias, created_at, updated_at)
         VALUES ('srv-web-1', 'Web Recovery Box', 'web-recovery-box', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
         PRAGMA user_version = 3;",
    )
    .unwrap();
}

/// Sends one `POST /api/invoke` to the loopback server and returns the HTTP status and JSON body.
async fn http_invoke(port: u16, token: &str, cmd: &str, args: Value) -> (u16, Value) {
    let body = json!({ "cmd": cmd, "args": args }).to_string();
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(
        format!(
            "POST /api/invoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-SSHBay-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();
    let status: u16 = resp
        .strip_prefix("HTTP/1.1 ")
        .and_then(|r| r.get(..3))
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("malformed HTTP response: {resp}"));
    let json_body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| serde_json::from_str(b).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);
    (status, json_body)
}

async fn desktop(state: &Arc<AppState>, cmd: &str, args: Value) -> Result<Value, (u16, String)> {
    dispatch_command_with_origin(state.clone(), cmd, args, CallerOrigin::Desktop)
        .await
        .map_err(|e| (e.status, e.code))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario_10_real_web_access_refuses_recovery_and_desktop_restore_checks_external_lock_first() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3(&db);
    let state = AppState::initialize_in_dir(dir.path().to_path_buf(), dir.path().join("web"), None, Vec::new()).unwrap();
    let backups = list_schema_backups(dir.path()).unwrap();
    assert_eq!(backups.len(), 1);
    let bak = backups[0].filename.clone();
    assert!(bak.starts_with("control.sqlite3.pre-v4-"), "{bak}");

    let status = state.web_access.apply(true, 0, make_dispatch(state.clone())).await.unwrap();
    assert!(status.running);
    let port = status.active_port.expect("Web Access must report its bound port");
    let token = status.token.expect("Web Access must report its token");
    assert_eq!(status.bind_address, "127.0.0.1");

    // Recovery and backup deletion are desktop-only over the real loopback server.
    for cmd in ["restore_schema_backup", "delete_schema_backup", "confirm_recovery_exit"] {
        let (code, body) = http_invoke(port, &token, cmd, json!({ "filename": bak })).await;
        assert_eq!(code, 403, "{cmd}: {body}");
        assert_eq!(body["code"], "desktopOnlyCommand", "{cmd}: {body}");
    }
    assert!(dir.path().join(&bak).exists(), "a refused web delete must leave the backup in place");
    assert!(!state.recovering.load(Ordering::SeqCst));

    // Listing backups is allowed over Web Access and goes through the real dispatcher.
    let (code, body) = http_invoke(port, &token, "list_schema_backups", json!({})).await;
    assert_eq!(code, 200, "{body}");
    let listed: Vec<&str> = body.as_array().unwrap().iter().filter_map(|b| b["filename"].as_str()).collect();
    assert_eq!(listed, vec![bak.as_str()]);

    // No recovery is active yet.
    assert_eq!(desktop(&state, "confirm_recovery_exit", json!({})).await.unwrap_err(), (409, "recoveryNotActive".to_string()));

    // Another process holding the database open fails the preflight before any shutdown.
    let external = std::fs::File::open(&db).unwrap();
    let err = desktop(&state, "restore_schema_backup", json!({ "filename": bak })).await.unwrap_err();
    assert_eq!(err, (409, "databaseExternallyLocked".to_string()));
    assert!(!state.recovering.load(Ordering::SeqCst), "the preflight failure must not enter recovery mode");
    assert!(state.web_access.status().running, "the preflight failure must not stop Web Access");
    let (code, body) = http_invoke(port, &token, "list_schema_backups", json!({})).await;
    assert_eq!(code, 200, "Web Access keeps serving after a refused restore: {body}");
    drop(external);

    // Desktop restore, which shuts the runtime down for recovery.
    let res = desktop(&state, "restore_schema_backup", json!({ "filename": bak })).await.unwrap();
    assert_eq!(res["restoredFrom"], bak.as_str());
    assert_eq!(res["restoredSchemaVersion"], 3);
    assert_eq!(res["exitRequired"], true);
    assert!(res["safetyBackup"].as_str().unwrap().starts_with("control.sqlite3.pre-downgrade-v4-"), "{res}");
    assert!(state.recovering.load(Ordering::SeqCst));
    let web = state.web_access.status();
    assert!(!web.running, "shutdown_for_recovery must stop Web Access");
    assert_eq!(web.active_port, None);
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err(), "the loopback listener must be closed");

    // Every other command is locked; confirm_recovery_exit stays desktop-only.
    assert_eq!(desktop(&state, "list_assets", json!({})).await.unwrap_err(), (503, "databaseMaintenanceLocked".to_string()));
    let web_confirm = dispatch_command_with_origin(state.clone(), "confirm_recovery_exit", json!({}), CallerOrigin::WebAccess)
        .await
        .unwrap_err();
    assert_eq!((web_confirm.status, web_confirm.code.as_str()), (403, "desktopOnlyCommand"));
    assert_eq!(desktop(&state, "confirm_recovery_exit", json!({})).await.unwrap(), json!({ "exiting": true }));

    assert!(has_downgrade_seal_marker(&db));
    let restored = std::fs::read(&db).unwrap();
    assert_eq!(u32::from_be_bytes([restored[60], restored[61], restored[62], restored[63]]), 3);
    clear_downgrade_seal_for_test(&db);
}
