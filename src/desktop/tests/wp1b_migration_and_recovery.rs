//! ADR-008 WP-1b Integration Tests: Scenarios 1 through 10
//! Covers fresh Schema v4 install, v0/v1/v2/v3 WAL & rollback-journal migration, >128 profiles,
//! backup fault/corruption/disk-space/ACL aborts, concurrent BEGIN IMMEDIATE serialization,
//! every-open version gates without SQLITE_OPEN_CREATE, mid-Step-3 rollback, and desktop-only
//! staged downgrade recovery + Web Access 403 enforcement.

use rusqlite::{params, Connection, OpenFlags};
use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::web_command_policy::is_core_desktop_only_command;
use sshbay_lib::identity_store::{IdentityProfileInput, IdentityStore};
use sshbay_lib::rdp_store::{RdpProfileInput, RdpStore};
use sshbay_lib::snippets::WorkspacePrefs;
use sshbay_lib::storage::Store;
use sshbay_lib::storage_backup::{
    acquire_exclusive_maintenance, clear_downgrade_seal_for_test,
    delete_schema_backup_for_test as delete_schema_backup, list_schema_backups,
    preflight_restore_pre_v4_backup_for_test as preflight_restore_pre_v4_backup,
    prepare_db_parent_dir,
    restore_pre_v4_backup_exclusive_for_test as restore_pre_v4_backup_exclusive,
    set_backup_fault_for_test, set_free_space_override_for_test, sidecar_path,
    validate_desktop_backup_filename, verify_snapshot_readonly, BackupFaultMode, TaskTracker,
};
use sshbay_lib::storage_schema::{schema_version, CURRENT_SCHEMA_VERSION};
use sshbay_lib::storage_v4::{open_hardened_connection_v4, reconcile_unlinked_profiles_on};
use sshbay_lib::web_server::WebAccessManager;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::broadcast;

static GLOBAL_TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn lock_global() -> std::sync::MutexGuard<'static, ()> {
    GLOBAL_TEST_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn seed_v3_database(db_path: &Path, wal_mode: bool) {
    let conn = Connection::open(db_path).unwrap();
    if wal_mode {
        let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0)).unwrap();
    } else {
        let _: String = conn.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0)).unwrap();
    }
    conn.execute_batch(
        "CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE servers (
             id TEXT PRIMARY KEY,
             display_name TEXT NOT NULL,
             alias TEXT NOT NULL UNIQUE,
             generation INTEGER NOT NULL DEFAULT 1,
             policy_revision INTEGER NOT NULL DEFAULT 1,
             access_view INTEGER NOT NULL DEFAULT 1,
             access_guided INTEGER NOT NULL DEFAULT 0,
             access_shell INTEGER NOT NULL DEFAULT 0,
             target_host_key TEXT,
             target_machine_id TEXT,
             target_account TEXT,
             target_endpoint TEXT,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL,
             direct_host TEXT,
             direct_user TEXT,
             direct_port INTEGER,
             direct_identity_file TEXT,
             direct_proxy_jump TEXT,
             notes TEXT,
             close_on_exit TEXT NOT NULL DEFAULT 'cleanOnly',
             keepalive_interval INTEGER NOT NULL DEFAULT 15,
             default_remote_dir TEXT,
             mac_address TEXT,
             identity_profile_id TEXT
         );
         CREATE TABLE identity_profiles (
             id TEXT PRIMARY KEY,
             name TEXT NOT NULL UNIQUE,
             kind TEXT NOT NULL,
             username TEXT,
             domain TEXT,
             identity_file TEXT,
             key_fingerprint TEXT,
             auth_mode TEXT NOT NULL DEFAULT 'agent',
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE TABLE rdp_profiles (
             id TEXT PRIMARY KEY,
             name TEXT NOT NULL UNIQUE,
             bastion_server_id TEXT,
             target_host TEXT NOT NULL,
             target_port INTEGER NOT NULL DEFAULT 3389,
             local_port INTEGER NOT NULL DEFAULT 0,
             username TEXT,
             domain TEXT,
             screen_mode TEXT NOT NULL DEFAULT 'windowed',
             width INTEGER NOT NULL DEFAULT 1600,
             height INTEGER NOT NULL DEFAULT 900,
             admin_session INTEGER NOT NULL DEFAULT 0,
             clipboard INTEGER NOT NULL DEFAULT 1,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL,
             resize_mode TEXT NOT NULL DEFAULT 'dynamic',
             color_depth INTEGER NOT NULL DEFAULT 32,
             scale_factor INTEGER NOT NULL DEFAULT 0,
             auth_level INTEGER NOT NULL DEFAULT 2,
             restricted_admin INTEGER NOT NULL DEFAULT 0,
             audio_playback TEXT NOT NULL DEFAULT 'off',
             microphone INTEGER NOT NULL DEFAULT 0,
             printers INTEGER NOT NULL DEFAULT 0,
             smartcards INTEGER NOT NULL DEFAULT 0,
             keyboard_hook TEXT NOT NULL DEFAULT 'fullscreen',
             drive_redirection INTEGER NOT NULL DEFAULT 0,
             experience_profile TEXT NOT NULL DEFAULT 'auto',
             auto_reconnect INTEGER NOT NULL DEFAULT 1,
             notes TEXT,
             identity_profile_id TEXT
         );
         CREATE TABLE server_tags (server_id TEXT PRIMARY KEY, tag TEXT NOT NULL);
         CREATE TABLE snippets (id TEXT PRIMARY KEY, title TEXT NOT NULL, category TEXT NOT NULL, command TEXT NOT NULL, builtin INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
         CREATE TABLE tunnel_presets (id TEXT PRIMARY KEY, server_id TEXT NOT NULL, label TEXT NOT NULL, local_port INTEGER NOT NULL, remote_host TEXT NOT NULL, remote_port INTEGER NOT NULL, mode TEXT NOT NULL DEFAULT 'local', created_at TEXT NOT NULL);
         CREATE TABLE checks_config (server_id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at TEXT NOT NULL);
         CREATE TABLE operations (id TEXT PRIMARY KEY, plan_id TEXT NOT NULL UNIQUE, server_id TEXT NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL, updated_at TEXT NOT NULL);
         CREATE TABLE retired_changes (plan_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL UNIQUE, manifest_hash TEXT NOT NULL, binding_hash TEXT NOT NULL, retired_at TEXT NOT NULL);
         CREATE TABLE metric_rollups (server_id TEXT NOT NULL, generation INTEGER NOT NULL, boot_id TEXT NOT NULL, bucket_at TEXT NOT NULL, samples INTEGER NOT NULL, cpu REAL, cpu_samples INTEGER NOT NULL, memory REAL, memory_samples INTEGER NOT NULL, disk REAL, disk_samples INTEGER NOT NULL, uptime REAL, uptime_samples INTEGER NOT NULL, PRIMARY KEY (server_id, generation, boot_id, bucket_at));
         INSERT INTO identity_profiles (id, name, kind, username, identity_file, auth_mode, created_at, updated_at)
         VALUES ('id-v3-1', 'Ops Key', 'ssh', 'ops', '~/.ssh/id_ed25519', 'keyFile', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
         INSERT INTO servers (id, display_name, alias, generation, policy_revision, access_view, target_host_key, target_machine_id, target_account, target_endpoint, created_at, updated_at, direct_host, direct_user, direct_port, identity_profile_id)
         VALUES ('srv-v3-1', 'Web\tProd\n01', 'web-prod-01', 2, 1, 1, 'SHA256:hk1', 'mid-linux-1', 'ops', '203.0.113.10:22', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', '203.0.113.10', 'ops', 22, 'id-v3-1');
         INSERT INTO rdp_profiles (id, name, bastion_server_id, target_host, target_port, created_at, updated_at)
         VALUES ('rdp-v3-1', 'Win App', NULL, '203.0.113.10', 3389, '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z');
         INSERT INTO server_tags (server_id, tag) VALUES ('srv-v3-1', 'Production');
         INSERT INTO snippets (id, title, category, command, builtin, created_at) VALUES ('snip-v3-1', 'Disk Free', 'storage', 'df -h', 0, '2026-01-01T00:00:00Z');
         INSERT INTO tunnel_presets (id, server_id, label, local_port, remote_host, remote_port, mode, created_at) VALUES ('tp-v3-1', 'srv-v3-1', 'PG', 15432, '127.0.0.1', 5432, 'local', '2026-01-01T00:00:00Z');
         INSERT INTO checks_config (server_id, payload, updated_at) VALUES ('srv-v3-1', '{\"revision\":1,\"endpoints\":[],\"recovery\":[]}', '2026-01-01T00:00:00Z');
         INSERT INTO operations (id, plan_id, server_id, payload, status, updated_at) VALUES ('op-v3-1', 'plan-v3-1', 'srv-v3-1', '{}', 'succeeded', '2026-01-01T00:00:00Z');
         INSERT INTO metric_rollups (server_id, generation, boot_id, bucket_at, samples, cpu, cpu_samples, memory, memory_samples, disk, disk_samples, uptime, uptime_samples)
         VALUES ('srv-v3-1', 2, 'boot-1', '2026-01-01T00:00:00Z', 1, 25.0, 1, 40.0, 1, 50.0, 1, 3600.0, 1);
         PRAGMA user_version = 3;",
    )
    .unwrap();
}

#[test]
fn scenario_01_fresh_v4_install_zero_bak_private_acl_and_relative_cwd_safe() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");

    let store = Store::open(&db).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert!(list_schema_backups(dir.path()).unwrap().is_empty());
    let baks: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".pre-v4-"))
        .collect();
    assert!(baks.is_empty(), "Fresh install must not leave an empty .pre-v4-*.bak file");

    // Relative filename (parent() == Some("")) normalizes to "." without rewriting caller CWD ACL.
    let rel_parent = prepare_db_parent_dir(Path::new("relative-db-only.sqlite3")).unwrap();
    assert_eq!(rel_parent, PathBuf::from("."));
}

#[test]
fn scenario_02_migrates_v0_v1_v2_v3_wal_and_rollback_with_over_128_profiles() {
    let _g = lock_global();

    // 2a: Legacy v0 .NET `events` database (rollback journal), including malformed row & control-char display_name.
    let dir_v0 = tempfile::tempdir().unwrap();
    let db_v0 = dir_v0.path().join("control.sqlite3");
    {
        let conn = Connection::open(&db_v0).unwrap();
        let _: String = conn.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0)).unwrap();
        conn.execute_batch(
            r#"CREATE TABLE events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, area TEXT NOT NULL, data TEXT NOT NULL);
             INSERT INTO events (area, data) VALUES ('registry', '{"Id":"srv-legacy-1","DisplayName":"   \t\n   ","Alias":"legacy-node-1","Generation":1,"PolicyRevision":1,"Access":{"View":true,"GuidedActions":false,"InteractiveShell":false},"Target":null}');
             INSERT INTO events (area, data) VALUES ('registry', '{"Id":"","DisplayName":"Bad","Alias":"bad alias with spaces","Generation":1,"PolicyRevision":1,"Access":{"View":true,"GuidedActions":false,"InteractiveShell":false},"Target":null}');"#,
        )
        .unwrap();
        assert_eq!(schema_version(&conn).unwrap(), 0);
    }
    let store_v0 = Store::open(&db_v0).unwrap();
    assert_eq!(store_v0.schema_version().unwrap(), 4);
    assert_eq!(store_v0.list_servers().unwrap().len(), 1);
    assert_eq!(AssetStore::open(&db_v0).unwrap().list_assets().unwrap().len(), 1);
    assert_eq!(list_schema_backups(dir_v0.path()).unwrap().len(), 1);

    // 2b: Legacy v1/v2 database missing rdp_profiles, identity_profiles, and snippets tables before Step 3.
    let dir_v1 = tempfile::tempdir().unwrap();
    let db_v1 = dir_v1.path().join("control.sqlite3");
    {
        let conn = Connection::open(&db_v1).unwrap();
        let _: String = conn.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0)).unwrap();
        conn.execute_batch(
            "CREATE TABLE servers (
                 id TEXT PRIMARY KEY, display_name TEXT NOT NULL, alias TEXT NOT NULL UNIQUE,
                 generation INTEGER NOT NULL DEFAULT 1, policy_revision INTEGER NOT NULL DEFAULT 1,
                 access_view INTEGER NOT NULL DEFAULT 1, access_guided INTEGER NOT NULL DEFAULT 0,
                 access_shell INTEGER NOT NULL DEFAULT 0, target_host_key TEXT, target_machine_id TEXT,
                 target_account TEXT, target_endpoint TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
             );
             INSERT INTO servers (id, display_name, alias, created_at, updated_at)
             VALUES ('s-v1', 'Old V1 Box', 'old-v1', '2025-01-01T00:00:00Z', '2025-01-01T00:00:00Z');
             PRAGMA user_version = 1;",
        )
        .unwrap();
    }
    let store_v1 = Store::open(&db_v1).unwrap();
    assert_eq!(store_v1.schema_version().unwrap(), 4);
    assert_eq!(store_v1.list_servers().unwrap().len(), 1);
    assert_eq!(RdpStore::open(&db_v1).unwrap().list_profiles(None).unwrap().len(), 0);
    assert_eq!(list_schema_backups(dir_v1.path()).unwrap().len(), 1);

    // 2c: v3 WAL database with > 128 total profiles (70 servers + 70 RDP = 140), preserving 1:1 non-merging migration.
    let dir_v3 = tempfile::tempdir().unwrap();
    let db_v3 = dir_v3.path().join("control.sqlite3");
    seed_v3_database(&db_v3, true);
    {
        let conn = Connection::open(&db_v3).unwrap();
        for i in 0..70 {
            conn.execute(
                "INSERT INTO servers (id, display_name, alias, created_at, updated_at, direct_host, direct_user, direct_port)
                 VALUES (?1, ?2, ?3, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '10.20.0.1', 'ops', 22)",
                params![format!("srv-bulk-{i}"), format!("Bulk SSH {i}"), format!("bulk-ssh-{i}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rdp_profiles (id, name, target_host, created_at, updated_at)
                 VALUES (?1, ?2, '10.20.0.1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                params![format!("rdp-bulk-{i}"), format!("Bulk RDP {i}")],
            )
            .unwrap();
        }
    }
    let store_v3 = Store::open(&db_v3).unwrap();
    assert_eq!(store_v3.schema_version().unwrap(), 4);
    let assets_v3 = AssetStore::open(&db_v3).unwrap().list_assets().unwrap();
    assert_eq!(assets_v3.len(), 142, "71 SSH + 71 RDP must migrate 1:1 without merging or hitting 128 cap");
    let verified_asset = assets_v3
        .iter()
        .find(|a| a.transports.iter().any(|t| t.ssh_server_id.as_deref() == Some("srv-v3-1")))
        .unwrap();
    assert_eq!(verified_asset.os_family, "linux");
    assert_eq!(verified_asset.os_source, "probe_verified");
    assert_eq!(verified_asset.display_name, "WebProd01");
    let rdp_asset = assets_v3
        .iter()
        .find(|a| a.transports.iter().any(|t| t.rdp_profile_id.as_deref() == Some("rdp-v3-1")))
        .unwrap();
    assert_eq!(rdp_asset.os_family, "unknown");
    assert_eq!(rdp_asset.os_source, "unverified");
    // Verify all 7 populated v3 tables survived migration intact.
    let prefs_v3 = WorkspacePrefs::open(&db_v3).unwrap();
    assert_eq!(prefs_v3.list_tags().unwrap().get("srv-v3-1").map(String::as_str), Some("Production"));
    assert!(prefs_v3.list_snippets().unwrap().iter().any(|s| s.id == "snip-v3-1"));
    assert_eq!(prefs_v3.list_tunnel_presets(Some("srv-v3-1")).unwrap().len(), 1);
    assert_eq!(IdentityStore::open(&db_v3).unwrap().list(None).unwrap().len(), 1);
    assert!(store_v3.read_checks_json("srv-v3-1").unwrap().is_some());
    assert_eq!(store_v3.read_metric_history("srv-v3-1", 2).unwrap().len(), 1);
    {
        let conn = open_hardened_connection_v4(&db_v3).unwrap();
        let op_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM operations WHERE id = 'op-v3-1'", [], |r| r.get(0)).unwrap();
        assert_eq!(op_cnt, 1);
    }

    // 2d: v2 database migration (missing v3 columns + rdp/identity tables).
    let dir_v2 = tempfile::tempdir().unwrap();
    let db_v2 = dir_v2.path().join("control.sqlite3");
    {
        let conn = Connection::open(&db_v2).unwrap();
        let _: String = conn.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0)).unwrap();
        conn.execute_batch(
            "CREATE TABLE servers (
                 id TEXT PRIMARY KEY, display_name TEXT NOT NULL, alias TEXT NOT NULL UNIQUE,
                 generation INTEGER NOT NULL DEFAULT 1, policy_revision INTEGER NOT NULL DEFAULT 1,
                 access_view INTEGER NOT NULL DEFAULT 1, access_guided INTEGER NOT NULL DEFAULT 0,
                 access_shell INTEGER NOT NULL DEFAULT 0, target_host_key TEXT, target_machine_id TEXT,
                 target_account TEXT, target_endpoint TEXT, direct_host TEXT, direct_user TEXT,
                 direct_port INTEGER, direct_identity_file TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
             );
             INSERT INTO servers (id, display_name, alias, direct_host, direct_user, direct_port, created_at, updated_at)
             VALUES ('s-v2', 'Old V2 Box', 'old-v2', '10.2.0.5', 'ops', 22, '2025-06-01T00:00:00Z', '2025-06-01T00:00:00Z');
             PRAGMA user_version = 2;",
        ).unwrap();
    }
    let store_v2 = Store::open(&db_v2).unwrap();
    assert_eq!(store_v2.schema_version().unwrap(), 4);
    assert_eq!(store_v2.list_servers().unwrap().len(), 1);
    assert_eq!(AssetStore::open(&db_v2).unwrap().list_assets().unwrap().len(), 1);
}

#[test]
fn scenario_03_04_05_06_09_backup_and_step3_failures_leave_live_db_untouched() {
    let _g = lock_global();

    // Scenario 3: Interrupted VACUUM INTO cleans partial .bak + -journal and leaves live DB AND any pre-existing backup intact.
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        seed_v3_database(&db, false);
        let pre_existing_bak = dir.path().join("control.sqlite3.pre-v4-20250101T000000Z.bak");
        fs::write(&pre_existing_bak, b"keep-existing-backup").unwrap();
        let before = fs::read(&db).unwrap();
        let _fault = set_backup_fault_for_test(BackupFaultMode::FailVacuumWithPartial);
        assert!(Store::open(&db).is_err());
        drop(_fault);
        assert_eq!(fs::read(&db).unwrap(), before);
        assert_eq!(fs::read(&pre_existing_bak).unwrap(), b"keep-existing-backup");
        let baks: Vec<_> = fs::read_dir(dir.path()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains(".bak")).collect();
        assert_eq!(baks.len(), 1, "Only pre-existing backup should remain after failed VACUUM INTO");
    }

    // Scenario 4: Corrupted backup file, WAL-mode backup, and version-mismatched backup rejected by verify_snapshot_readonly.
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        seed_v3_database(&db, false);
        let before = fs::read(&db).unwrap();
        let _fault = set_backup_fault_for_test(BackupFaultMode::CorruptAfterVacuum);
        assert!(Store::open(&db).is_err());
        drop(_fault);
        assert_eq!(fs::read(&db).unwrap(), before);
        assert!(list_schema_backups(dir.path()).unwrap().is_empty());

        let wal_bak = dir.path().join("wal-invalid.bak");
        seed_v3_database(&wal_bak, true);
        assert!(verify_snapshot_readonly(&wal_bak, 0, 3).is_err(), "WAL-mode snapshot must be rejected");
        let ver_bak = dir.path().join("v4-mismatch.bak");
        {
            let c = Connection::open(&ver_bak).unwrap();
            let _: String = c.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0)).unwrap();
            c.execute_batch("CREATE TABLE t (x INTEGER); PRAGMA user_version = 4;").unwrap();
        }
        assert!(verify_snapshot_readonly(&ver_bak, 0, 3).is_err(), "Version-mismatched snapshot must be rejected");
    }

    // Scenario 5: Insufficient disk space pre-check fails before VACUUM INTO with zero page-1 WAL mutation.
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        seed_v3_database(&db, false);
        let before = fs::read(&db).unwrap();
        assert_eq!(before[18], 1, "rollback-journal header read version must start at 1");
        let _space = set_free_space_override_for_test(Some(1024));
        let err = Store::open(&db).err().unwrap();
        drop(_space);
        assert_eq!(err.code, "insufficientDiskSpace");
        let after = fs::read(&db).unwrap();
        assert_eq!(after, before, "page-1 WAL header must not be mutated when disk preflight fails");
        assert!(!sidecar_path(&db, "-wal").exists());
    }

    // Scenario 6: ACL enforcement failure on backup cleans up .bak and leaves live DB untouched.
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        seed_v3_database(&db, false);
        let before = fs::read(&db).unwrap();
        let _fault = set_backup_fault_for_test(BackupFaultMode::FailAclOnBackup);
        assert!(Store::open(&db).is_err());
        drop(_fault);
        assert_eq!(fs::read(&db).unwrap(), before);
        assert!(list_schema_backups(dir.path()).unwrap().is_empty());
    }

    // Scenario 9: Mid-Step-3 failure rolls back atomically leaving DB byte-for-byte untouched at v3.
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        seed_v3_database(&db, false);
        let before = fs::read(&db).unwrap();
        let _fault = set_backup_fault_for_test(BackupFaultMode::FailMidMigrationStep3);
        assert!(Store::open(&db).is_err());
        drop(_fault);
        let after = fs::read(&db).unwrap();
        assert_eq!(after, before);
        let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(schema_version(&conn).unwrap(), 3);
    }
}

#[test]
fn scenario_07_concurrent_migration_serializes_cleanly_via_begin_immediate() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3_database(&db, true);

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let p = db.clone();
        let b = barrier.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            let store = Store::open(&p).unwrap();
            assert_eq!(store.schema_version().unwrap(), 4);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(AssetStore::open(&db).unwrap().list_assets().unwrap().len(), 2);
}

#[test]
fn scenario_08_writer_blocked_and_every_open_version_gate_plus_reconcile() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();

    // Missing path must NEVER create a 0-byte file in open_hardened_connection_v4.
    let missing = dir.path().join("does-not-exist.sqlite3");
    assert!(open_hardened_connection_v4(&missing).is_err());
    assert!(!missing.exists(), "open_hardened_connection_v4 must omit SQLITE_OPEN_CREATE");

    // Pre-v4 DB rejected by non-Store::open open_hardened_connection_v4, but delegated by RdpStore/WorkspacePrefs/IdentityStore.
    let db_v3 = dir.path().join("v3.sqlite3");
    seed_v3_database(&db_v3, false);
    let err_unmig = open_hardened_connection_v4(&db_v3).err().unwrap();
    assert_eq!(err_unmig.code, "unmigratedSchemaVersion");
    assert!(!sidecar_path(&db_v3, "-wal").exists(), "Rejected pre-v4 open must not enable WAL");

    for (idx, sub_name) in ["del_rdp.sqlite3", "del_prefs.sqlite3", "del_ident.sqlite3"].iter().enumerate() {
        let sub_db = dir.path().join(sub_name);
        seed_v3_database(&sub_db, false);
        match idx {
            0 => { let _ = RdpStore::open(&sub_db).unwrap(); }
            1 => { let _ = WorkspacePrefs::open(&sub_db).unwrap(); }
            _ => { let _ = IdentityStore::open(&sub_db).unwrap(); }
        }
        let c = open_hardened_connection_v4(&sub_db).unwrap();
        assert_eq!(schema_version(&c).unwrap(), 4);
    }

    // Pre-migration writer holding BEGIN IMMEDIATE blocks Store::open migration until released; once released, migration finishes cleanly.
    let pre_writer = Connection::open(&db_v3).unwrap();
    pre_writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
    let db_clone = db_v3.clone();
    let mig_thread = std::thread::spawn(move || Store::open(&db_clone));
    std::thread::sleep(Duration::from_millis(120));
    pre_writer.execute_batch("COMMIT;").unwrap();
    drop(pre_writer);
    let store = mig_thread.join().unwrap().unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);

    // Future schema version (> 4) fails closed across ALL entry points without mutating page 1 or creating -wal.
    let db_v5 = dir.path().join("future_v5.sqlite3");
    {
        let c = Connection::open(&db_v5).unwrap();
        let _: String = c.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0)).unwrap();
        c.execute_batch("CREATE TABLE t (x INTEGER); PRAGMA user_version = 5;").unwrap();
    }
    let v5_before = fs::read(&db_v5).unwrap();
    assert_eq!(Store::open(&db_v5).err().unwrap().code, "unsupportedSchemaVersion");
    assert_eq!(open_hardened_connection_v4(&db_v5).err().unwrap().code, "unsupportedSchemaVersion");
    assert_eq!(RdpStore::open(&db_v5).err().unwrap().code, "unsupportedSchemaVersion");
    assert_eq!(WorkspacePrefs::open(&db_v5).err().unwrap().code, "unsupportedSchemaVersion");
    assert_eq!(IdentityStore::open(&db_v5).err().unwrap().code, "unsupportedSchemaVersion");
    assert_eq!(fs::read(&db_v5).unwrap(), v5_before);
    assert!(!sidecar_path(&db_v5, "-wal").exists());

    // reconcile_unlinked_profiles links an unlinked server + promotes missing primary transport.
    {
        let conn = open_hardened_connection_v4(&db_v3).unwrap();
        conn.execute(
            "INSERT INTO servers (id, display_name, alias, created_at, updated_at)
             VALUES ('unlinked-s', 'Unlinked', 'unlinked-alias', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute("UPDATE asset_transports SET is_primary = 0 WHERE ssh_server_id = 'srv-v3-1'", []).unwrap();
        let fixed = reconcile_unlinked_profiles_on(&conn).unwrap();
        assert!(fixed >= 2);
        let is_prim: i32 = conn
            .query_row("SELECT is_primary FROM asset_transports WHERE ssh_server_id = 'srv-v3-1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(is_prim, 1);
    }
}

#[tokio::test]
async fn scenario_10_desktop_only_recovery_staging_checkpoint_delete_and_web_access_403() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let (pre_v4_name, bg_tasks, web_access) = {
        let _g = lock_global();
        seed_v3_database(&db, true);

        // Upgrade v3 -> v4, producing a verified control.sqlite3.pre-v4-*.bak snapshot.
        let store = Store::open(&db).unwrap();
        let identity_store = IdentityStore::open(&db).unwrap();
        let rdp_store = RdpStore::open(&db).unwrap();
        let bg_tasks = TaskTracker::new();
        let (events_tx, _) = broadcast::channel(16);
        let web_access = WebAccessManager::new(dir.path().to_path_buf(), dir.path().to_path_buf(), None, events_tx);
        let backups = list_schema_backups(dir.path()).unwrap();
        assert_eq!(backups.len(), 1);
        let pre_v4_name = backups[0].filename.clone();
        assert_eq!(backups[0].kind, "preV4");

        // Strict basename validation rejects path traversal and non-matching filenames.
        assert!(validate_desktop_backup_filename("../control.sqlite3.pre-v4-20260101T000000Z.bak", true).is_err());
        assert!(validate_desktop_backup_filename("other.sqlite3.pre-v4-20260101T000000Z.bak", true).is_err());
        assert!(validate_desktop_backup_filename("control.sqlite3.pre-downgrade-v4-20260101T000000Z.bak", true).is_err());

        // Desktop-only policy enforces 403 desktopOnlyCommand over Web Access for recovery & backup delete.
        assert!(is_core_desktop_only_command("restore_schema_backup"));
        assert!(is_core_desktop_only_command("delete_schema_backup"));
        assert!(!is_core_desktop_only_command("list_schema_backups"));

        // Make a post-v4 edit before recovery.
        let _post_v4_srv = store.add_server("Post-v4 Only", "post-v4-only").unwrap();
        let _ = identity_store.save(
            None,
            IdentityProfileInput {
                name: "Post-v4 Ident".into(),
                kind: "ssh".into(),
                username: Some("ops".into()),
                domain: None,
                identity_file: None,
                key_fingerprint: None,
                auth_mode: Some("agent".into()),
            },
        ).unwrap();
        let _ = rdp_store.save_profile(
            None,
            RdpProfileInput {
                name: "Post-v4 RDP".into(),
                target_host: "10.0.0.9".into(),
                ..Default::default()
            },
        ).unwrap();
        (pre_v4_name, bg_tasks, web_access)
    };

    let mut cancel_rx = bg_tasks.subscribe_cancel();
    bg_tasks.spawn_tracked(async move {
        let _ = cancel_rx.changed().await;
    });
    web_access.stop_and_wait(Duration::from_secs(3)).await;
    bg_tasks.cancel_and_await_all(Duration::from_secs(3)).await;
    assert!(bg_tasks.is_cancelled());

    let _g = lock_global();

    // Preflight rejects invalid/missing filenames cleanly without requiring shutdown_for_recovery.
    assert_eq!(preflight_restore_pre_v4_backup(dir.path(), "../evil.bak").unwrap_err().code, "invalidBackupFilename");
    assert_eq!(
        preflight_restore_pre_v4_backup(dir.path(), "control.sqlite3.pre-v4-20990101T000000Z.bak").unwrap_err().code,
        "backupNotFound"
    );

    let res = restore_pre_v4_backup_exclusive(dir.path(), &pre_v4_name, true).unwrap();
    assert_eq!(res.restored_schema_version, 3);
    assert!(res.safety_backup.starts_with("control.sqlite3.pre-downgrade-v4-"));
    assert!(res.exit_required);
    assert!(!sidecar_path(&db, "-wal").exists());
    assert!(!sidecar_path(&db, "-shm").exists());
    assert!(!sidecar_path(&db, "-journal").exists());
    assert!(!dir.path().join("control.sqlite3.restore-tmp").exists());

    // Sealed maintenance barrier blocks BOTH subsequent read opens AND a second exclusive maintenance attempt.
    assert_eq!(
        open_hardened_connection_v4(&db).err().unwrap().code,
        "databaseMaintenanceLocked"
    );
    assert_eq!(
        acquire_exclusive_maintenance(&db, Duration::from_millis(200)).err().unwrap().code,
        "databaseMaintenanceLocked"
    );

    // Verify safety snapshot preserves post-v4 edits while restored DB is clean v3.
    {
        let safety_conn = Connection::open_with_flags(
            dir.path().join(&res.safety_backup),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert_eq!(schema_version(&safety_conn).unwrap(), 4);
        let post_cnt: i64 = safety_conn
            .query_row("SELECT COUNT(*) FROM servers WHERE alias = 'post-v4-only'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(post_cnt, 1, "Safety snapshot must retain post-v4 edits");
    }
    let restored_conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(schema_version(&restored_conn).unwrap(), 3);
    let srv_count: i64 = restored_conn.query_row("SELECT COUNT(*) FROM servers", [], |r| r.get(0)).unwrap();
    assert_eq!(srv_count, 1);
    drop(restored_conn);

    // Delete safety backup via desktop backup API.
    delete_schema_backup(dir.path(), &res.safety_backup).unwrap();
    assert!(!dir.path().join(&res.safety_backup).exists());

    clear_downgrade_seal_for_test(&db);
}
