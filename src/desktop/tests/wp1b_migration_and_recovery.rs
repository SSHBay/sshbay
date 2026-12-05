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
    acquire_exclusive_maintenance, active_reader_count, clear_downgrade_seal_for_test,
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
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
    let v0_servers = store_v0.list_servers().unwrap();
    assert_eq!(v0_servers.len(), 1);
    // A whitespace-only legacy DisplayName falls back to the Alias on both the server and its asset.
    assert_eq!(v0_servers[0].id, "srv-legacy-1");
    assert_eq!(v0_servers[0].display_name, "legacy-node-1");
    let v0_assets = AssetStore::open(&db_v0).unwrap().list_assets().unwrap();
    assert_eq!(v0_assets.len(), 1);
    assert_eq!(v0_assets[0].display_name, "legacy-node-1");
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
        // The server's identity profile reference survives the migration unchanged.
        let ident_ref: Option<String> = conn
            .query_row("SELECT identity_profile_id FROM servers WHERE id = 'srv-v3-1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ident_ref.as_deref(), Some("id-v3-1"));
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

/// Sorted file names in `dir`, used to prove that no sidecar or backup file was created or left behind.
fn dir_entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// `PRAGMA user_version` straight from the SQLite file header (big-endian bytes 60..64).
fn header_user_version(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[60], bytes[61], bytes[62], bytes[63]])
}

#[test]
fn scenario_02_uncheckpointed_wal_frames_are_migrated_and_captured_in_backup() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3_database(&db, true);
    {
        // Commit one more server into the WAL only: no checkpoint on close keeps the frames out of the main file.
        let c = Connection::open(&db).unwrap();
        c.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true).unwrap();
        c.execute(
            "INSERT INTO servers (id, display_name, alias, created_at, updated_at)
             VALUES ('srv-wal-only', 'WAL Only', 'wal-only', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z')",
            [],
        )
        .unwrap();
    }
    let wal = sidecar_path(&db, "-wal");
    assert!(fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) > 0, "precondition: committed frames must still sit in -wal");
    {
        // Precondition: the main file alone does not contain the WAL-only row yet.
        let main_only = dir.path().join("main-only-copy.sqlite3");
        fs::write(&main_only, fs::read(&db).unwrap()).unwrap();
        let c = Connection::open(&main_only).unwrap();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM servers WHERE id = 'srv-wal-only'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
        drop(c);
        fs::remove_file(&main_only).unwrap();
        for s in ["-wal", "-shm"] {
            let _ = fs::remove_file(sidecar_path(&main_only, s));
        }
    }

    let store = Store::open(&db).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    assert!(store.list_servers().unwrap().iter().any(|s| s.id == "srv-wal-only"));
    let assets = AssetStore::open(&db).unwrap().list_assets().unwrap();
    assert!(
        assets.iter().any(|a| a.transports.iter().any(|t| t.ssh_server_id.as_deref() == Some("srv-wal-only"))),
        "the WAL-only server must get its own 1:1 asset"
    );

    let backups = list_schema_backups(dir.path()).unwrap();
    assert_eq!(backups.len(), 1);
    let bak = dir.path().join(&backups[0].filename);
    assert_eq!(verify_snapshot_readonly(&bak, 3, 3).unwrap(), 3);
    let bc = Connection::open_with_flags(&bak, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let n: i64 = bc.query_row("SELECT COUNT(*) FROM servers WHERE id = 'srv-wal-only'", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 1, "the pre-v4 snapshot must include committed WAL frames");
}

#[test]
fn scenario_02_standalone_user_version_0_database_with_tables_is_backed_up_and_migrated() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("standalone.sqlite3");
    {
        let c = Connection::open(&db).unwrap();
        let _: String = c.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0)).unwrap();
        c.execute_batch(
            "CREATE TABLE extension_state (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             INSERT INTO extension_state (k, v) VALUES ('last-run', '2026-03-01T00:00:00Z');",
        )
        .unwrap();
        assert_eq!(schema_version(&c).unwrap(), 0);
    }

    let store = Store::open(&db).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    let names = dir_entry_names(dir.path());
    let baks: Vec<&String> = names.iter().filter(|n| n.starts_with("standalone.sqlite3.pre-v4-")).collect();
    assert_eq!(baks.len(), 1, "a non-empty user_version 0 database needs a pre-v4 backup: {names:?}");
    let bak = dir.path().join(baks[0]);
    assert_eq!(verify_snapshot_readonly(&bak, 0, 0).unwrap(), 0);
    let bc = Connection::open_with_flags(&bak, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let v: String = bc.query_row("SELECT v FROM extension_state WHERE k = 'last-run'", [], |r| r.get(0)).unwrap();
    assert_eq!(v, "2026-03-01T00:00:00Z");

    let conn = open_hardened_connection_v4(&db).unwrap();
    let v: String = conn.query_row("SELECT v FROM extension_state WHERE k = 'last-run'", [], |r| r.get(0)).unwrap();
    assert_eq!(v, "2026-03-01T00:00:00Z", "a non-core table must survive the migration untouched");
}

#[test]
fn scenario_03_interrupted_vacuum_into_cleans_partial_backup_and_releases_handles() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3_database(&db, false);
    let pre_existing_bak = dir.path().join("control.sqlite3.pre-v4-20250101T000000Z.bak");
    fs::write(&pre_existing_bak, b"keep-existing-backup").unwrap();
    let before = fs::read(&db).unwrap();

    let err = {
        let _fault = set_backup_fault_for_test(BackupFaultMode::FailVacuumWithPartial);
        Store::open(&db).err().expect("an interrupted VACUUM INTO must abort the migration")
    };
    assert_eq!(err.code, "internalError");
    assert_eq!(err.status, 500);
    assert!(err.message.contains("Simulated VACUUM INTO interruption"), "{}", err.message);

    assert_eq!(fs::read(&db).unwrap(), before, "the live database must stay byte-for-byte untouched");
    assert_eq!(fs::read(&pre_existing_bak).unwrap(), b"keep-existing-backup");
    assert_eq!(
        dir_entry_names(dir.path()),
        vec!["control.sqlite3".to_string(), "control.sqlite3.pre-v4-20250101T000000Z.bak".to_string()],
        "no partial .bak, -journal, -wal or -shm may remain"
    );

    // Every SQLite handle is closed: an exclusive lock with zero busy timeout succeeds and Windows
    // allows the rename (it refuses while a SQLite handle without FILE_SHARE_DELETE is open).
    {
        let probe = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
        probe.busy_timeout(Duration::ZERO).unwrap();
        probe.execute_batch("BEGIN EXCLUSIVE; COMMIT;").unwrap();
    }
    let moved = dir.path().join("moved-away.sqlite3");
    fs::rename(&db, &moved).expect("the backup connection must not keep the database open");
    fs::rename(&moved, &db).unwrap();
    assert_eq!(header_user_version(&fs::read(&db).unwrap()), 3);
}

#[test]
fn scenario_04_corrupt_truncated_and_fk_violating_backups_are_rejected() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3_database(&db, false);
    let before = fs::read(&db).unwrap();
    let err = {
        let _fault = set_backup_fault_for_test(BackupFaultMode::CorruptAfterVacuum);
        Store::open(&db).err().expect("a corrupt snapshot must abort the migration")
    };
    assert_eq!(err.code, "internalError");
    assert_eq!(fs::read(&db).unwrap(), before);
    assert!(list_schema_backups(dir.path()).unwrap().is_empty());
    assert_eq!(dir_entry_names(dir.path()), vec!["control.sqlite3".to_string()]);

    // A WAL-mode file is not a valid standalone snapshot.
    let wal_bak = dir.path().join("wal-invalid.bak");
    seed_v3_database(&wal_bak, true);
    let e = verify_snapshot_readonly(&wal_bak, 0, 3).unwrap_err();
    assert_eq!(e.code, "internalError");
    assert!(e.message.contains("journal_mode must be delete"), "{}", e.message);

    // A snapshot outside the expected version range is rejected.
    let ver_bak = dir.path().join("v4-mismatch.bak");
    {
        let c = Connection::open(&ver_bak).unwrap();
        let _: String = c.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0)).unwrap();
        c.execute_batch("CREATE TABLE t (x INTEGER); PRAGMA user_version = 4;").unwrap();
    }
    let e = verify_snapshot_readonly(&ver_bak, 0, 3).unwrap_err();
    assert_eq!(e.code, "internalError");
    assert!(e.message.contains("schema version 4 is outside [0, 3]"), "{}", e.message);

    // A truncated copy of a valid multi-page snapshot is rejected.
    let good_bak = dir.path().join("good.bak");
    seed_v3_database(&good_bak, false);
    {
        let c = Connection::open(&good_bak).unwrap();
        c.execute_batch(
            "CREATE TABLE filler (id INTEGER PRIMARY KEY, payload BLOB NOT NULL);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200)
             INSERT INTO filler (id, payload) SELECT i, randomblob(1000) FROM n;",
        )
        .unwrap();
    }
    assert_eq!(verify_snapshot_readonly(&good_bak, 3, 3).unwrap(), 3, "control: the intact snapshot verifies");
    let full = fs::read(&good_bak).unwrap();
    assert!(full.len() >= 16 * 4096, "precondition: snapshot must span many pages");
    let truncated_bak = dir.path().join("truncated.bak");
    fs::write(&truncated_bak, &full[..full.len() / 2]).unwrap();
    assert_eq!(verify_snapshot_readonly(&truncated_bak, 3, 3).unwrap_err().code, "internalError");

    // A snapshot with a dangling foreign key is rejected by foreign_key_check.
    let fk_bak = dir.path().join("fk-violation.bak");
    {
        let c = Connection::open(&fk_bak).unwrap();
        let _: String = c.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0)).unwrap();
        c.execute_batch(
            "PRAGMA foreign_keys = OFF;
             CREATE TABLE parent (id TEXT PRIMARY KEY);
             CREATE TABLE child (id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES parent(id));
             INSERT INTO child (id, parent_id) VALUES ('c1', 'missing-parent');
             PRAGMA user_version = 3;",
        )
        .unwrap();
    }
    let e = verify_snapshot_readonly(&fk_bak, 3, 3).unwrap_err();
    assert_eq!(e.code, "internalError");
    assert!(e.message.contains("foreign_key_check"), "{}", e.message);

    // The desktop restore preflight refuses validly named but truncated or FK-violating snapshots.
    for (name, bytes) in [
        ("control.sqlite3.pre-v4-20260101T000001Z.bak", full[..full.len() / 2].to_vec()),
        ("control.sqlite3.pre-v4-20260101T000002Z.bak", fs::read(&fk_bak).unwrap()),
    ] {
        fs::write(dir.path().join(name), bytes).unwrap();
        assert_eq!(preflight_restore_pre_v4_backup(dir.path(), name).unwrap_err().code, "internalError", "{name}");
    }
}

#[test]
fn scenario_05_disk_space_preflight_boundary_is_exact_and_leaves_page_1_untouched() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3_database(&db, false);
    let before = fs::read(&db).unwrap();
    assert_eq!(before[18], 1, "precondition: rollback-journal file format (header byte 18 == 1)");
    assert!(!sidecar_path(&db, "-wal").exists());
    // ADR-008: 2x (database + WAL) plus 32 MiB headroom.
    let required = (before.len() as u64) * 2 + 32 * 1024 * 1024;

    let err = {
        let _space = set_free_space_override_for_test(Some(required - 1));
        Store::open(&db).err().expect("one byte short of the requirement must fail")
    };
    assert_eq!(err.code, "insufficientDiskSpace");
    assert_eq!(err.status, 503);
    let after = fs::read(&db).unwrap();
    assert_eq!(after, before, "page 1 must not be mutated when the disk preflight fails");
    assert_eq!(after[18], 1, "the file must not have been switched to WAL");
    assert_eq!(dir_entry_names(dir.path()), vec!["control.sqlite3".to_string()], "no backup or sidecar may be created");

    let store = {
        let _space = set_free_space_override_for_test(Some(required));
        Store::open(&db).expect("exactly the required free space must be enough")
    };
    assert_eq!(store.schema_version().unwrap(), 4);
    assert_eq!(list_schema_backups(dir.path()).unwrap().len(), 1);
}

#[test]
fn scenario_06_acl_failure_on_backup_returns_acl_error_and_cleans_up() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3_database(&db, false);
    let before = fs::read(&db).unwrap();
    let err = {
        // The fault fires after the real ensure_private_file call on the new backup.
        let _fault = set_backup_fault_for_test(BackupFaultMode::FailAclOnBackup);
        Store::open(&db).err().expect("an ACL failure must abort the migration")
    };
    assert_eq!(err.code, "aclError");
    assert_eq!(err.status, 403);
    assert_eq!(fs::read(&db).unwrap(), before);
    assert!(list_schema_backups(dir.path()).unwrap().is_empty());
    assert_eq!(dir_entry_names(dir.path()), vec!["control.sqlite3".to_string()]);
}

#[test]
fn scenario_09_mid_step_3_failure_rolls_back_to_untouched_v3() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3_database(&db, false);
    let before = fs::read(&db).unwrap();
    let err = {
        let _fault = set_backup_fault_for_test(BackupFaultMode::FailMidMigrationStep3);
        Store::open(&db).err().expect("a Step 3 failure must abort the migration")
    };
    assert_eq!(err.code, "internalError");
    assert!(err.message.contains("Simulated mid-migration Step 3"), "{}", err.message);
    assert_eq!(fs::read(&db).unwrap(), before);
    assert_eq!(dir_entry_names(dir.path()), vec!["control.sqlite3".to_string()], "the new backup must be removed");
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(schema_version(&conn).unwrap(), 3);
    let assets_table: i64 = conn
        .query_row("SELECT COUNT(*) FROM sqlite_schema WHERE name = 'managed_assets'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(assets_table, 0);
}

#[test]
fn scenario_09_hot_journal_from_a_crash_is_rolled_back_before_migration() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3_database(&db, false);
    {
        let c = Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE filler (id INTEGER PRIMARY KEY, payload BLOB NOT NULL);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400)
             INSERT INTO filler (id, payload) SELECT i, randomblob(1000) FROM n;",
        )
        .unwrap();
    }
    fn fingerprint(c: &Connection) -> String {
        c.query_row("SELECT group_concat(hex(substr(payload, 1, 8)), '') FROM filler", [], |r| r.get(0)).unwrap()
    }
    let (committed_name, committed_fp) = {
        let c = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let name: String = c.query_row("SELECT display_name FROM servers WHERE id = 'srv-v3-1'", [], |r| r.get(0)).unwrap();
        (name, fingerprint(&c))
    };
    let committed_bytes = fs::read(&db).unwrap();

    // A writer spills uncommitted pages into the main file; copy the file pair as a crash would leave it.
    let crash_dir = dir.path().join("crash");
    fs::create_dir(&crash_dir).unwrap();
    let crash_db = crash_dir.join("control.sqlite3");
    {
        let w = Connection::open(&db).unwrap();
        w.execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA cache_size = 10;
             BEGIN;
             UPDATE servers SET display_name = 'Torn Write' WHERE id = 'srv-v3-1';
             UPDATE filler SET payload = randomblob(1000);",
        )
        .unwrap();
        let journal = fs::read(sidecar_path(&db, "-journal")).unwrap();
        assert_eq!(
            &journal[..8],
            &[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7],
            "precondition: the journal header must be synced before the cache spill"
        );
        let torn = fs::read(&db).unwrap();
        assert_ne!(torn, committed_bytes, "precondition: uncommitted pages must have reached the main file");
        fs::write(&crash_db, &torn).unwrap();
        fs::write(sidecar_path(&crash_db, "-journal"), &journal).unwrap();
        w.execute_batch("ROLLBACK;").unwrap();
    }

    let store = Store::open(&crash_db).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    assert!(!sidecar_path(&crash_db, "-journal").exists(), "the hot journal must be rolled back and removed");
    let conn = open_hardened_connection_v4(&crash_db).unwrap();
    let name: String = conn.query_row("SELECT display_name FROM servers WHERE id = 'srv-v3-1'", [], |r| r.get(0)).unwrap();
    assert_eq!(name, committed_name);
    assert_eq!(fingerprint(&conn), committed_fp);
    let integrity: String = conn.query_row("PRAGMA integrity_check;", [], |r| r.get(0)).unwrap();
    assert_eq!(integrity, "ok");

    let backups = list_schema_backups(&crash_dir).unwrap();
    assert_eq!(backups.len(), 1);
    let bak = crash_dir.join(&backups[0].filename);
    assert_eq!(verify_snapshot_readonly(&bak, 3, 3).unwrap(), 3);
    let bc = Connection::open_with_flags(&bak, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let bak_name: String = bc.query_row("SELECT display_name FROM servers WHERE id = 'srv-v3-1'", [], |r| r.get(0)).unwrap();
    assert_eq!(bak_name, committed_name, "the pre-v4 snapshot must hold the rolled-back state");
    assert_eq!(fingerprint(&bc), committed_fp);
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
    let baks: Vec<String> = dir_entry_names(dir.path()).into_iter().filter(|n| n.contains(".pre-v4-")).collect();
    assert_eq!(baks.len(), 1, "exactly one migration may create a backup: {baks:?}");
    assert_eq!(list_schema_backups(dir.path()).unwrap().len(), 1);
}

#[test]
fn scenario_07_multiprocess_child_worker() {
    let Some(db_raw) = std::env::var_os("SSHBAY_TEST_SCENARIO07_DB") else {
        return;
    };
    let go_raw = std::env::var_os("SSHBAY_TEST_SCENARIO07_GO").expect("go gate path");
    let ready_raw = std::env::var_os("SSHBAY_TEST_SCENARIO07_READY").expect("ready path");
    fs::write(&ready_raw, b"ready").unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while !Path::new(&go_raw).exists() {
        assert!(std::time::Instant::now() < deadline, "timed out waiting for parent go gate");
        std::thread::sleep(Duration::from_millis(10));
    }
    let db = PathBuf::from(db_raw);
    let store = Store::open(&db).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    assert_eq!(AssetStore::open(&db).unwrap().list_assets().unwrap().len(), 2);
}

#[test]
fn scenario_07_multiprocess_migration_serializes_cleanly_across_os_processes() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    seed_v3_database(&db, true);

    let go_gate = dir.path().join("go.gate");
    let exe = std::env::current_exe().unwrap();
    let mut children = Vec::new();
    let mut ready_files = Vec::new();
    for idx in 0..3 {
        let ready = dir.path().join(format!("ready-{idx}.flag"));
        let child = std::process::Command::new(&exe)
            .arg("--exact")
            .arg("scenario_07_multiprocess_child_worker")
            .arg("--nocapture")
            .env("SSHBAY_TEST_SCENARIO07_DB", &db)
            .env("SSHBAY_TEST_SCENARIO07_GO", &go_gate)
            .env("SSHBAY_TEST_SCENARIO07_READY", &ready)
            .spawn()
            .expect("spawn child migration process");
        children.push(child);
        ready_files.push(ready);
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while !ready_files.iter().all(|p| p.exists()) {
        assert!(std::time::Instant::now() < deadline, "child processes did not reach ready gate in time");
        std::thread::sleep(Duration::from_millis(15));
    }
    fs::write(&go_gate, b"go").unwrap();

    for mut child in children {
        let status = child.wait().expect("wait child process");
        assert!(status.success(), "child migration process failed with {status}");
    }
    assert_eq!(Store::open(&db).unwrap().schema_version().unwrap(), 4);
    assert_eq!(AssetStore::open(&db).unwrap().list_assets().unwrap().len(), 2);
    let conn = open_hardened_connection_v4(&db).unwrap();
    let integrity: String = conn.query_row("PRAGMA integrity_check;", [], |r| r.get(0)).unwrap();
    assert_eq!(integrity, "ok");
    let baks: Vec<String> = dir_entry_names(dir.path()).into_iter().filter(|n| n.contains(".pre-v4-")).collect();
    assert_eq!(baks.len(), 1, "exactly one OS process may create the pre-v4 backup: {baks:?}");
    assert_eq!(list_schema_backups(dir.path()).unwrap().len(), 1);
}

/// WAL-mode v5 database whose last commit (the `user_version = 5` bump and a row) still sits in `-wal`.
fn seed_wal_v5_uncheckpointed(db: &Path) {
    let c = Connection::open(db).unwrap();
    let _: String = c.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0)).unwrap();
    c.execute_batch("PRAGMA user_version = 4; CREATE TABLE t (x INTEGER);").unwrap();
    let _: (i64, i64, i64) = c
        .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap();
    c.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true).unwrap();
    c.execute_batch("PRAGMA user_version = 5; INSERT INTO t (x) VALUES (1);").unwrap();
}

/// WAL-mode v5 database that was checkpointed and closed cleanly (no sidecars left).
fn seed_wal_v5_checkpointed(db: &Path) {
    let c = Connection::open(db).unwrap();
    let _: String = c.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0)).unwrap();
    c.execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t (x) VALUES (1); PRAGMA user_version = 5;").unwrap();
}

#[test]
fn scenario_08_writer_blocked_and_every_open_version_gate_plus_reconcile() {
    let _g = lock_global();
    let dir = tempfile::tempdir().unwrap();

    // Missing path must NEVER create a 0-byte file in open_hardened_connection_v4.
    let missing = dir.path().join("does-not-exist.sqlite3");
    assert_eq!(open_hardened_connection_v4(&missing).err().unwrap().code, "internalError");
    assert!(!missing.exists(), "open_hardened_connection_v4 must omit SQLITE_OPEN_CREATE");

    // Pre-v4 DB rejected by non-Store::open open_hardened_connection_v4, but delegated by RdpStore/WorkspacePrefs/IdentityStore.
    let db_v3 = dir.path().join("v3.sqlite3");
    seed_v3_database(&db_v3, false);
    let err_unmig = open_hardened_connection_v4(&db_v3).err().unwrap();
    assert_eq!(err_unmig.code, "unmigratedSchemaVersion");
    assert!(!sidecar_path(&db_v3, "-wal").exists(), "Rejected pre-v4 open must not enable WAL");

    for (idx, sub_name) in ["del_rdp.sqlite3", "del_prefs.sqlite3", "del_ident.sqlite3", "del_asset.sqlite3"].iter().enumerate() {
        let sub_db = dir.path().join(sub_name);
        seed_v3_database(&sub_db, false);
        match idx {
            0 => { let _ = RdpStore::open(&sub_db).unwrap(); }
            1 => { let _ = WorkspacePrefs::open(&sub_db).unwrap(); }
            2 => { let _ = IdentityStore::open(&sub_db).unwrap(); }
            _ => { let _ = AssetStore::open(&sub_db).unwrap(); }
        }
        let c = open_hardened_connection_v4(&sub_db).unwrap();
        assert_eq!(schema_version(&c).unwrap(), 4, "{sub_name}");
    }

    // A pre-migration writer holding BEGIN IMMEDIATE blocks the Store::open migration until it commits.
    let pre_writer = Connection::open(&db_v3).unwrap();
    pre_writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let done = Arc::new(AtomicBool::new(false));
    let db_clone = db_v3.clone();
    let done_clone = done.clone();
    let mig_thread = std::thread::spawn(move || {
        let res = Store::open(&db_clone).map(|s| s.schema_version().unwrap());
        done_clone.store(true, Ordering::SeqCst);
        tx.send(res.map_err(|e| e.code)).unwrap();
    });
    // Wait (bounded) until the migration thread has taken its maintenance-barrier read permit.
    let mut started = false;
    for _ in 0..5000 {
        if active_reader_count(&db_v3) >= 1 || done.load(Ordering::SeqCst) {
            started = true;
            break;
        }
        std::thread::yield_now();
    }
    assert!(started, "the migration thread never reached Store::open");
    assert!(
        matches!(rx.recv_timeout(Duration::from_millis(750)), Err(RecvTimeoutError::Timeout)),
        "Store::open must not finish while another connection holds BEGIN IMMEDIATE"
    );
    assert!(!done.load(Ordering::SeqCst));
    assert_eq!(header_user_version(&fs::read(&db_v3).unwrap()), 3, "no migration write may land while blocked");
    let v3_baks = || dir_entry_names(dir.path()).into_iter().filter(|n| n.starts_with("v3.sqlite3.pre-v4-")).count();
    assert_eq!(v3_baks(), 0, "the backup is taken only after the write lock is won");
    pre_writer.execute_batch("COMMIT;").unwrap();
    drop(pre_writer);
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)).expect("migration must finish after COMMIT"), Ok(4));
    mig_thread.join().unwrap();
    assert!(done.load(Ordering::SeqCst));
    assert_eq!(v3_baks(), 1);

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
    assert_eq!(AssetStore::open(&db_v5).err().unwrap().code, "unsupportedSchemaVersion");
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
        assert_eq!(fixed, 2, "one unlinked server linked plus one primary promoted");
        let is_prim: i32 = conn
            .query_row("SELECT is_primary FROM asset_transports WHERE ssh_server_id = 'srv-v3-1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(is_prim, 1);
        let linked: i64 = conn
            .query_row("SELECT COUNT(*) FROM asset_transports WHERE ssh_server_id = 'unlinked-s' AND is_primary = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(linked, 1);
        assert_eq!(reconcile_unlinked_profiles_on(&conn).unwrap(), 0, "a second pass is a no-op");
    }
}

#[test]
fn scenario_08_wal_mode_v5_is_refused_by_every_entry_point_without_touching_sidecars() {
    let _g = lock_global();
    for (label, seed, expect_wal) in [
        ("uncheckpointed", seed_wal_v5_uncheckpointed as fn(&Path), true),
        ("checkpointed", seed_wal_v5_checkpointed as fn(&Path), false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        seed(&db);
        let wal = sidecar_path(&db, "-wal");
        assert_eq!(wal.exists() && fs::metadata(&wal).unwrap().len() > 0, expect_wal, "{label}: precondition");
        assert_eq!(fs::read(&db).unwrap()[18], 2, "{label}: precondition: WAL file format");
        let names_before = dir_entry_names(dir.path());
        let db_before = fs::read(&db).unwrap();
        let wal_before = fs::read(&wal).ok();

        let codes = [
            ("Store::open", Store::open(&db).err().map(|e| e.code)),
            ("open_hardened_connection_v4", open_hardened_connection_v4(&db).err().map(|e| e.code)),
            ("RdpStore::open", RdpStore::open(&db).err().map(|e| e.code)),
            ("WorkspacePrefs::open", WorkspacePrefs::open(&db).err().map(|e| e.code)),
            ("IdentityStore::open", IdentityStore::open(&db).err().map(|e| e.code)),
            ("AssetStore::open", AssetStore::open(&db).err().map(|e| e.code)),
        ];
        for (entry, code) in codes {
            assert_eq!(code.as_deref(), Some("unsupportedSchemaVersion"), "{label}: {entry}");
        }
        assert_eq!(dir_entry_names(dir.path()), names_before, "{label}: no sidecar may be created or removed");
        assert_eq!(fs::read(&db).unwrap(), db_before, "{label}: page 1 must stay untouched");
        assert_eq!(fs::read(&wal).ok(), wal_before, "{label}: -wal frames must stay untouched");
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
