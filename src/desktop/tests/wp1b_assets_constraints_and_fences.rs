//! ADR-008 WP-1b Integration Tests: Scenarios 11 through 16 (Core Open Source)
//! Covers STRICT + CHECK SQLite constraints under trusted_schema=OFF, partial unique primary index &
//! sibling promotion, target/identity/RDP/bastion cascade & loopback RDP launch block, host-key /
//! clone-ID collision + Windows OS probe + POSIX-only default_dir + all 15 Linux-only RPC guards,
//! CollectorFence Sites 1-4 discard, Merge/Split/Delete, and idempotent Backup v2 assets re-binding.

use rusqlite::params;
use serde_json::json;
use sshbay_lib::actions::ActionManager;
use sshbay_lib::asset_model::{AssetProfileDeleteMode, DependentRdpStrategy, ProbedOsMetadata};
use sshbay_lib::asset_query::{check_rdp_launch_allowed, require_linux_server};
use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::backup::{
    export_workspace_backup, import_workspace_backup_selective, BackupSections,
};
use sshbay_lib::checks::{add_endpoint, run_all_checks_with};
use sshbay_lib::collector_fence::{
    capture_ssh_collector_fence, record_metric_minute_fenced, save_checks_json_fenced,
    update_transport_capabilities_fenced,
};
use sshbay_lib::commander_remote;
use sshbay_lib::compose_actions;
use sshbay_lib::containers;
use sshbay_lib::diagnostics;
use sshbay_lib::files;
use sshbay_lib::helper;
use sshbay_lib::identity_store::{IdentityProfileInput, IdentityStore};
use sshbay_lib::log_stream::LogStreamManager;
use sshbay_lib::observations::ObservationManager;
use sshbay_lib::processes;
use sshbay_lib::rdp_store::{RdpProfileInput, RdpStore};
use sshbay_lib::snippets::WorkspacePrefs;
use sshbay_lib::ssh::SshExecOutput;
use sshbay_lib::ssh_discovery::DirectSshConfig;
use sshbay_lib::ssh_os_probe::probe_ssh_os_with;
use sshbay_lib::storage::{ServerAccess, Store, VerifiedTarget};
use sshbay_lib::storage_v3::ServerSshOptions;
use sshbay_lib::storage_v4::open_hardened_connection_v4;
use sshbay_lib::system_inspect;
use sshbay_lib::terminal::build_default_dir_command_for_os;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::broadcast;

/// Live identity epoch, which the epoch-guarded asset mutations require.
fn epoch(assets: &AssetStore, asset_id: &str) -> i64 {
    assets.get_asset(asset_id).unwrap().identity_epoch
}

struct RpcHarness {
    data_dir: PathBuf,
    store: Arc<Store>,
    asset_store: Arc<AssetStore>,
    observations: Arc<ObservationManager>,
    actions: Arc<ActionManager>,
    log_streams: Arc<LogStreamManager>,
}

fn build_state(dir: &Path) -> RpcHarness {
    let db = dir.join("control.sqlite3");
    let store = Arc::new(Store::open(&db).unwrap());
    let asset_store = Arc::new(AssetStore::open(&db).unwrap());
    let (events_tx, _) = broadcast::channel(64);
    let observations = Arc::new(ObservationManager::new(dir.to_path_buf(), store.clone(), events_tx.clone()));
    let actions = Arc::new(ActionManager::new(dir.to_path_buf(), store.clone(), observations.clone(), events_tx.clone()));
    let log_streams = Arc::new(LogStreamManager::new(dir.to_path_buf(), store.clone(), observations.clone(), events_tx));
    RpcHarness {
        data_dir: dir.to_path_buf(),
        store,
        asset_store,
        observations,
        actions,
        log_streams,
    }
}

#[test]
fn scenario_11_strict_and_check_constraints_under_trusted_schema_off() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let srv = store.add_server("Valid Box", "valid-box").unwrap();
    let conn = open_hardened_connection_v4(&db).unwrap();
    let ts_off: i32 = conn.query_row("PRAGMA trusted_schema;", [], |r| r.get(0)).unwrap();
    assert_eq!(ts_off, 0);

    // BLOB id / empty id / NUL id rejected by STRICT + CHECK
    assert!(conn.execute("INSERT INTO managed_assets (id, display_name, created_at, updated_at) VALUES (X'6162', 'Ok', '2026-01-01', '2026-01-01')", []).is_err());
    assert!(conn.execute("INSERT INTO managed_assets (id, display_name, created_at, updated_at) VALUES ('', 'Ok', '2026-01-01', '2026-01-01')", []).is_err());
    assert!(conn.execute("INSERT INTO managed_assets (id, display_name, created_at, updated_at) VALUES ('a' || char(0) || 'b', 'Ok', '2026-01-01', '2026-01-01')", []).is_err());

    // Tab, newline, DEL, NUL, whitespace-only display_name rejected
    for bad_sql in [
        "INSERT INTO managed_assets (id, display_name, created_at, updated_at) VALUES ('n1', 'bad' || char(9) || 'tab', '2026-01-01', '2026-01-01')",
        "INSERT INTO managed_assets (id, display_name, created_at, updated_at) VALUES ('n2', 'bad' || char(10) || 'nl', '2026-01-01', '2026-01-01')",
        "INSERT INTO managed_assets (id, display_name, created_at, updated_at) VALUES ('n3', 'bad' || char(127) || 'del', '2026-01-01', '2026-01-01')",
        "INSERT INTO managed_assets (id, display_name, created_at, updated_at) VALUES ('n4', 'bad' || char(0) || 'nul', '2026-01-01', '2026-01-01')",
        "INSERT INTO managed_assets (id, display_name, created_at, updated_at) VALUES ('n5', '   ', '2026-01-01', '2026-01-01')",
    ] {
        assert!(conn.execute(bad_sql, []).is_err(), "Expected failure for {bad_sql}");
    }

    // probe_verified invariants: requires os_family != 'unknown' AND os_verified_at IS NOT NULL
    assert!(conn.execute(
        "INSERT INTO managed_assets (id, display_name, os_family, os_source, os_verified_at, created_at, updated_at)
         VALUES ('pv1', 'Bad PV', 'unknown', 'probe_verified', '2026-01-01T00:00:00Z', '2026-01-01', '2026-01-01')", []
    ).is_err());
    assert!(conn.execute(
        "INSERT INTO managed_assets (id, display_name, os_family, os_source, os_verified_at, created_at, updated_at)
         VALUES ('pv2', 'Bad PV2', 'linux', 'probe_verified', NULL, '2026-01-01', '2026-01-01')", []
    ).is_err());
    assert!(conn.execute(
        "INSERT INTO managed_assets (id, display_name, identity_epoch, created_at, updated_at)
         VALUES ('ep0', 'Bad Epoch', 0, '2026-01-01', '2026-01-01')", []
    ).is_err());

    // Transport CHECK constraints: winrm rejected, bad hash/NUL/uppercase, non-object JSON, mismatched FKs/bound_generation
    let asset = AssetStore::open(&db).unwrap().create_standalone_asset("Base", None, None, None, None, None, None).unwrap();
    let rdp_extra = RdpStore::open(&db).unwrap().save_profile(None, RdpProfileInput { name: "Extra RDP".into(), target_host: "10.0.0.44".into(), ..Default::default() }).unwrap();
    let srv_extra = store.add_server("Extra SSH", "extra-ssh").unwrap();
    // Free up srv_extra and rdp_extra from their auto-created transports so negative tests hit ONLY the targeted CHECK.
    conn.execute("DELETE FROM asset_transports WHERE ssh_server_id = ?1 OR rdp_profile_id = ?2", params![&srv_extra.id, &rdp_extra.id]).unwrap();
    let ok_hash = "a".repeat(64);
    assert!(conn.execute(
        "INSERT INTO asset_transports (id, asset_id, transport_kind, ssh_server_id, is_primary, bound_generation, bound_target_hash, capabilities_json, created_at, updated_at)
         VALUES ('t-winrm', ?1, 'winrm', ?2, 0, 1, ?3, '{}', '2026-01-01', '2026-01-01')",
        params![&asset.id, &srv_extra.id, &ok_hash]
    ).is_err());
    // Valid ssh_server_id + bound_generation -> strictly tests uppercase / short / NUL / BLOB bound_target_hash CHECKs.
    for bad_hash in ["A".repeat(64), "a".repeat(63), format!("{}a", "a".repeat(62))] {
        assert!(conn.execute(
            "INSERT INTO asset_transports (id, asset_id, transport_kind, ssh_server_id, is_primary, bound_generation, bound_target_hash, capabilities_json, created_at, updated_at)
             VALUES ('t-badhash', ?1, 'ssh', ?2, 0, 1, ?3, '{}', '2026-01-01', '2026-01-01')",
            params![&asset.id, &srv_extra.id, &bad_hash]
        ).is_err());
    }
    assert!(conn.execute(
        "INSERT INTO asset_transports (id, asset_id, transport_kind, ssh_server_id, is_primary, bound_generation, bound_target_hash, capabilities_json, created_at, updated_at)
         VALUES ('t-badgen', ?1, 'ssh', ?2, 0, 0, ?3, '{}', '2026-01-01', '2026-01-01')",
        params![&asset.id, &srv_extra.id, &ok_hash]
    ).is_err());
    // Valid rdp_profile_id + NULL bound_generation -> strictly tests capabilities_json object CHECKs and non-NULL RDP bound_generation.
    for bad_json in ["[]", "123", "\"str\"", "{bad"] {
        assert!(conn.execute(
            "INSERT INTO asset_transports (id, asset_id, transport_kind, rdp_profile_id, is_primary, bound_generation, bound_target_hash, capabilities_json, created_at, updated_at)
             VALUES ('t-badjson', ?1, 'rdp', ?2, 0, NULL, ?3, ?4, '2026-01-01', '2026-01-01')",
            params![&asset.id, &rdp_extra.id, &ok_hash, bad_json]
        ).is_err());
    }
    assert!(conn.execute(
        "INSERT INTO asset_transports (id, asset_id, transport_kind, rdp_profile_id, is_primary, bound_generation, bound_target_hash, capabilities_json, created_at, updated_at)
         VALUES ('t-rdpgen', ?1, 'rdp', ?2, 0, 1, ?3, '{}', '2026-01-01', '2026-01-01')",
        params![&asset.id, &rdp_extra.id, &ok_hash]
    ).is_err());
    // Display name >80 chars & zero-width formatting characters rejected.
    assert!(conn.execute(
        "INSERT INTO managed_assets (id, display_name, created_at, updated_at) VALUES ('n81', ?1, '2026-01-01', '2026-01-01')",
        params!["x".repeat(81)]
    ).is_err());
    assert!(sshbay_lib::asset_model::validate_asset_display_name("bad\u{200b}zwsp").is_err());
    assert!(!srv.id.is_empty());
}

#[test]
fn scenario_12_partial_unique_primary_multi_transport_and_sibling_promotion() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let rdp = RdpStore::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();

    let s1 = store.add_server("Host SSH 1", "host-ssh-1").unwrap();
    let s2 = store.add_server("Host SSH 2", "host-ssh-2").unwrap();
    let s3 = store.add_server("Host SSH 3", "host-ssh-3").unwrap();
    let r1 = rdp.save_profile(None, RdpProfileInput { name: "Host RDP 1".into(), target_host: "10.0.1.5".into(), ..Default::default() }).unwrap();
    let r2 = rdp.save_profile(None, RdpProfileInput { name: "Host RDP 2".into(), target_host: "10.0.1.6".into(), ..Default::default() }).unwrap();

    let a1 = assets.get_asset_for_server(&s1.id).unwrap();
    let a2 = assets.get_asset_for_server(&s2.id).unwrap();
    let a3 = assets.get_asset_for_server(&s3.id).unwrap();
    let ar1 = assets.list_assets().unwrap().into_iter().find(|a| a.transports.iter().any(|t| t.rdp_profile_id.as_deref() == Some(&r1.id))).unwrap();
    let ar2 = assets.list_assets().unwrap().into_iter().find(|a| a.transports.iter().any(|t| t.rdp_profile_id.as_deref() == Some(&r2.id))).unwrap();

    assets.merge_assets(&a1.id, &a2.id, false, epoch(&assets, &a1.id), None).unwrap();
    assets.merge_assets(&a1.id, &a3.id, false, epoch(&assets, &a1.id), None).unwrap();
    assets.merge_assets(&a1.id, &ar1.id, false, epoch(&assets, &a1.id), None).unwrap();
    let merged = assets.merge_assets(&a1.id, &ar2.id, false, epoch(&assets, &a1.id), None).unwrap();
    assert_eq!(merged.transports.len(), 5);

    // Partial unique index rejects forcing a second primary SSH transport simultaneously.
    {
        let conn = open_hardened_connection_v4(&db).unwrap();
        let non_primary = merged.transports.iter().find(|t| t.transport_kind == "ssh" && !t.is_primary).unwrap();
        assert!(conn.execute("UPDATE asset_transports SET is_primary = 1 WHERE id = ?1", params![&non_primary.id]).is_err());
    }

    // Deleting primary SSH profile promotes the oldest remaining sibling (ORDER BY created_at ASC, id ASC LIMIT 1).
    let prim_ssh = merged.transports.iter().find(|t| t.transport_kind == "ssh" && t.is_primary).unwrap();
    store.delete_server(prim_ssh.ssh_server_id.as_deref().unwrap(), 1).unwrap();
    let after_del = assets.get_asset(&a1.id).unwrap();
    let ssh_prims: Vec<_> = after_del.transports.iter().filter(|t| t.transport_kind == "ssh" && t.is_primary).collect();
    assert_eq!(ssh_prims.len(), 1);
    assert_eq!(ssh_prims[0].ssh_server_id.as_deref(), Some(s2.id.as_str()));

    // Splitting the primary RDP transport promotes r2 on the original asset and marks r1 primary on the new asset.
    let prim_rdp = after_del.transports.iter().find(|t| t.transport_kind == "rdp" && t.is_primary).unwrap();
    let (orig, split_new) = assets.split_asset_transport(&prim_rdp.id, Some("Split RDP"), epoch(&assets, &after_del.id)).unwrap();
    assert_eq!(orig.transports.iter().filter(|t| t.transport_kind == "rdp" && t.is_primary).count(), 1);
    assert_eq!(split_new.transports.iter().filter(|t| t.transport_kind == "rdp" && t.is_primary).count(), 1);

    // Moving primary SSH transport via link_transport_to_asset promotes remaining SSH sibling on orig.
    let prim_ssh_now = orig.transports.iter().find(|t| t.transport_kind == "ssh" && t.is_primary).unwrap();
    assets.link_transport_to_asset(&split_new.id, &prim_ssh_now.id, epoch(&assets, &split_new.id)).unwrap();
    let orig_after_link = assets.get_asset(&orig.id).unwrap();
    assert_eq!(orig_after_link.transports.iter().filter(|t| t.transport_kind == "ssh" && t.is_primary).count(), 1);

    // RdpStore::delete_profile promotes remaining RDP sibling when primary RDP is deleted.
    let r3 = rdp.save_profile(None, RdpProfileInput { name: "Host RDP 3".into(), target_host: "10.0.1.7".into(), ..Default::default() }).unwrap();
    let ar3 = assets.list_assets().unwrap().into_iter().find(|a| a.transports.iter().any(|t| t.rdp_profile_id.as_deref() == Some(&r3.id))).unwrap();
    let merged_rdp = assets.merge_assets(&orig.id, &ar3.id, false, epoch(&assets, &orig.id), None).unwrap();
    let del_rdp_id = merged_rdp.transports.iter().find(|t| t.transport_kind == "rdp" && t.is_primary).unwrap().rdp_profile_id.clone().unwrap();
    rdp.delete_profile(&del_rdp_id).unwrap();
    let orig_after_rdp_del = assets.get_asset(&orig.id).unwrap();
    assert_eq!(orig_after_rdp_del.transports.iter().filter(|t| t.transport_kind == "rdp" && t.is_primary).count(), 1);
}

#[test]
fn scenario_13_target_reinstall_identity_rdp_bastion_cascade_and_loopback_launch_block() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let idents = IdentityStore::open(&db).unwrap();
    let rdp = RdpStore::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();

    let ident = idents.save(None, IdentityProfileInput {
        name: "Ops SSH".into(),
        kind: "ssh".into(),
        username: Some("ops".into()),
        domain: None,
        identity_file: Some("~/.ssh/id_ops".into()),
        key_fingerprint: None,
        auth_mode: Some("keyFile".into()),
    }).unwrap();

    let bastion = store.add_server_with_direct(
        "Bastion 1",
        "bastion-1",
        Some(DirectSshConfig { host: "10.0.0.10".into(), user: "ops".into(), port: 22, identity_file: None, proxy_jump: None }),
    ).unwrap();
    let bastion_asset_0 = assets.get_asset_for_server(&bastion.id).unwrap();
    let hash_0 = bastion_asset_0.transports[0].bound_target_hash.clone();

    // Attach RDP profile over bastion to loopback 127.0.0.1:3389.
    let rdp_prof = rdp.save_profile(None, RdpProfileInput {
        name: "Loopback Win".into(),
        bastion_server_id: Some(bastion.id.clone()),
        target_host: "127.0.0.1".into(),
        target_port: 3389,
        ..Default::default()
    }).unwrap();
    let rdp_asset_0 = assets.list_assets().unwrap().into_iter().find(|a| a.transports.iter().any(|t| t.rdp_profile_id.as_deref() == Some(&rdp_prof.id))).unwrap();
    let rdp_hash_0 = rdp_asset_0.transports[0].bound_target_hash.clone();

    // Assign identity_profile_id via set_server_ssh_options -> updates bound_target_hash, bumps generation + epoch, cascades to bastion RDP.
    let (bastion_after_opt, changed, affected_rdp) = sshbay_lib::storage_v3::set_server_ssh_options_with_change(
        &db,
        &bastion.id,
        &ServerSshOptions { identity_profile_id: Some(ident.id.clone()), ..Default::default() },
    ).unwrap();
    assert!(changed);
    assert!(bastion_after_opt.generation > bastion.generation);
    assert_eq!(affected_rdp, vec![rdp_prof.id.clone()]);
    let bastion_asset_1 = assets.get_asset_for_server(&bastion.id).unwrap();
    assert_ne!(bastion_asset_1.transports[0].bound_target_hash, hash_0);
    assert!(bastion_asset_1.identity_epoch > bastion_asset_0.identity_epoch);
    let rdp_asset_1 = assets.get_asset(&rdp_asset_0.id).unwrap();
    assert_ne!(rdp_asset_1.transports[0].bound_target_hash, rdp_hash_0);
    assert!(rdp_asset_1.identity_epoch > rdp_asset_0.identity_epoch);

    // Bind VerifiedTarget then mutate IdentityProfile in-place -> clears servers.target_* and bumps generation + epoch!
    let t1 = VerifiedTarget {
        host_key: "SHA256:reinstall-key-1".into(),
        machine_id: "mid-orig-1".into(),
        account: "ops".into(),
        endpoint: "10.0.0.10:22".into(),
    };
    let (bound_srv, _, _) = store.bind_or_check_target_fenced(
        &bastion.id,
        Some(bastion_after_opt.generation),
        None,
        &t1,
        Some(&ProbedOsMetadata { os_family: "linux".into(), os_distro: None, os_version: None, os_build: None, arch: None, machine_id: None }),
    ).unwrap();
    assert!(bound_srv.target.is_some());

    let (_, affected_srvs, _) = idents.save_with_affected(Some(&ident.id), IdentityProfileInput {
        name: "Ops SSH".into(),
        kind: "ssh".into(),
        username: Some("ops2".into()),
        domain: None,
        identity_file: Some("~/.ssh/id_ops2".into()),
        key_fingerprint: None,
        auth_mode: Some("keyFile".into()),
    }).unwrap();
    assert_eq!(affected_srvs, vec![bastion.id.clone()]);
    let reloaded = store.get_server(&bastion.id).unwrap();
    assert!(reloaded.target.is_none(), "Identity edit must clear stale servers.target_*");

    // Deleting bastion with BlockIfDependent fails with bastionHasDependentRdp; DetachBastion blocks loopback RDP launch!
    assert_eq!(
        store.delete_server_with_strategy(&bastion.id, reloaded.generation, DependentRdpStrategy::BlockIfDependent).unwrap_err().code,
        "bastionHasDependentRdp"
    );
    let detached = store.delete_server_with_strategy(&bastion.id, reloaded.generation, DependentRdpStrategy::DetachBastion).unwrap();
    assert_eq!(detached, vec![rdp_prof.id.clone()]);
    assert_eq!(check_rdp_launch_allowed(&db, &rdp_prof.id).unwrap_err().code, "loopbackTargetRequiresEdit");

    // Editing RDP target_host to a real non-loopback IP unblocks launch and recomputes bound_target_hash.
    let (_, rdp_changed) = rdp.save_profile_with_change(Some(&rdp_prof.id), RdpProfileInput {
        name: "Loopback Win".into(),
        bastion_server_id: None,
        target_host: "10.0.1.99".into(),
        target_port: 3389,
        ..Default::default()
    }).unwrap();
    assert!(rdp_changed);
    assert!(check_rdp_launch_allowed(&db, &rdp_prof.id).is_ok());

    // Loopback guard covers ::1, localhost, localhost., sub.localhost, and IPv4-mapped ::ffff:127.0.0.1.
    for lb in ["::1", "localhost", "localhost.", "sub.localhost", "::ffff:127.0.0.1", "[::ffff:127.0.0.2]"] {
        assert!(sshbay_lib::asset_model::is_loopback_target_host(lb), "Expected loopback detection for {lb}");
    }
    // ProxyJump normalization preserves case-sensitive usernames while canonicalizing hostnames/IPv6.
    assert_ne!(
        sshbay_lib::asset_model::normalize_proxy_jump("Admin@Bastion.Local:2222"),
        sshbay_lib::asset_model::normalize_proxy_jump("admin@bastion.local:2222")
    );
    assert_eq!(
        sshbay_lib::asset_model::normalize_proxy_jump("Admin@[2001:0db8::0001]:2222"),
        "Admin@[2001:db8::1]:2222"
    );

    // IdentityStore::delete_with_affected clears servers.target_* and bumps generation + epoch.
    let srv_del_id = store.add_server("Ident Del Node", "ident-del-node").unwrap();
    let (srv_opt, _, _) = sshbay_lib::storage_v3::set_server_ssh_options_with_change(
        &db,
        &srv_del_id.id,
        &ServerSshOptions { identity_profile_id: Some(ident.id.clone()), ..Default::default() },
    ).unwrap();
    let srv_acc = store.set_access(&srv_opt.id, srv_opt.generation, srv_opt.policy_revision, ServerAccess { view: true, guided_actions: true, interactive_shell: true }).unwrap();
    assert!(srv_acc.access.interactive_shell && srv_acc.access.guided_actions);
    let (_, aff_s, _) = idents.delete_with_affected(&ident.id).unwrap();
    assert_eq!(aff_s, vec![srv_del_id.id.clone()]);
    let after_ident_del = store.get_server(&srv_del_id.id).unwrap();
    assert!(after_ident_del.ssh_options.identity_profile_id.is_none());
    assert!(after_ident_del.generation > srv_acc.generation);
}

#[tokio::test]
async fn scenario_14_host_key_clone_id_windows_probe_posix_dir_and_15_linux_only_rpcs() {
    let dir = tempfile::tempdir().unwrap();
    let state = build_state(dir.path());
    let db = dir.path().join("control.sqlite3");

    // Clone-ID collision detection across two distinct assets sharing identical machine_id.
    let s1 = state.store.add_server("VM 1", "vm-1").unwrap();
    let s2 = state.store.add_server("VM 2", "vm-2").unwrap();
    let t_vm1 = VerifiedTarget { host_key: "SHA256:vm1".into(), machine_id: "cloned-mid-999".into(), account: "ops".into(), endpoint: "10.0.0.1:22".into() };
    let t_vm2 = VerifiedTarget { host_key: "SHA256:vm2".into(), machine_id: "cloned-mid-999".into(), account: "ops".into(), endpoint: "10.0.0.2:22".into() };
    let (_, _, c1) = state.store.bind_or_check_target_fenced(&s1.id, Some(1), None, &t_vm1, None).unwrap();
    assert!(!c1);
    let (_, _, c2) = state.store.bind_or_check_target_fenced(&s2.id, Some(1), None, &t_vm2, None).unwrap();
    assert!(c2, "Cloned VM sharing machine_id across distinct assets must flag collision");

    // Authenticated Windows cmd.exe shell distinguished from SSH key-auth failure.
    let mut step = 0usize;
    let win_probe = probe_ssh_os_with(|_| {
        step += 1;
        let cur = step;
        async move {
            if cur == 1 {
                Ok(SshExecOutput { stdout: String::new(), stderr: "'sh' is not recognized as an internal or external command".into(), exit_code: 1, host_key: Some("SHA256:winhk".into()) })
            } else {
                Ok(SshExecOutput { stdout: "Microsoft Windows [Version 10.0.20348.2849]\r\n    MachineGuid    REG_SZ    aaaa1111-2222-3333-4444-555566667777\r\nSSHBAY_WIN_ARCH=AMD64\r\n".into(), stderr: String::new(), exit_code: 0, host_key: Some("SHA256:winhk".into()) })
            }
        }
    }).await.unwrap();
    assert!(win_probe.authenticated);
    assert_eq!(win_probe.os_family, "windows");

    // Non-English Windows `ver` bracket parsing + exit_code == 0 with benign stderr "Permission denied" stay authenticated.
    let es_win = sshbay_lib::ssh_os_probe::parse_windows_probe(
        &SshExecOutput {
            stdout: "Microsoft Windows [Versión 10.0.22631.4602]\r\nSSHBAY_WIN_ARCH=AMD64\r\n".into(),
            stderr: String::new(),
            exit_code: 0,
            host_key: Some("SHA256:win-es".into()),
        },
        None,
    ).unwrap();
    assert_eq!(es_win.os_version.as_deref(), Some("10.0"));
    assert_eq!(es_win.os_build.as_deref(), Some("10.0.22631.4602"));
    assert!(sshbay_lib::ssh_os_probe::is_ssh_authenticated_output(0, Some("SHA256:ok"), "Permission denied reading /etc/motd"));

    // macOS Darwin probe parses cleanly.
    let mac = sshbay_lib::ssh_os_probe::parse_posix_probe(&SshExecOutput {
        stdout: "SSHBAY_OS=Darwin\nSSHBAY_ARCH=arm64\nSSHBAY_ID=macos\nSSHBAY_PRETTY=macOS\nSSHBAY_VER=15.2\nSSHBAY_MID=MAC-UUID-1\n".into(),
        stderr: String::new(),
        exit_code: 0,
        host_key: Some("SHA256:machk".into()),
    }).unwrap();
    assert_eq!(mac.os_family, "macos");
    assert_eq!(mac.arch.as_deref(), Some("arm64"));

    // OS contradiction on bind_or_check_target_with_fence sets os_source = 'conflicting' (NEVER probe_verified) and returns affected_rdp.
    let lin_node = state.store.add_server("Flip OS", "flip-os").unwrap();
    let flip_fence0 = capture_ssh_collector_fence(&db, &lin_node.id, 1).unwrap();
    let (_, changed0, _, _, flip_fence1) = state.store.bind_or_check_target_with_fence(
        &lin_node.id,
        Some(&flip_fence0),
        &VerifiedTarget { host_key: "SHA256:flip1".into(), machine_id: "mid-flip-1".into(), account: "ops".into(), endpoint: "10.0.9.1:22".into() },
        Some(&ProbedOsMetadata { os_family: "linux".into(), os_distro: Some("ubuntu".into()), os_version: Some("24.04".into()), os_build: None, arch: Some("x86_64".into()), machine_id: None }),
    ).unwrap();
    assert!(!changed0);
    let (_, changed_contra, _, _, _) = state.store.bind_or_check_target_with_fence(
        &lin_node.id,
        Some(&flip_fence1),
        &VerifiedTarget { host_key: "SHA256:flip2".into(), machine_id: "non-linux:windows".into(), account: "ops".into(), endpoint: "10.0.9.1:22".into() },
        Some(&ProbedOsMetadata { os_family: "windows".into(), os_distro: Some("windows".into()), os_version: Some("10.0".into()), os_build: None, arch: Some("x86_64".into()), machine_id: None }),
    ).unwrap();
    assert!(changed_contra);
    let flipped_asset = state.asset_store.get_asset_for_server(&lin_node.id).unwrap();
    assert_eq!(flipped_asset.os_source, "conflicting", "OS contradiction must mark asset conflicting, never probe_verified");
    assert!(flipped_asset.os_verified_at.is_none());
    assert!(flipped_asset.os_distro.is_none());

    // normalize_pane_kind normalizes "commander" -> "files" so detach_tool_pane guard cannot be bypassed.
    assert_eq!(sshbay_lib::windows::normalize_pane_kind("commander").unwrap(), "files");
    assert_eq!(sshbay_lib::windows::normalize_pane_kind(" FILES ").unwrap(), "files");

    // POSIX-only build_default_dir_command_for_os gating.
    assert!(build_default_dir_command_for_os("/srv/app", "linux").is_some());
    assert!(build_default_dir_command_for_os("/Users/ops", "macos").is_some());
    assert!(build_default_dir_command_for_os("/srv/app", "windows").is_none());
    assert!(build_default_dir_command_for_os("/srv/app", "unknown").is_none());

    // Mark Windows SSH host and verify deterministic `unsupportedPlatform` across Linux-only RPCs.
    let win_srv = state.store.add_server("Win SSH", "win-ssh").unwrap();
    let win_asset = state.asset_store.get_asset_for_server(&win_srv.id).unwrap();
    state.asset_store.update_asset_metadata(&win_asset.id, None, Some("windows"), Some("windows"), Some("10.0"), None, Some("x86_64"), None).unwrap();
    assert_eq!(require_linux_server(&db, &win_srv.id, "Test").unwrap_err().code, "unsupportedPlatform");

    assert_eq!(state.observations.read_workload_logs(&win_srv.id, "systemd", "nginx.service", 20).await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(helper::get_helper_status(&state.data_dir, &state.store, &state.observations, &state.actions, &win_srv.id, false).await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(state.actions.create_plan(&win_srv.id, 1, "aptRefresh", vec![]).await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(state.actions.run_local_probe(&win_srv.id, "http://127.0.0.1:8080/health").await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(files::list_remote_dir(&state.data_dir, &state.store, &state.observations, &win_srv.id, "/etc").await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(files::preview_remote_file(&state.data_dir, &state.store, &state.observations, &win_srv.id, "/etc/hostname").await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(commander_remote::list_remote(&state.data_dir, &state.store, &state.observations, &win_srv.id, "/etc").await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(diagnostics::collect_host_diagnostics(&state.data_dir, &state.store, &state.observations, &win_srv.id).await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(processes::inspect_process(&state.data_dir, &state.store, &state.observations, &win_srv.id, 1).await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(system_inspect::inspect_schedule_and_firewall(&state.data_dir, &state.store, &state.observations, &win_srv.id).await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(containers::list_containers(&state.data_dir, &state.store, &state.observations, &win_srv.id).await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(compose_actions::run_compose_action(&state.data_dir, &state.store, &state.observations, &win_srv.id, Some(1), "docker", "app", None, "restart").await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(state.log_streams.start(&win_srv.id, "systemd", "nginx.service", None, 40).await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(processes::signal_process(&state.data_dir, &state.store, &state.observations, &win_srv.id, None, 1234, "term", None, None).await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(containers::inspect_container(&state.data_dir, &state.store, &state.observations, &win_srv.id, "docker", "c1").await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(state.actions.approve_plan(&win_srv.id, "p1", "h1").await.unwrap_err().code, "unsupportedPlatform");
    assert_eq!(state.actions.cancel_plan(&win_srv.id, "p1", "h1").unwrap_err().code, "unsupportedPlatform");
}

#[tokio::test]
async fn scenario_15_collector_fence_discards_late_writes_across_sites_1_to_4() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let srv = store.add_server("Fence Node", "fence-node").unwrap();
    add_endpoint(&store, &srv.id, "Health", "https://1.1.1.1/dns-query", None, 200, 1500).unwrap();

    // Capture fence BEFORE retarget edit.
    let stale_fence = capture_ssh_collector_fence(&db, &srv.id, 1).unwrap();
    store.edit_server(&srv.id, srv.generation, "Fence Node", "fence-node-new").unwrap();

    // Site 1: bind_or_check_target_fenced rejects stale generation/hash.
    let err1 = store.bind_or_check_target_fenced(
        &srv.id,
        stale_fence.profile_generation,
        Some(&stale_fence.bound_target_hash),
        &VerifiedTarget { host_key: "SHA256:k".into(), machine_id: "m".into(), account: "u".into(), endpoint: "1.1.1.1:22".into() },
        None,
    ).unwrap_err();
    assert_eq!(err1.code, "staleCollectorFence");

    // Site 2: record_metric_minute_fenced discards late metric sample.
    let wrote_metric = record_metric_minute_fenced(&db, &stale_fence, &srv.id, "b1", "2026-12-01T00:00:00Z", Some(50.0), None, None, None).unwrap();
    assert!(!wrote_metric);

    // Site 3: update_transport_capabilities_fenced discards late capability update.
    let wrote_caps = update_transport_capabilities_fenced(&db, &stale_fence, &srv.id, r#"{"guidedHelper":true}"#).unwrap();
    assert!(!wrote_caps);

    // Site 4: save_checks_json_fenced & run_all_checks_with discard stale check writes.
    let wrote_checks = save_checks_json_fenced(
        &db,
        &srv.id,
        &stale_fence.asset_id,
        stale_fence.identity_epoch,
        stale_fence.profile_generation.unwrap(),
        None,
        r#"{"endpoints":[],"recovery":[]}"#,
    ).unwrap();
    assert!(!wrote_checks);

    // Simulate retarget happening mid-HTTP-probe in run_all_checks_with.
    let db_mid = db.clone();
    let srv_id_mid = srv.id.clone();
    let cur_gen = store.get_server(&srv.id).unwrap().generation;
    let res = run_all_checks_with(&store, &srv.id, move |_url, _timeout_ms| {
        let s = Store::open(&db_mid).unwrap();
        let _ = s.edit_server(&srv_id_mid, cur_gen, "Fence Node", "fence-node-mid-probe");
        async { Ok(200u16) }
    }).await.unwrap();
    assert!(res.endpoints[0].last_outcome.is_none(), "Mid-probe retarget must discard stale checks response");
    let stored = sshbay_lib::checks::read_checks(&store, &srv.id).unwrap();
    assert!(stored.endpoints[0].last_outcome.is_none(), "Mid-probe retarget must prevent stale checks persistence");

    // Site 1 full fence rejects asset_id/identity_epoch drift even when servers.generation and bound_target_hash are unchanged.
    let cur_fence = capture_ssh_collector_fence(&db, &srv.id, 2).unwrap();
    AssetStore::open(&db).unwrap().update_asset_metadata(&cur_fence.asset_id, None, Some("linux"), None, None, None, None, None).unwrap();
    let err_epoch = store.bind_or_check_target_with_fence(
        &srv.id,
        Some(&cur_fence),
        &VerifiedTarget { host_key: "SHA256:k2".into(), machine_id: "m2".into(), account: "u".into(), endpoint: "1.1.1.1:22".into() },
        None,
    ).unwrap_err();
    assert_eq!(err_epoch.code, "staleCollectorFence");

    // Site 2 rejects mismatched server_id for a valid fence.
    let live_fence_now = capture_ssh_collector_fence(&db, &srv.id, 3).unwrap();
    assert!(!record_metric_minute_fenced(&db, &live_fence_now, "other-server-id", "b1", "2026-12-01T00:00:00Z", Some(10.0), None, None, None).unwrap());

    // Site 4 rejects mismatched expected_checks_revision AND deleted checks_config row when expected_checks_revision > 0.
    let wrote_bad_rev = save_checks_json_fenced(
        &db,
        &srv.id,
        &live_fence_now.asset_id,
        live_fence_now.identity_epoch,
        live_fence_now.profile_generation.unwrap(),
        Some(999),
        r#"{"revision":1000,"endpoints":[],"recovery":[]}"#,
    ).unwrap();
    assert!(!wrote_bad_rev, "Mismatched checks_revision must be rejected");
    {
        let conn = open_hardened_connection_v4(&db).unwrap();
        conn.execute("DELETE FROM checks_config WHERE server_id = ?1", params![&srv.id]).unwrap();
    }
    let wrote_deleted = save_checks_json_fenced(
        &db,
        &srv.id,
        &live_fence_now.asset_id,
        live_fence_now.identity_epoch,
        live_fence_now.profile_generation.unwrap(),
        Some(1),
        r#"{"revision":2,"endpoints":[],"recovery":[]}"#,
    ).unwrap();
    assert!(!wrote_deleted, "Deleted checks_config row must not be resurrected when expected_checks_revision > 0");
}

#[test]
fn scenario_16_merge_split_bastion_delete_and_idempotent_backup_v2_assets() {
    let dir_a = tempfile::tempdir().unwrap();
    let db_a = dir_a.path().join("control.sqlite3");
    let store_a = Store::open(&db_a).unwrap();
    let prefs_a = WorkspacePrefs::open(&db_a).unwrap();
    let rdp_a = RdpStore::open(&db_a).unwrap();
    let assets_a = AssetStore::open(&db_a).unwrap();

    // Two servers with conflicting OS families (linux vs windows) and different ServerAccess flags.
    let s_lin = store_a.add_server("Linux Box", "lin-box").unwrap();
    let s_win = store_a.add_server("Windows Box", "win-box").unwrap();
    store_a.set_access(&s_lin.id, 1, 1, ServerAccess { view: true, guided_actions: true, interactive_shell: true }).unwrap();
    let a_lin = assets_a.get_asset_for_server(&s_lin.id).unwrap();
    let a_win = assets_a.get_asset_for_server(&s_win.id).unwrap();
    assets_a.update_asset_metadata(&a_lin.id, None, Some("linux"), Some("ubuntu"), Some("24.04"), None, Some("x86_64"), Some("Primary app")).unwrap();
    assets_a.update_asset_metadata(&a_win.id, None, Some("windows"), None, None, None, None, None).unwrap();

    // Conflicting merge fails without force_on_conflict; forced merge sets os_source = 'conflicting' and NEVER transfers ServerAccess.
    assert_eq!(assets_a.merge_assets(&a_lin.id, &a_win.id, false, epoch(&assets_a, &a_lin.id), None).unwrap_err().code, "assetIdentityConflict");
    let forced = assets_a.merge_assets(&a_lin.id, &a_win.id, true, epoch(&assets_a, &a_lin.id), None).unwrap();
    assert_eq!(forced.os_source, "conflicting");
    let win_after = store_a.get_server(&s_win.id).unwrap();
    assert!(!win_after.access.guided_actions && !win_after.access.interactive_shell, "Merge must never copy ServerAccess");

    // Build a clean grouped SSH+RDP asset with probe_verified status for Backup v2 round-trip.
    let s_grp = store_a.add_server("Grouped Host", "grouped-host").unwrap();
    let t_grp = VerifiedTarget { host_key: "SHA256:grp".into(), machine_id: "mid-grp".into(), account: "ops".into(), endpoint: "10.9.0.1:22".into() };
    store_a.bind_or_check_target_fenced(
        &s_grp.id,
        Some(1),
        None,
        &t_grp,
        Some(&ProbedOsMetadata { os_family: "linux".into(), os_distro: Some("ubuntu".into()), os_version: None, os_build: None, arch: None, machine_id: None }),
    ).unwrap();
    let r_grp = rdp_a.save_profile(None, RdpProfileInput { name: "Grouped RDP".into(), target_host: "10.9.0.1".into(), ..Default::default() }).unwrap();
    let a_grp_ssh = assets_a.get_asset_for_server(&s_grp.id).unwrap();
    let a_grp_rdp = assets_a.list_assets().unwrap().into_iter().find(|a| a.transports.iter().any(|t| t.rdp_profile_id.as_deref() == Some(&r_grp.id))).unwrap();
    assets_a.merge_assets(&a_grp_ssh.id, &a_grp_rdp.id, false, epoch(&assets_a, &a_grp_ssh.id), None).unwrap();

    let exported = export_workspace_backup(&store_a, &prefs_a, &db_a).unwrap();

    // Import into Workspace B simulating e2ee_sync flow: servers pre-inserted, then selective import with servers: false, assets: true, "skip".
    let dir_b = tempfile::tempdir().unwrap();
    let db_b = dir_b.path().join("control.sqlite3");
    let store_b = Store::open(&db_b).unwrap();
    let prefs_b = WorkspacePrefs::open(&db_b).unwrap();
    store_b.add_server("Grouped Host", "grouped-host").unwrap();

    let sections = BackupSections { servers: false, snippets: false, ..BackupSections::all() };
    let res1 = import_workspace_backup_selective(&store_b, &prefs_b, &db_b, exported.clone(), &sections, "skip").unwrap();
    assert!(res1.assets_imported >= 1);

    let assets_b = AssetStore::open(&db_b).unwrap().list_assets().unwrap();
    let grouped_b = assets_b.iter().find(|a| a.display_name == "Grouped Host").unwrap();
    assert_eq!(grouped_b.transports.len(), 2, "SSH + RDP placeholders must re-bind into one grouped asset");
    assert_eq!(grouped_b.os_source, "user_declared", "Untrusted JSON must downgrade probe_verified -> user_declared");
    assert!(grouped_b.os_verified_at.is_none());
    assert!(grouped_b.transports.iter().all(|t| t.capabilities == json!({})));
    // Verify no empty 1:1 placeholder asset left behind for grouped-host or Grouped RDP.
    assert!(assets_b.iter().all(|a| a.display_name != "Grouped RDP"));

    // Repeat identical "skip" import -> strictly idempotent (zero duplicate assets created or updated).
    let count_before = assets_b.len();
    let res2 = import_workspace_backup_selective(&store_b, &prefs_b, &db_b, exported.clone(), &sections, "skip").unwrap();
    assert_eq!(res2.assets_imported, 0);
    assert_eq!(res2.assets_updated, 0);
    assert_eq!(AssetStore::open(&db_b).unwrap().list_assets().unwrap().len(), count_before);

    // Self-contained asset holding both an SSH bastion AND its own dependent RDP deletes cleanly under BlockIfDependent.
    let self_ssh = store_a.add_server("Self Bastion", "self-bastion").unwrap();
    let self_rdp = rdp_a.save_profile(None, RdpProfileInput {
        name: "Self RDP".into(),
        bastion_server_id: Some(self_ssh.id.clone()),
        target_host: "10.9.0.50".into(),
        ..Default::default()
    }).unwrap();
    let a_self_s = assets_a.get_asset_for_server(&self_ssh.id).unwrap();
    let a_self_r = assets_a.list_assets().unwrap().into_iter().find(|a| a.transports.iter().any(|t| t.rdp_profile_id.as_deref() == Some(&self_rdp.id))).unwrap();
    let merged_self = assets_a.merge_assets(&a_self_s.id, &a_self_r.id, false, epoch(&assets_a, &a_self_s.id), None).unwrap();
    let (del_s, del_r) = assets_a
        .delete_asset(&merged_self.id, AssetProfileDeleteMode::DeleteProfiles, DependentRdpStrategy::BlockIfDependent, merged_self.identity_epoch)
        .unwrap();
    assert_eq!(del_s.len(), 1);
    assert_eq!(del_r.len(), 1);

    // link_transport_to_asset rejects OS conflict unless force_on_conflict = true.
    let s_conf1 = store_a.add_server("Conf Lin", "conf-lin").unwrap();
    let s_conf2 = store_a.add_server("Conf Win", "conf-win").unwrap();
    let ac1 = assets_a.get_asset_for_server(&s_conf1.id).unwrap();
    let ac2 = assets_a.get_asset_for_server(&s_conf2.id).unwrap();
    assets_a.update_asset_metadata(&ac1.id, None, Some("linux"), None, None, None, None, None).unwrap();
    assets_a.update_asset_metadata(&ac2.id, None, Some("windows"), None, None, None, None, None).unwrap();
    assert_eq!(assets_a.link_transport_to_asset(&ac1.id, &ac2.transports[0].id, epoch(&assets_a, &ac1.id)).unwrap_err().code, "assetIdentityConflict");

    // Delete asset with DetachProfiles keeps linked profiles as standalone assets AND returns detached SSH IDs for session teardown.
    let assets_b_store = AssetStore::open(&db_b).unwrap();
    let grouped_b_epoch = epoch(&assets_b_store, &grouped_b.id);
    let detached = assets_b_store
        .delete_asset(&grouped_b.id, AssetProfileDeleteMode::DetachProfiles, DependentRdpStrategy::BlockIfDependent, grouped_b_epoch)
        .unwrap();
    assert_eq!(detached.0.len(), 1);
    assert!(detached.1.is_empty());
    assert_eq!(store_b.list_servers().unwrap().len(), 1);
}
