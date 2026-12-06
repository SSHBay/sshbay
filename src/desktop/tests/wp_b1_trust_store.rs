//! Integration tests for `WP-B1` private host-key trust store, multi-key `known_hosts`,
//! wildcard/`|1|` poisoning rejection (`C-1`), `@revoked` lease enforcement under `@cert-authority`
//! (`C-2`), authoritative rotation + DB-first `staleGeneration` safety + `ADR-008` permission reset (`C-3`, `H-5`).

use base64::Engine;
use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::ssh::{is_valid_account, is_valid_alias, SshAliasBinding};
use sshbay_lib::ssh_discovery::DirectSshConfig;
use sshbay_lib::ssh_hostkey::{known_host_line_fingerprint, verified_fingerprint_from_stderr};
use sshbay_lib::ssh_trust_store::{
    acquire_known_endpoint_lease, append_line_atomic, inspect_endpoint_trust, pin_ssh_host_key,
    pinned_known_hosts_path, rotate_ssh_host_key, PinHostKeyInput, RotateHostKeyInput,
};
use sshbay_lib::storage::{ServerAccess, Store};

fn sample_key_b64(key_type: &str, seed: u8) -> String {
    let mut blob = Vec::new();
    let kt = key_type.as_bytes();
    blob.extend_from_slice(&(kt.len() as u32).to_be_bytes());
    blob.extend_from_slice(kt);
    blob.extend_from_slice(&(32u32).to_be_bytes());
    blob.extend_from_slice(&[seed; 32]);
    base64::engine::general_purpose::STANDARD.encode(blob)
}

#[test]
fn trust_store_enforces_revoked_in_ca_leases_host_key_alias_and_multi_key_known_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let kh_user = dir.path().join("user_known_hosts");
    let b64_1 = sample_key_b64("ssh-ed25519", 7);
    let b64_ca = sample_key_b64("ssh-ed25519", 9);
    let b64_rev_leaf = sample_key_b64("ssh-ed25519", 10);
    let b64_rsa = sample_key_b64("ssh-rsa", 11);
    let b64_ed2 = sample_key_b64("ssh-ed25519", 12);
    let line_1 = format!("my-hka ssh-ed25519 {b64_1}");
    let rev_leaf_line = format!("@revoked web.corp.example ssh-ed25519 {b64_rev_leaf}");
    let line_multi_rsa = format!("[198.51.100.77]:2222 ssh-rsa {b64_rsa}");
    let line_multi_ed = format!("[198.51.100.77]:2222 ssh-ed25519 {b64_ed2}");
    std::fs::write(
        &kh_user,
        format!(
            "@cert-authority *.corp.example ssh-ed25519 {b64_ca}\n\
             {rev_leaf_line}\n\
             @revoked * ssh-ed25519 {b64_1}\n\
             {line_multi_rsa}\n\
             {line_multi_ed}\n"
        ),
    )
    .unwrap();

    // 1. @revoked wins over private pinned_known_hosts and HostKeyAlias entries.
    let binding = SshAliasBinding {
        alias: "hka-node".into(),
        host: "198.51.100.40".into(),
        account: "ops".into(),
        port: 2222,
        known_hosts: vec![kh_user.clone()],
        direct: None,
        proxy_jump: None,
        jump_hops: vec![],
        identity_override: None,
        user_override: None,
        host_key_alias: Some("my-hka".into()),
    };
    append_line_atomic(&pinned_known_hosts_path(dir.path()), &line_1).unwrap();
    assert_eq!(inspect_endpoint_trust(dir.path(), None, &binding).unwrap().status, "revoked");
    assert_eq!(acquire_known_endpoint_lease(dir.path(), &binding).err().unwrap().code, "hostKeyRevoked");

    // 2. @cert-authority preserves host CA trust AND copies @revoked lines into the ephemeral lease (C-2).
    let ca_binding = SshAliasBinding {
        alias: "corp-web".into(),
        host: "web.corp.example".into(),
        account: "ops".into(),
        port: 22,
        known_hosts: vec![kh_user.clone()],
        direct: None,
        proxy_jump: None,
        jump_hops: vec![],
        identity_override: None,
        user_override: None,
        host_key_alias: None,
    };
    let ca_state = inspect_endpoint_trust(dir.path(), None, &ca_binding).unwrap();
    assert_eq!(ca_state.status, "pinned");
    assert!(ca_state.ca_trusted);
    let (ca_lease, _, lease_ca) = acquire_known_endpoint_lease(dir.path(), &ca_binding).unwrap();
    assert!(lease_ca);
    let ca_lease_text = std::fs::read_to_string(&ca_lease.path).unwrap();
    assert!(ca_lease_text.contains(&rev_leaf_line), "ephemeral CA lease MUST retain @revoked lines");

    // 3. Multi-key endpoint (ssh-rsa + ssh-ed25519) exposes ALL pinned fingerprints in trust & lease.
    let multi_binding = SshAliasBinding {
        alias: "multi-node".into(),
        host: "198.51.100.77".into(),
        account: "ops".into(),
        port: 2222,
        known_hosts: vec![kh_user],
        direct: None,
        proxy_jump: None,
        jump_hops: vec![],
        identity_override: None,
        user_override: None,
        host_key_alias: None,
    };
    let fp_rsa = known_host_line_fingerprint(&line_multi_rsa).unwrap();
    let fp_ed = known_host_line_fingerprint(&line_multi_ed).unwrap();
    let multi_state = inspect_endpoint_trust(dir.path(), None, &multi_binding).unwrap();
    assert_eq!(multi_state.status, "pinned");
    assert!(multi_state.fingerprints.contains(&fp_rsa));
    assert!(multi_state.fingerprints.contains(&fp_ed));
    let (_lease, lease_fps, _) = acquire_known_endpoint_lease(dir.path(), &multi_binding).unwrap();
    assert!(lease_fps.contains(&fp_rsa) && lease_fps.contains(&fp_ed));
}

#[tokio::test]
async fn pin_rejects_wildcards_and_hashes_and_rotation_supersedes_user_kh_and_resets_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let srv = store
        .add_server_with_direct(
            "OVH Test",
            "ovh-test",
            Some(DirectSshConfig {
                host: "198.51.100.50".into(),
                user: "ops".into(),
                port: 2222,
                identity_file: None,
                proxy_jump: None,
            }),
        )
        .unwrap();
    // Grant elevated permissions to verify ADR-008 rotation resets them (H-5).
    let srv = store
        .set_access(
            &srv.id,
            srv.generation,
            srv.policy_revision,
            ServerAccess { view: true, guided_actions: true, interactive_shell: true },
        )
        .unwrap();

    let b64_a = sample_key_b64("ssh-ed25519", 1);
    let line_a = format!("[198.51.100.50]:2222 ssh-ed25519 {b64_a}");
    let fp_a = known_host_line_fingerprint(&line_a).unwrap();
    let b64_b = sample_key_b64("ssh-ed25519", 2);
    let line_b = format!("[198.51.100.50]:2222 ssh-ed25519 {b64_b}");
    let fp_b = known_host_line_fingerprint(&line_b).unwrap();

    // C-1: Wildcards, multi-host lists, hashed |1| hosts, trailing tokens, and key-type mismatch MUST fail.
    for poisoned in [
        format!("* ssh-ed25519 {b64_a}"),
        format!("*,[198.51.100.50]:2222 ssh-ed25519 {b64_a}"),
        format!("|1|abc|def ssh-ed25519 {b64_a}"),
        format!("[198.51.100.50]:2222 ssh-ed25519 {b64_a} trailing-comment"),
        format!("[198.51.100.50]:2222 ssh-rsa {b64_a}"),
    ] {
        let err = pin_ssh_host_key(
            dir.path(),
            &db,
            PinHostKeyInput {
                server_id: Some(srv.id.clone()),
                alias: None,
                direct: None,
                expected_fingerprint: fp_a.clone(),
                known_host_line: poisoned,
                verification_method: "independent".into(),
                also_export_to_openssh: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "invalidHostKeyLine");
    }

    // Valid pin succeeds and records provenance.
    let pin = pin_ssh_host_key(
        dir.path(),
        &db,
        PinHostKeyInput {
            server_id: Some(srv.id.clone()),
            alias: None,
            direct: None,
            expected_fingerprint: fp_a.clone(),
            known_host_line: line_a.clone(),
            verification_method: "independent".into(),
            also_export_to_openssh: false,
        },
    )
    .await
    .unwrap();
    assert!(pin.pinned && pin.verification_method == "independent");

    // Silent overwrite via pin_ssh_host_key MUST fail with hostKeyMismatch.
    let err = pin_ssh_host_key(
        dir.path(),
        &db,
        PinHostKeyInput {
            server_id: Some(srv.id.clone()),
            alias: None,
            direct: None,
            expected_fingerprint: fp_b.clone(),
            known_host_line: line_b.clone(),
            verification_method: "tofu".into(),
            also_export_to_openssh: false,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "hostKeyMismatch");

    // C-3.3: Stale generation MUST fail BEFORE touching pinned_known_hosts on disk.
    let stale_err = rotate_ssh_host_key(
        dir.path(),
        &db,
        RotateHostKeyInput {
            server_id: srv.id.clone(),
            generation: srv.generation + 99,
            expected_fingerprint: fp_b.clone(),
            known_host_line: line_b.clone(),
            verification_method: "independent".into(),
            update_openssh_known_hosts: false,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(stale_err.code, "staleGeneration");
    let on_disk_after_stale = std::fs::read_to_string(pinned_known_hosts_path(dir.path())).unwrap();
    assert!(on_disk_after_stale.contains(&b64_a) && !on_disk_after_stale.contains(&b64_b));

    // C-3.1 + H-5: Valid rotation supersedes stale user ~/.ssh/known_hosts even when update_openssh_known_hosts=false,
    // bumps generation + policy_revision + identity_epoch, and resets access_guided & access_shell to false.
    let stale_user_kh = dir.path().join("stale_user_known_hosts");
    std::fs::write(&stale_user_kh, format!("{line_a}\n")).unwrap();
    let asset_before = AssetStore::open(&db).unwrap().get_asset_for_server(&srv.id).unwrap();
    let (rot, _) = rotate_ssh_host_key(
        dir.path(),
        &db,
        RotateHostKeyInput {
            server_id: srv.id.clone(),
            generation: srv.generation,
            expected_fingerprint: fp_b.clone(),
            known_host_line: line_b.clone(),
            verification_method: "independent".into(),
            update_openssh_known_hosts: false,
        },
    )
    .await
    .unwrap();
    assert!(rot.rotated && rot.new_generation == srv.generation + 1);
    let after_srv = store.get_server(&srv.id).unwrap();
    assert_eq!(after_srv.policy_revision, srv.policy_revision + 1);
    assert!(!after_srv.access.guided_actions && !after_srv.access.interactive_shell && after_srv.access.view);
    assert_eq!(
        AssetStore::open(&db).unwrap().get_asset_for_server(&srv.id).unwrap().identity_epoch,
        asset_before.identity_epoch + 1
    );

    // Authoritative private store MUST NOT include the old stale key from stale_user_kh!
    let binding_with_stale_user = SshAliasBinding {
        alias: "ovh-test".into(),
        host: "198.51.100.50".into(),
        account: "ops".into(),
        port: 2222,
        known_hosts: vec![stale_user_kh],
        direct: None,
        proxy_jump: None,
        jump_hops: vec![],
        identity_override: None,
        user_override: None,
        host_key_alias: None,
    };
    let (rot_lease, rot_fps, _) = acquire_known_endpoint_lease(dir.path(), &binding_with_stale_user).unwrap();
    assert_eq!(rot_fps, vec![fp_b]);
    let lease_text = std::fs::read_to_string(&rot_lease.path).unwrap();
    assert!(lease_text.contains(&b64_b) && !lease_text.contains(&b64_a));

    assert!(is_valid_alias("prod-web-01") && !is_valid_alias("../evil"));
    assert!(is_valid_account("ops") && !is_valid_account("bad;user"));
    let stderr = "debug1: Server host certificate: ssh-ed25519-cert-v01@openssh.com SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, serial 7 ID \"edge\"\ndebug1: Host '203.0.113.10' is known and matches the ED25519-CERT host certificate.\n";
    assert_eq!(
        verified_fingerprint_from_stderr(stderr).as_deref(),
        Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    );
}
