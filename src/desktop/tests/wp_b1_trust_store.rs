//! Integration tests for `WP-B1` private host-key trust store, multi-key `known_hosts`,
//! wildcard/`|1|` poisoning rejection (`C-1`), `@revoked` lease enforcement under `@cert-authority`
//! (`C-2`), authoritative rotation + DB-first `staleGeneration` safety + `ADR-008` permission reset (`C-3`, `H-5`).

use base64::Engine;
use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::ssh::{is_valid_account, is_valid_alias, SshAliasBinding};
use sshbay_lib::ssh_discovery::DirectSshConfig;
use sshbay_lib::ssh_hostkey::{
    acquire_pinned_known_hosts, known_host_line_fingerprint, verified_fingerprint_from_stderr,
};
use sshbay_lib::ssh_proxyjump::ResolvedJumpHop;
use sshbay_lib::ssh_trust_resolve::resolve_authoritative_jump_hops_lines;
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

#[test]
fn unified_trust_store_precedence_blocks_superseded_target_ca_and_jump_hop_keys_in_acquire_pinned_known_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let user_kh = dir.path().join("user_known_hosts");
    let private_kh = pinned_known_hosts_path(dir.path());

    let target_old_b64 = sample_key_b64("ssh-ed25519", 21);
    let target_new_b64 = sample_key_b64("ssh-ed25519", 22);
    let old_ca_b64 = sample_key_b64("ssh-ed25519", 23);
    let hop_old_b64 = sample_key_b64("ssh-ed25519", 24);
    let hop_new_b64 = sample_key_b64("ssh-ed25519", 25);
    let rev_extra_b64 = sample_key_b64("ssh-ed25519", 26);

    let target_old_line = format!("[198.51.100.80]:2222 ssh-ed25519 {target_old_b64}");
    let target_new_line = format!("[198.51.100.80]:2222 ssh-ed25519 {target_new_b64}");
    let old_ca_line = format!("@cert-authority [198.51.100.80]:2222 ssh-ed25519 {old_ca_b64}");
    let hop_old_line = format!("bastion.example ssh-ed25519 {hop_old_b64}");
    let hop_new_line = format!("bastion.example ssh-ed25519 {hop_new_b64}");
    let rev_extra_line = format!("@revoked * ssh-ed25519 {rev_extra_b64}");

    let fp_target_old = known_host_line_fingerprint(&target_old_line).unwrap();
    let fp_target_new = known_host_line_fingerprint(&target_new_line).unwrap();

    // User ~/.ssh/known_hosts still retains the superseded target key, a superseded host CA,
    // the superseded ProxyJump hop key, and a global @revoked marker.
    std::fs::write(
        &user_kh,
        format!("{target_old_line}\n{old_ca_line}\n{hop_old_line}\n{rev_extra_line}\n"),
    )
    .unwrap();
    // SSHBay private trust store has rotated both target and jump hop keys (update_openssh_known_hosts = false).
    std::fs::write(&private_kh, format!("{target_new_line}\n{hop_new_line}\n")).unwrap();

    let binding = SshAliasBinding {
        alias: "prod-behind-bastion".into(),
        host: "198.51.100.80".into(),
        account: "ops".into(),
        port: 2222,
        known_hosts: vec![user_kh.clone()],
        direct: None,
        proxy_jump: Some("ops@bastion.example".into()),
        jump_hops: vec![ResolvedJumpHop {
            spec: "ops@bastion.example".into(),
            host: "bastion.example".into(),
            user: "ops".into(),
            port: 22,
            identity_files: vec![],
            identities_only: false,
            known_hosts: vec![user_kh.clone()],
            host_key_alias: None,
        }],
        identity_override: None,
        user_override: None,
        host_key_alias: None,
    };

    // 1. Superseded target key MUST fail closed in acquire_pinned_known_hosts (no fallback to user_kh or old CA).
    let stale_err = acquire_pinned_known_hosts(dir.path(), &binding, &fp_target_old)
        .err()
        .expect("superseded target key must not be trusted via fallback known_hosts");
    assert_eq!(stale_err.code, "hostTrustRequired");

    // 2. Rotated target key succeeds and lease contains ONLY target_new + hop_new + global @revoked.
    let lease = acquire_pinned_known_hosts(dir.path(), &binding, &fp_target_new).unwrap();
    let lease_text = std::fs::read_to_string(&lease.path).unwrap();
    assert!(lease_text.contains(&target_new_b64), "lease must contain rotated target key");
    assert!(lease_text.contains(&hop_new_b64), "lease must contain rotated jump-hop key");
    assert!(lease_text.contains(&rev_extra_line), "lease must preserve global @revoked lines");
    assert!(!lease_text.contains(&target_old_b64), "lease must NOT include superseded target key");
    assert!(!lease_text.contains(&old_ca_b64), "lease must NOT include superseded user_kh CA");
    assert!(!lease_text.contains(&hop_old_b64), "lease must NOT include superseded jump-hop key");

    // 3. Initial connect lease and jump-hop probe resolver enforce identical precedence.
    let (init_lease, init_fps, init_ca) = acquire_known_endpoint_lease(dir.path(), &binding).unwrap();
    assert_eq!(init_fps, vec![fp_target_new.clone()]);
    assert!(!init_ca);
    let init_text = std::fs::read_to_string(&init_lease.path).unwrap();
    assert!(init_text.contains(&hop_new_b64) && !init_text.contains(&hop_old_b64));
    let (hop_lines, _) =
        resolve_authoritative_jump_hops_lines(dir.path(), &binding.jump_hops, &binding.known_hosts).unwrap();
    assert_eq!(hop_lines, vec![hop_new_line]);

    // 4. Global @revoked in user_kh MUST still block a rotated hop key or target key in private_kh.
    std::fs::write(
        &user_kh,
        format!("{target_old_line}\n{hop_old_line}\n@revoked bastion.example ssh-ed25519 {hop_new_b64}\n"),
    )
    .unwrap();
    assert_eq!(
        acquire_pinned_known_hosts(dir.path(), &binding, &fp_target_new).err().unwrap().code,
        "hostKeyRevoked"
    );
    assert_eq!(
        acquire_known_endpoint_lease(dir.path(), &binding).err().unwrap().code,
        "hostKeyRevoked"
    );
}

#[test]
fn unified_trust_store_preserves_fallback_ca_and_revoked_ca_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let user_kh = dir.path().join("user_known_hosts");
    let private_kh = pinned_known_hosts_path(dir.path());
    let ca_b64 = sample_key_b64("ssh-ed25519", 31);
    let cert_fp = "SHA256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
    let ca_line = format!("@cert-authority *.corp.example ssh-ed25519 {ca_b64}");
    std::fs::write(&user_kh, format!("{ca_line}\n")).unwrap();

    let binding = SshAliasBinding {
        alias: "edge-ca".into(),
        host: "app.corp.example".into(),
        account: "ops".into(),
        port: 22,
        known_hosts: vec![user_kh.clone()],
        direct: None,
        proxy_jump: None,
        jump_hops: vec![],
        identity_override: None,
        user_override: None,
        host_key_alias: None,
    };

    // When private_kh has no entry for app.corp.example, fallback user_kh @cert-authority works.
    let lease = acquire_pinned_known_hosts(dir.path(), &binding, cert_fp).unwrap();
    let text = std::fs::read_to_string(&lease.path).unwrap();
    assert!(text.contains(&ca_line));

    // When the CA is marked @revoked in private_kh, fallback user_kh CA MUST fail closed.
    std::fs::write(&private_kh, format!("@revoked * ssh-ed25519 {ca_b64}\n")).unwrap();
    assert_eq!(
        acquire_pinned_known_hosts(dir.path(), &binding, cert_fp).err().unwrap().code,
        "hostKeyRevoked"
    );
    assert_eq!(inspect_endpoint_trust(dir.path(), None, &binding).unwrap().status, "revoked");
}

#[test]
fn non_utf8_pinned_store_reused_alias_symmetry_and_oversized_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let user_kh = dir.path().join("user_known_hosts");
    let private_kh = pinned_known_hosts_path(dir.path());

    let old_b64 = sample_key_b64("ssh-ed25519", 41);
    let new_b64 = sample_key_b64("ssh-ed25519", 42);
    let alias_b64 = sample_key_b64("ssh-ed25519", 43);

    let old_line = format!("198.51.100.91 ssh-ed25519 {old_b64}");
    let new_line = format!("198.51.100.91 ssh-ed25519 {new_b64}");
    let old_fp = known_host_line_fingerprint(&old_line).unwrap();
    let new_fp = known_host_line_fingerprint(&new_line).unwrap();

    // Non-UTF-8 comment bytes in pinned_known_hosts must not cause silent fallback to user_kh.
    let mut raw_private = b"# Windows-1252 comment \xdf\xe4\n".to_vec();
    raw_private.extend_from_slice(format!("{new_line}\n").as_bytes());
    std::fs::write(&private_kh, &raw_private).unwrap();
    std::fs::write(&user_kh, format!("{old_line}\n")).unwrap();

    let binding = SshAliasBinding {
        alias: "reused-alias".into(),
        host: "198.51.100.91".into(),
        account: "ops".into(),
        port: 22,
        known_hosts: vec![user_kh.clone()],
        direct: None,
        proxy_jump: None,
        jump_hops: vec![],
        identity_override: None,
        user_override: None,
        host_key_alias: None,
    };
    assert_eq!(
        acquire_pinned_known_hosts(dir.path(), &binding, &old_fp).err().unwrap().code,
        "hostTrustRequired"
    );
    let lease = acquire_pinned_known_hosts(dir.path(), &binding, &new_fp).unwrap();
    let lease_txt = std::fs::read_to_string(&lease.path).unwrap();
    assert!(lease_txt.contains(&new_b64) && !lease_txt.contains(&old_b64));

    // Reused alias entry in pinned_known_hosts without HostKeyAlias must NOT shadow fallback user_kh
    // asymmetrically between inspect_endpoint_trust and acquire_pinned_known_hosts.
    std::fs::write(&private_kh, format!("reused-alias ssh-ed25519 {alias_b64}\n")).unwrap();
    let trust = inspect_endpoint_trust(dir.path(), None, &binding).unwrap();
    assert_eq!(trust.status, "pinned");
    assert_eq!(trust.fingerprints, vec![old_fp.clone()]);
    let sym_lease = acquire_pinned_known_hosts(dir.path(), &binding, &old_fp).unwrap();
    assert!(std::fs::read_to_string(&sym_lease.path).unwrap().contains(&old_b64));

    // Oversized (> 2 MiB) known_hosts file must fail closed instead of silently skipping revocations.
    let huge_kh = dir.path().join("huge_known_hosts");
    let huge_payload = vec![b'#'; 2 * 1024 * 1024 + 64];
    std::fs::write(&huge_kh, &huge_payload).unwrap();
    let huge_binding = SshAliasBinding {
        known_hosts: vec![huge_kh],
        ..binding
    };
    assert_eq!(
        inspect_endpoint_trust(dir.path(), None, &huge_binding).err().unwrap().code,
        "knownHostsTooLarge"
    );
    assert_eq!(
        acquire_pinned_known_hosts(dir.path(), &huge_binding, &old_fp).err().unwrap().code,
        "knownHostsTooLarge"
    );
}

#[test]
fn malformed_and_invalid_utf8_known_hosts_never_weaken_trust_precedence_or_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let user_kh = dir.path().join("user_known_hosts");
    let private_kh = pinned_known_hosts_path(dir.path());

    let old_b64 = sample_key_b64("ssh-ed25519", 51);
    let new_b64 = sample_key_b64("ssh-ed25519", 52);
    let old_line = format!("198.51.100.95 ssh-ed25519 {old_b64}");
    let new_line = format!("198.51.100.95 ssh-ed25519 {new_b64}");
    let old_fp = known_host_line_fingerprint(&old_line).unwrap();
    let new_fp = known_host_line_fingerprint(&new_line).unwrap();

    let binding = SshAliasBinding {
        alias: "utf8-edge".into(),
        host: "198.51.100.95".into(),
        account: "ops".into(),
        port: 22,
        known_hosts: vec![user_kh.clone()],
        direct: None,
        proxy_jump: None,
        jump_hops: vec![],
        identity_override: None,
        user_override: None,
        host_key_alias: None,
    };

    // 1. Corrupted non-comment line or invalid UTF-8 key data in private pinned_known_hosts
    //    MUST fail closed (`corruptTrustStore`) and NEVER fall back to user_kh.
    std::fs::write(&user_kh, format!("{old_line}\n")).unwrap();
    std::fs::write(&private_kh, b"198.51.100.95 ssh-ed25519 \xff\xfeCORRUPT\n").unwrap();
    assert_eq!(
        inspect_endpoint_trust(dir.path(), None, &binding).err().unwrap().code,
        "corruptTrustStore"
    );
    assert_eq!(
        acquire_pinned_known_hosts(dir.path(), &binding, &old_fp).err().unwrap().code,
        "corruptTrustStore"
    );
    std::fs::write(&private_kh, format!("{new_line}\0extra\n").as_bytes()).unwrap();
    assert_eq!(
        acquire_pinned_known_hosts(dir.path(), &binding, &new_fp).err().unwrap().code,
        "corruptTrustStore"
    );

    // 2. Bare `\r` smuggling `@revoked` after a `#` comment MUST still enforce revocation.
    let _ = std::fs::remove_file(&private_kh);
    let mut cr_smuggled = b"# benign comment\r".to_vec();
    cr_smuggled.extend_from_slice(format!("@revoked * ssh-ed25519 {old_b64}\n{old_line}\n").as_bytes());
    std::fs::write(&user_kh, &cr_smuggled).unwrap();
    assert_eq!(inspect_endpoint_trust(dir.path(), None, &binding).unwrap().status, "revoked");
    assert_eq!(
        acquire_pinned_known_hosts(dir.path(), &binding, &old_fp).err().unwrap().code,
        "hostKeyRevoked"
    );

    // 3. Malformed / truncated `@revoked` directive MUST fail closed (`malformedRevokedEntry`).
    std::fs::write(&user_kh, format!("@revoked * ssh-ed25519 !!!not-base64!!!\n{old_line}\n")).unwrap();
    assert_eq!(
        inspect_endpoint_trust(dir.path(), None, &binding).err().unwrap().code,
        "malformedRevokedEntry"
    );
    assert_eq!(
        acquire_pinned_known_hosts(dir.path(), &binding, &old_fp).err().unwrap().code,
        "malformedRevokedEntry"
    );

    // 4. Invalid UTF-8 in a `@revoked` host pattern or 12 KiB trailing comment still revokes globally
    //    and canonicalizes every leased line to pure printable ASCII well under OpenSSH's 8192-byte cap.
    let other_rev_b64 = sample_key_b64("ssh-ed25519", 53);
    let long_comment = vec![b'x'; 12 * 1024];
    let mut fallback_bytes = Vec::new();
    fallback_bytes.extend_from_slice(b"@revoked host\xff.bad ssh-ed25519 ");
    fallback_bytes.extend_from_slice(other_rev_b64.as_bytes());
    fallback_bytes.extend_from_slice(b" \xdf\xe4");
    fallback_bytes.extend_from_slice(&long_comment);
    fallback_bytes.push(b'\n');
    fallback_bytes.extend_from_slice(old_line.as_bytes());
    fallback_bytes.extend_from_slice(b" trailing-\xff-comment-");
    fallback_bytes.extend_from_slice(&long_comment);
    fallback_bytes.push(b'\n');
    std::fs::write(&user_kh, &fallback_bytes).unwrap();

    let lease = acquire_pinned_known_hosts(dir.path(), &binding, &old_fp).unwrap();
    let lease_txt = std::fs::read_to_string(&lease.path).unwrap();
    assert!(lease_txt.contains(&format!("198.51.100.95 ssh-ed25519 {old_b64}")));
    assert!(lease_txt.contains(&format!("@revoked * ssh-ed25519 {other_rev_b64}")));
    for l in lease_txt.lines() {
        assert!(l.len() < 4096, "canonical lease line must stay under OpenSSH SSH_MAX_LINE: len={}", l.len());
        assert!(l.is_ascii(), "canonical lease line must be strict ASCII: {l}");
    }
}
