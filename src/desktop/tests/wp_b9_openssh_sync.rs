//! Integration tests for ADR-009 / Decision 1A Managed OpenSSH Config Integration (`WP-B9`).
//! Runs strictly in disposable temp directories; never touches the user's real `~/.ssh`.

use sshbay_lib::error::AppError;
use sshbay_lib::ssh_config_export::{
    apply_sync_in, get_sync_status_in, preview_sync_in, remove_sync_in, verify_effective_with_ssh_g,
};
use sshbay_lib::ssh_discovery::{discover_in_ssh_dir_pub, DirectSshConfig};
use sshbay_lib::storage::Store;
use std::collections::HashSet;
use std::fs;

#[test]
fn preview_apply_conflict_external_edit_rollback_and_remove_work_in_tempdir() {
    let dir = tempfile::tempdir().unwrap();
    let ssh_dir = dir.path().join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let orig_cfg = "# User comment\nHost existing-vps\n  HostName 198.51.100.2\n  User admin\n\nHost *\n  ServerAliveInterval 60\n";
    fs::write(ssh_dir.join("config"), orig_cfg).unwrap();

    let store = Store::open(dir.path().join("control.sqlite3")).unwrap();
    store
        .add_server_with_direct(
            "Edge Direct",
            "edge-direct",
            Some(DirectSshConfig {
                host: "203.0.113.40".into(),
                user: "ops".into(),
                port: 2222,
                identity_file: Some("~/.ssh/id_ed25519".into()),
                proxy_jump: Some("bastion".into()),
            }),
        )
        .unwrap();

    let prev = preview_sync_in(&ssh_dir, &store).unwrap();
    assert!(prev.needs_include_approval);
    assert!(prev.conflicts.is_empty());
    assert_eq!(prev.exported_aliases, vec!["edge-direct"]);
    assert!(prev.config_diff.contains("+Include config.d/sshbay.conf"));

    // Must fail closed without explicit one-time Include approval.
    assert_eq!(
        apply_sync_in(&ssh_dir, &store, false, false, |_, _| Ok(()))
            .unwrap_err()
            .code,
        "includeApprovalRequired"
    );

    // Simulated ssh -G failure triggers full rollback.
    let rb_err = apply_sync_in(&ssh_dir, &store, true, false, |_, _| {
        Err(AppError::conflict("sshConfigValidationFailed", "simulated failure"))
    })
    .unwrap_err();
    assert_eq!(rb_err.code, "sshConfigValidationFailed");
    assert_eq!(fs::read_to_string(ssh_dir.join("config")).unwrap(), orig_cfg);
    assert!(!ssh_dir.join("config.d").join("sshbay.conf").exists());

    // Real ssh -G verification + apply succeeds and preserves user config below Include.
    let applied = apply_sync_in(&ssh_dir, &store, true, false, verify_effective_with_ssh_g).unwrap();
    assert!(applied.include_added);
    assert_eq!(applied.exported_aliases, vec!["edge-direct"]);
    let updated_cfg = fs::read_to_string(ssh_dir.join("config")).unwrap();
    assert!(updated_cfg.starts_with("# Managed by SSHBay (ADR-009)"));
    assert!(updated_cfg.contains("Host *\n  ServerAliveInterval 60"));
    assert!(ssh_dir.join("config.sshbay.bak").is_file());

    // External modification detection blocks silent overwrite until confirmed.
    fs::write(ssh_dir.join("config.d/sshbay.conf"), "# hand edited\n").unwrap();
    let st = get_sync_status_in(&ssh_dir, &store).unwrap();
    assert!(st.external_modified);
    assert_eq!(
        apply_sync_in(&ssh_dir, &store, true, false, |_, _| Ok(()))
            .unwrap_err()
            .code,
        "externalConfigModified"
    );

    // Nested Include conflict detection fails closed with 409 aliasConflictInSshConfig.
    fs::create_dir_all(ssh_dir.join("extra.d")).unwrap();
    fs::write(
        ssh_dir.join("extra.d/team.conf"),
        "Host nested-user-alias\n  HostName 198.51.100.77\n  User team\n",
    )
    .unwrap();
    let with_nested = format!("Include extra.d/*.conf\n{updated_cfg}");
    fs::write(ssh_dir.join("config"), &with_nested).unwrap();
    store
        .add_server_with_direct(
            "Nested Conflict Host",
            "nested-user-alias",
            Some(DirectSshConfig {
                host: "203.0.113.99".into(),
                user: "ops".into(),
                port: 22,
                identity_file: None,
                proxy_jump: None,
            }),
        )
        .unwrap();
    assert_eq!(
        apply_sync_in(&ssh_dir, &store, true, true, |_, _| Ok(()))
            .unwrap_err()
            .code,
        "aliasConflictInSshConfig"
    );

    // Complete removal strips Include + deletes drop-in, preserving user config lines,
    // and backs up externally modified sshbay.conf to sshbay.conf.bak.
    fs::write(ssh_dir.join("config"), &updated_cfg).unwrap();
    let rem = remove_sync_in(&ssh_dir, &store, true).unwrap();
    assert!(rem.removed_drop_in && rem.removed_include);
    assert!(!ssh_dir.join("config.d/sshbay.conf").exists());
    assert!(ssh_dir.join("config.d/sshbay.conf.bak").is_file());
    assert_eq!(fs::read_to_string(ssh_dir.join("config")).unwrap(), orig_cfg);
    assert!(!get_sync_status_in(&ssh_dir, &store).unwrap().include_present);
}

#[test]
fn managed_drop_in_entries_are_flagged_in_ssh_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let ssh_dir = dir.path().join(".ssh");
    fs::create_dir_all(ssh_dir.join("config.d")).unwrap();
    fs::write(
        ssh_dir.join("config"),
        "Include config.d/sshbay.conf\n\nHost user-vps\n  HostName 198.51.100.5\n",
    )
    .unwrap();
    fs::write(
        ssh_dir.join("config.d/sshbay.conf"),
        "Host managed-vps\n  HostName 203.0.113.8\n  User ops\n",
    )
    .unwrap();
    let discovered = discover_in_ssh_dir_pub(&ssh_dir, &HashSet::new());
    let managed = discovered.iter().find(|h| h.alias == "managed-vps").unwrap();
    let user = discovered.iter().find(|h| h.alias == "user-vps").unwrap();
    assert!(managed.managed_by_sshbay);
    assert!(!user.managed_by_sshbay);
}

#[test]
fn conditional_include_wildcard_conflicts_ipv6_spaces_and_empty_syntax_verify() {
    let dir = tempfile::tempdir().unwrap();
    let ssh_dir = dir.path().join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();

    // Conditional Include inside a Host block must NOT count as global top-of-file Include.
    let cond_cfg = "Host prod-*\n  User shadow\n  Include config.d/sshbay.conf\n";
    fs::write(ssh_dir.join("config"), cond_cfg).unwrap();
    let store = Store::open(dir.path().join("control.sqlite3")).unwrap();

    // Empty Direct list still runs ssh -G syntax check and succeeds cleanly.
    let prev_empty = preview_sync_in(&ssh_dir, &store).unwrap();
    assert!(prev_empty.needs_include_approval);
    let empty_applied = apply_sync_in(&ssh_dir, &store, true, false, verify_effective_with_ssh_g).unwrap();
    assert!(empty_applied.exported_aliases.is_empty());

    // Wildcard shadowing (Host prod-*) + case-insensitive alias conflicts fail closed.
    let srv_wild = store
        .add_server_with_direct(
            "Prod Wildcard",
            "PROD-WEB",
            Some(DirectSshConfig {
                host: "203.0.113.55".into(),
                user: "ops".into(),
                port: 22,
                identity_file: None,
                proxy_jump: None,
            }),
        )
        .unwrap();
    let prev_wild = preview_sync_in(&ssh_dir, &store).unwrap();
    assert_eq!(prev_wild.conflicts.len(), 1);
    assert_eq!(
        apply_sync_in(&ssh_dir, &store, true, false, verify_effective_with_ssh_g)
            .unwrap_err()
            .code,
        "aliasConflictInSshConfig"
    );
    store.delete_server(&srv_wild.id, srv_wild.generation).unwrap();

    // Bracketed IPv6 + IdentityFile with spaces + ProxyJump verified by real ssh.exe -G.
    let key_dir = dir.path().join("my ssh keys");
    fs::create_dir_all(&key_dir).unwrap();
    let key_file = key_dir.join("id_ed25519");
    fs::write(&key_file, "placeholder").unwrap();
    store
        .add_server_with_direct(
            "IPv6 Spaced Key",
            "ipv6-edge",
            Some(DirectSshConfig {
                host: "[2001:db8::42]".into(),
                user: "ops".into(),
                port: 2202,
                identity_file: Some(key_file.to_string_lossy().into_owned()),
                proxy_jump: Some("bastion.example".into()),
            }),
        )
        .unwrap();
    let applied = apply_sync_in(&ssh_dir, &store, true, false, verify_effective_with_ssh_g).unwrap();
    assert_eq!(applied.exported_aliases, vec!["ipv6-edge"]);
    let drop_text = fs::read_to_string(ssh_dir.join("config.d/sshbay.conf")).unwrap();
    assert!(drop_text.contains("HostName 2001:db8::42"));
    assert!(drop_text.contains("IdentityFile \""));
    assert!(drop_text.contains("IdentitiesOnly yes"));
    assert!(drop_text.contains("ProxyJump bastion.example"));
}

#[test]
fn rejects_unsafe_identity_chars_and_reparse_paths() {
    let dir = tempfile::tempdir().unwrap();
    let ssh_dir = dir.path().join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let store = Store::open(dir.path().join("control.sqlite3")).unwrap();

    // Inject '#' in IdentityFile directly in DB to verify export rejects unsafe OpenSSH tokens.
    let bad = store
        .add_server_with_direct(
            "Bad Key",
            "bad-key-srv",
            Some(DirectSshConfig {
                host: "203.0.113.10".into(),
                user: "ops".into(),
                port: 22,
                identity_file: Some("C:\\keys\\id#comment".into()),
                proxy_jump: None,
            }),
        )
        .unwrap();
    assert_eq!(preview_sync_in(&ssh_dir, &store).unwrap_err().code, "invalidIdentityFile");
    store.delete_server(&bad.id, bad.generation).unwrap();

    // Non-file at config.sshbay.bak (directory in place of file) fails closed upfront.
    fs::create_dir_all(ssh_dir.join("config.sshbay.bak")).unwrap();
    assert_eq!(get_sync_status_in(&ssh_dir, &store).unwrap_err().code, "unsafeSshConfigPath");
}
