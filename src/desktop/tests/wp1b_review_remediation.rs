//! WP-1b review remediation tests: case-only alias edits, expected identity epoch guards,
//! the fail-closed Web Access command policy, probe metadata handling, and Backup v2 identity conflicts.

use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::server_atomic::edit_server_atomic;
use sshbay_lib::storage::{ServerAccess, ServerProfile, Store, VerifiedTarget};

fn bound_server_with_access(store: &Store, name: &str, alias: &str, key: &str) -> ServerProfile {
    let s = store.add_server(name, alias).unwrap();
    let target = VerifiedTarget {
        host_key: format!("SHA256:{key}"),
        machine_id: format!("mid-{key}"),
        account: "ops".into(),
        endpoint: "10.0.0.5:22".into(),
    };
    store.bind_or_check_target(&s.id, &target).unwrap();
    let s = store.get_server(&s.id).unwrap();
    store
        .set_access(&s.id, s.generation, s.policy_revision, ServerAccess { view: true, guided_actions: true, interactive_shell: true })
        .unwrap()
}

#[test]
fn case_only_alias_edit_saves_casing_without_bumping_generation_or_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite3");
    let store = Store::open(&db).unwrap();
    let assets = AssetStore::open(&db).unwrap();
    for (label, atomic) in [("store", false), ("atomic", true)] {
        let s = bound_server_with_access(&store, "Prod Web", &format!("prod-web-{label}"), label);
        let epoch_before = assets.get_asset_for_server(&s.id).unwrap().identity_epoch;
        let new_alias = format!("Prod-Web-{label}");
        let (updated, target_changed) = if atomic {
            let (u, changed, _) = edit_server_atomic(&db, &s.id, s.generation, "Prod Web", &new_alias, s.direct.clone(), None, None).unwrap();
            (u, changed)
        } else {
            store.edit_server(&s.id, s.generation, "Prod Web", &new_alias).unwrap()
        };
        assert!(!target_changed, "{label}: a case-only alias change is not a target change");
        assert_eq!(updated.alias, new_alias, "{label}: the new alias casing must be saved");
        assert_eq!(updated.generation, s.generation, "{label}: generation must not change");
        assert_eq!(updated.policy_revision, s.policy_revision, "{label}: policy revision must not change");
        assert!(updated.target.is_some(), "{label}: the verified target binding must stay");
        assert!(updated.access.guided_actions && updated.access.interactive_shell, "{label}: access must stay");
        assert_eq!(assets.get_asset_for_server(&s.id).unwrap().identity_epoch, epoch_before, "{label}: identity epoch must not change");
    }
}
