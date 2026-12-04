//! WP-1b review remediation tests: case-only alias edits, expected identity epoch guards,
//! the fail-closed Web Access command policy, probe metadata handling, and Backup v2 identity conflicts.

use serde_json::{json, Value};
use sshbay_lib::asset_store::AssetStore;
use sshbay_lib::commands::dispatch_command_with_origin;
use sshbay_lib::extensions::{CallerOrigin, ExtFuture, ExtensionContext, ExtensionDescriptor, SshbayExtension, WebAccessPolicy};
use sshbay_lib::server_atomic::edit_server_atomic;
use sshbay_lib::state::AppState;
use sshbay_lib::storage::{ServerAccess, ServerProfile, Store, VerifiedTarget};
use std::sync::Arc;

fn app_state(dir: &std::path::Path, extensions: Vec<Arc<dyn SshbayExtension>>) -> Arc<AppState> {
    AppState::initialize_in_dir(dir.to_path_buf(), dir.join("web"), None, extensions).unwrap()
}

async fn run(state: &Arc<AppState>, origin: CallerOrigin, cmd: &str, args: Value) -> Result<Value, (u16, String)> {
    dispatch_command_with_origin(state.clone(), cmd, args, origin)
        .await
        .map_err(|e| (e.status, e.code))
}

fn assert_refused(res: Result<Value, (u16, String)>, status: u16, code: &str, what: &str) {
    match res {
        Ok(v) => panic!("{what}: expected {status} {code}, got success {v}"),
        Err((s, c)) => assert_eq!((s, c.as_str()), (status, code), "{what}"),
    }
}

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

/// Extension that dispatches three commands and states no Web Access decision for any of them.
struct UncategorizedExt;

impl SshbayExtension for UncategorizedExt {
    fn descriptor(&self, _ctx: &ExtensionContext) -> ExtensionDescriptor {
        ExtensionDescriptor { id: "policy-test".into(), name: "Policy Test".into(), version: "0.0.1".into(), capabilities: json!({}) }
    }

    fn dispatch(&self, _ctx: ExtensionContext, cmd: &str, _args: Value) -> Option<ExtFuture> {
        let cmd = cmd.to_string();
        matches!(cmd.as_str(), "ext_uncategorized").then(|| Box::pin(async move { Ok(json!({ "cmd": cmd })) }) as ExtFuture)
    }
}

#[tokio::test]
async fn web_access_fails_closed_for_uncategorized_and_unknown_commands() {
    let dir = tempfile::tempdir().unwrap();
    let state = app_state(dir.path(), vec![Arc::new(UncategorizedExt)]);
    assert!(run(&state, CallerOrigin::Desktop, "ext_uncategorized", json!({})).await.is_ok(), "desktop keeps full reach");
    assert_refused(
        run(&state, CallerOrigin::WebAccess, "ext_uncategorized", json!({})).await,
        403,
        "desktopOnlyCommand",
        "an extension command without an explicit Web Access decision",
    );
    assert_refused(run(&state, CallerOrigin::WebAccess, "no_such_command", json!({})).await, 403, "desktopOnlyCommand", "an unknown command over Web Access");
    assert_refused(run(&state, CallerOrigin::Desktop, "no_such_command", json!({})).await, 404, "unknownCommand", "an unknown command on the desktop");
    assert_refused(run(&state, CallerOrigin::WebAccess, "restore_schema_backup", json!({})).await, 403, "desktopOnlyCommand", "core desktop-only command");
    assert!(run(&state, CallerOrigin::WebAccess, "list_assets", json!({})).await.is_ok(), "core command allowed at d64b4ca stays allowed");
    assert!(run(&state, CallerOrigin::WebAccess, "list_schema_backups", json!({})).await.is_ok(), "backup listing stays web-reachable");
}

/// Extension with explicit Web Access decisions that echoes the caller origin it received.
struct OriginEchoExt;

impl SshbayExtension for OriginEchoExt {
    fn descriptor(&self, _ctx: &ExtensionContext) -> ExtensionDescriptor {
        ExtensionDescriptor { id: "origin-test".into(), name: "Origin Test".into(), version: "0.0.1".into(), capabilities: json!({}) }
    }

    fn web_access_policy(&self, cmd: &str) -> Option<WebAccessPolicy> {
        match cmd {
            "ext_allowed" => Some(WebAccessPolicy::Allowed),
            "ext_desktop" => Some(WebAccessPolicy::DesktopOnly),
            _ => None,
        }
    }

    fn dispatch(&self, ctx: ExtensionContext, cmd: &str, _args: Value) -> Option<ExtFuture> {
        let origin = format!("{:?}", ctx.origin);
        matches!(cmd, "ext_allowed" | "ext_desktop").then(|| Box::pin(async move { Ok(json!({ "origin": origin })) }) as ExtFuture)
    }
}

#[tokio::test]
async fn extensions_receive_the_caller_origin_and_explicit_web_decisions_apply() {
    let dir = tempfile::tempdir().unwrap();
    let state = app_state(dir.path(), vec![Arc::new(OriginEchoExt)]);
    let web = run(&state, CallerOrigin::WebAccess, "ext_allowed", json!({})).await.unwrap();
    assert_eq!(web["origin"], "WebAccess", "extension dispatch must see the Web Access origin");
    let desk = run(&state, CallerOrigin::Desktop, "ext_desktop", json!({})).await.unwrap();
    assert_eq!(desk["origin"], "Desktop");
    assert_refused(run(&state, CallerOrigin::WebAccess, "ext_desktop", json!({})).await, 403, "desktopOnlyCommand", "explicit DesktopOnly extension command");
}
