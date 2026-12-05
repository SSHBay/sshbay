//! WP-1b review remediation tests for RDP launches: a profile edited, deleted or stopped while its
//! launch is in flight must not start the Remote Desktop client with the old target. %SystemRoot%
//! points at a folder under the Cargo test directory whose System32\mstsc.exe is a copy of
//! whoami.exe, so these tests never open a real Remote Desktop window.

#![cfg(windows)]

use serde_json::{json, Value};
use sshbay_lib::extensions::{ExtensionContext, ExtensionDescriptor, RdpLaunchAugment, SshbayExtension};
use sshbay_lib::rdp_types::{RdpProfile, RdpProfileInput};
use sshbay_lib::state::AppState;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};

type MidLaunch = Box<dyn FnOnce(&AppState, &RdpProfile) + Send>;

/// Runs one action inside the launch, after the profile was read and before the client starts.
#[derive(Default)]
struct MidLaunchExt {
    state: OnceLock<Weak<AppState>>,
    action: Mutex<Option<MidLaunch>>,
}

impl SshbayExtension for MidLaunchExt {
    fn descriptor(&self, _ctx: &ExtensionContext) -> ExtensionDescriptor {
        ExtensionDescriptor { id: "mid-launch".into(), name: "Mid Launch".into(), version: "0.0.1".into(), capabilities: json!({}) }
    }

    fn augment_rdp_launch(&self, _ctx: &ExtensionContext, profile: &RdpProfile) -> Option<RdpLaunchAugment> {
        let state = self.state.get().and_then(Weak::upgrade).expect("state registered");
        if let Some(action) = self.action.lock().unwrap().take() {
            action(&state, profile);
        }
        None
    }
}

/// Points %SystemRoot% at a folder whose System32\mstsc.exe is a copy of whoami.exe.
fn use_fake_rdp_client() {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let real = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("fake-sysroot-{}", std::process::id()));
        std::fs::create_dir_all(root.join("System32")).unwrap();
        std::fs::copy(real.join("System32").join("whoami.exe"), root.join("System32").join("mstsc.exe")).unwrap();
        std::env::set_var("SystemRoot", &root);
        root
    });
}

fn profile_input(name: &str, host: &str) -> RdpProfileInput {
    serde_json::from_value(json!({ "name": name, "targetHost": host, "targetPort": 3389 })).unwrap()
}

struct Harness {
    _dir: tempfile::TempDir,
    state: Arc<AppState>,
    ext: Arc<MidLaunchExt>,
    profile_id: String,
}

fn harness() -> Harness {
    use_fake_rdp_client();
    let dir = tempfile::tempdir().unwrap();
    let ext = Arc::new(MidLaunchExt::default());
    let state = AppState::initialize_in_dir(dir.path().to_path_buf(), dir.path().join("web"), None, vec![ext.clone()]).unwrap();
    assert!(ext.state.set(Arc::downgrade(&state)).is_ok());
    let (profile, _) = state.rdp_store.save_profile_with_change(None, profile_input("Jump desktop", "10.0.0.9")).unwrap();
    Harness { _dir: dir, state, ext, profile_id: profile.id }
}

impl Harness {
    fn during_launch(&self, action: impl FnOnce(&AppState, &RdpProfile) + Send + 'static) {
        *self.ext.action.lock().unwrap() = Some(Box::new(action));
    }

    async fn launch(&self) -> Result<Value, (u16, String)> {
        self.state
            .rdp
            .launch(&self.profile_id)
            .await
            .map(|info| serde_json::to_value(info).unwrap())
            .map_err(|e| (e.status, e.code))
    }

    async fn assert_refused(&self, code: &str, what: &str) {
        match self.launch().await {
            Ok(v) => panic!("{what}: the client started anyway with {v}"),
            Err((status, c)) => assert_eq!((status, c.as_str()), (409, code), "{what}"),
        }
        assert!(self.state.rdp.list_sessions().is_empty(), "{what}: no session may be registered");
    }
}

#[tokio::test]
async fn a_launch_with_no_change_starts_the_client() {
    let h = harness();
    let info = h.launch().await.expect("an unchanged profile launches");
    assert_eq!(info["targetHost"], "10.0.0.9");
}

#[tokio::test]
async fn an_edit_saved_during_launch_stops_the_launch_before_the_client_starts() {
    let h = harness();
    h.during_launch(|state, profile| {
        let (saved, changed) =
            state.rdp_store.save_profile_with_change(Some(&profile.id), profile_input(&profile.name, "10.0.0.10")).unwrap();
        assert!(changed, "a new target host is a routing change");
        state.rdp.stop_for_profile(&saved.id); // what save_rdp_profile does after a routing change
    });
    h.assert_refused("rdpLaunchCancelled", "edit and stop during launch").await;
}

#[tokio::test]
async fn a_routing_change_the_launch_was_not_told_about_still_stops_it() {
    let h = harness();
    h.during_launch(|state, profile| {
        state.rdp_store.save_profile_with_change(Some(&profile.id), profile_input(&profile.name, "10.0.0.10")).unwrap();
    });
    h.assert_refused("rdpLaunchCancelled", "routing edit without a stop").await;

    let h = harness();
    h.during_launch(|state, profile| {
        state.rdp_store.save_profile_with_change(Some(&profile.id), profile_input(&profile.name, "127.0.0.1")).unwrap();
    });
    h.assert_refused("loopbackTargetRequiresEdit", "edit to a loopback target without a bastion").await;
}

#[tokio::test]
async fn a_profile_deleted_during_launch_never_starts_the_client() {
    let h = harness();
    h.during_launch(|state, profile| {
        state.rdp.stop_for_profile(&profile.id); // what delete_rdp_profile does before deleting
        assert!(state.rdp_store.delete_profile(&profile.id).unwrap());
    });
    h.assert_refused("rdpLaunchCancelled", "delete during launch").await;
}

#[tokio::test]
async fn rdp_launch_fails_closed_when_identity_profile_is_missing_or_wrong_kind() {
    let h = harness();
    let rdp_id = h
        .state
        .identity_store
        .save(
            None,
            serde_json::from_value(json!({
                "name": "Admin RDP",
                "kind": "rdp",
                "username": "corp-admin",
                "domain": "CORP",
                "authMode": "restrictedAdmin"
            }))
            .unwrap(),
        )
        .unwrap();
    let ssh_id = h
        .state
        .identity_store
        .save(
            None,
            serde_json::from_value(json!({
                "name": "Ops SSH",
                "kind": "ssh",
                "username": "ops",
                "authMode": "agent"
            }))
            .unwrap(),
        )
        .unwrap();

    // Valid RDP identity launches successfully.
    let (valid_prof, _) = h
        .state
        .rdp_store
        .save_profile_with_change(
            None,
            serde_json::from_value(json!({
                "name": "Valid Id RDP",
                "targetHost": "10.0.0.23",
                "targetPort": 3389,
                "username": "fallback-user",
                "identityProfileId": rdp_id.id
            }))
            .unwrap(),
        )
        .unwrap();
    let info = h.state.rdp.launch(&valid_prof.id).await.unwrap();
    assert_eq!(info.target_host, "10.0.0.23");
    h.state.rdp.stop_for_profile(&valid_prof.id);

    // Mutating the referenced identity to kind = 'ssh' fails closed at launch with 409 invalidIdentityProfile.
    let conn = sshbay_lib::storage_v4::open_hardened_connection_v4(h.state.store.db_path()).unwrap();
    conn.execute(
        "UPDATE rdp_profiles SET identity_profile_id = ?1 WHERE id = ?2",
        rusqlite::params![&ssh_id.id, &valid_prof.id],
    )
    .unwrap();
    let err = h.state.rdp.launch(&valid_prof.id).await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (409, "invalidIdentityProfile"));

    // Pointing at a deleted / missing identity profile fails closed at launch with 409 invalidIdentityProfile
    // instead of falling back to legacy credentials or dropping security flags.
    conn.execute(
        "UPDATE rdp_profiles SET identity_profile_id = ?1 WHERE id = ?2",
        rusqlite::params![&rdp_id.id, &valid_prof.id],
    )
    .unwrap();
    conn.execute("DELETE FROM identity_profiles WHERE id = ?1", [&rdp_id.id]).unwrap();
    let err = h.state.rdp.launch(&valid_prof.id).await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (409, "invalidIdentityProfile"));
}
