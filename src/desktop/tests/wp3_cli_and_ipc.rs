#![cfg(windows)]

use serde_json::{json, Value};
use sshbay_lib::acl::current_user_sid_string;
use sshbay_lib::automation_crypto::{
    canonical_json_bytes, compute_client_request_mac, decode_client_token, generate_client_key,
    generate_nonce_hex, validate_nonce_hex,
};
use sshbay_lib::automation_pipe_client::{pipe_pair_client, AutomationClientConnection};
use sshbay_lib::automation_pipe_win::{
    create_private_named_pipe_server, read_pipe_dacl_sddl, ServerExePolicy,
};
use sshbay_lib::automation_types::{
    exit_codes, AutomationConfig, AutomationScope, ClientKind, ClientWireFrame, ServerWireFrame,
    AUTOMATION_PROTOCOL_VERSION,
};
use sshbay_lib::backup::export_workspace_backup;
use sshbay_lib::power::{apply_power_action_with_probe, classify_power_message};
use sshbay_lib::state::AppState;
use sshbay_lib::storage::ServerAccess;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ClientOptions;

async fn setup_test_state(dir: &std::path::Path, enable: bool) -> Arc<AppState> {
    let state = AppState::initialize_in_dir(dir.to_path_buf(), dir.to_path_buf(), None, Vec::new()).unwrap();
    if enable {
        let cfg = AutomationConfig { enabled: true, allow_pro_mcp: true, ..Default::default() };
        state.automation.mark_ready(state.clone(), true);
        state.automation.set_config(state.clone(), cfg).await.unwrap();
    }
    state
}

#[tokio::test]
async fn named_pipe_dacl_is_protected_user_only_and_blocks_squatter() {
    let sid = current_user_sid_string().unwrap();
    let pipe_name = format!(r"\\.\pipe\sshbay-test-dacl-{}", uuid::Uuid::new_v4().simple());
    let first = create_private_named_pipe_server(&pipe_name, true).unwrap();
    let sddl = read_pipe_dacl_sddl(&first).unwrap();
    assert!(sddl.starts_with("D:P("), "Pipe DACL must be protected: {sddl}");
    assert_eq!(
        sddl.matches('(').count(),
        1,
        "Pipe DACL must contain exactly one ACE (current user only): {sddl}"
    );
    let raw_trustee = format!(";;;{sid})");
    let is_local_admin_alias = sid.starts_with("S-1-5-21-") && sid.ends_with("-500") && sddl.contains(";;;LA)");
    assert!(
        sddl.contains(&raw_trustee) || is_local_admin_alias,
        "Pipe DACL must grant current user SID {sid}: {sddl}"
    );
    assert!(!sddl.contains(";;;WD)"), "Pipe DACL must block Everyone: {sddl}");
    assert!(!sddl.contains(";;;AU)"), "Pipe DACL must block Authenticated Users: {sddl}");
    assert!(!sddl.contains(";;;BU)"), "Pipe DACL must block Builtin Users: {sddl}");
    assert!(!sddl.contains(";;;AN)"), "Pipe DACL must block Anonymous: {sddl}");

    // FILE_FLAG_FIRST_PIPE_INSTANCE must reject a second creator while the pipe exists.
    assert!(create_private_named_pipe_server(&pipe_name, true).is_err());
    drop(first);
}

#[tokio::test]
async fn layer1_and_layer2_server_auth_reject_impersonator_before_sending_requests() {
    let dir = tempfile::tempdir().unwrap();
    let state = setup_test_state(dir.path(), true).await;
    let issued = state
        .automation
        .issue_cli_script_token(
            "strict-check",
            "Strict Check",
            &[AutomationScope::ReadInventory],
            &[],
            &[],
            Some(30),
            None,
        )
        .unwrap();
    let key = decode_client_token(&issued.token).unwrap();

    // Layer 1: ProductionStrict rejects test-harness binary because it is not sshbay.exe.
    let err = AutomationClientConnection::connect(
        state.automation.pipe_name(),
        ClientKind::Cli,
        "strict-check",
        &key,
        ServerExePolicy::ProductionStrict,
    )
    .await
    .err()
    .expect("ProductionStrict must reject non-sshbay.exe server");
    assert_eq!(err.code, "pipeServerIdentityMismatch");

    // Layer 2: Rogue fake pipe server sends forged challenge MAC -> client aborts BEFORE sending any Request!
    let rogue_pipe = format!(r"\\.\pipe\sshbay-rogue-{}", uuid::Uuid::new_v4().simple());
    let rogue_srv = create_private_named_pipe_server(&rogue_pipe, true).unwrap();
    let received_second_frame = Arc::new(AtomicBool::new(false));
    let flag = received_second_frame.clone();
    let rogue_task = tokio::spawn(async move {
        if rogue_srv.connect().await.is_err() {
            return;
        }
        let (r, mut w) = tokio::io::split(rogue_srv);
        let mut br = BufReader::new(r);
        let mut first = String::new();
        let _ = br.read_line(&mut first).await;
        let forged = ServerWireFrame::Challenge {
            protocol_version: AUTOMATION_PROTOCOL_VERSION,
            server_nonce_hex: generate_nonce_hex(),
            server_mac_hex: "00".repeat(32),
            lifecycle_epoch: 1,
        };
        let mut out = serde_json::to_vec(&forged).unwrap();
        out.push(b'\n');
        let _ = w.write_all(&out).await;
        let _ = w.flush().await;
        let mut second = String::new();
        if br.read_line(&mut second).await.unwrap_or(0) > 0 {
            flag.store(true, Ordering::SeqCst);
        }
    });

    let err2 = AutomationClientConnection::connect(
        &rogue_pipe,
        ClientKind::Cli,
        "strict-check",
        &key,
        ServerExePolicy::DevOrTest,
    )
    .await
    .err()
    .expect("Client must reject forged server challenge MAC");
    assert_eq!(err2.code, "pipeServerAuthFailed");
    let _ = rogue_task.await;
    assert!(
        !received_second_frame.load(Ordering::SeqCst),
        "Client must NOT transmit any authenticated request after failed server MAC"
    );

    // Same Layer 2 check during pairing: rogue server sending forged server_pair_mac_hex is rejected before PairConfirm!
    let rogue_pair_pipe = format!(r"\\.\pipe\sshbay-rogue-pair-{}", uuid::Uuid::new_v4().simple());
    let rogue_pair_srv = create_private_named_pipe_server(&rogue_pair_pipe, true).unwrap();
    let pair_got_confirm = Arc::new(AtomicBool::new(false));
    let pair_flag = pair_got_confirm.clone();
    let rogue_pair_task = tokio::spawn(async move {
        if rogue_pair_srv.connect().await.is_err() {
            return;
        }
        let (r, mut w) = tokio::io::split(rogue_pair_srv);
        let mut br = BufReader::new(r);
        let mut first = String::new();
        let _ = br.read_line(&mut first).await;
        let forged = ServerWireFrame::PairChallenge {
            protocol_version: AUTOMATION_PROTOCOL_VERSION,
            server_nonce_hex: generate_nonce_hex(),
            server_pair_mac_hex: "ff".repeat(32),
        };
        let mut out = serde_json::to_vec(&forged).unwrap();
        out.push(b'\n');
        let _ = w.write_all(&out).await;
        let _ = w.flush().await;
        let mut second = String::new();
        if br.read_line(&mut second).await.unwrap_or(0) > 0 {
            pair_flag.store(true, Ordering::SeqCst);
        }
    });

    let err3 = pipe_pair_client(
        &rogue_pair_pipe,
        ClientKind::Cli,
        "pair-target",
        "sbp_0123456789abcdef0123456789abcdef",
        ServerExePolicy::DevOrTest,
    )
    .await
    .expect_err("Pairing must fail on forged server_pair_mac_hex");
    assert_eq!(err3.code, "pipeServerAuthFailed");
    let _ = rogue_pair_task.await;
    assert!(
        !pair_got_confirm.load(Ordering::SeqCst),
        "Client must NOT transmit pair_confirm after server fails pairing proof"
    );

    state.automation.shutdown_async(Some(&state)).await;
}

#[tokio::test]
async fn mutual_pairing_scopes_allowlists_client_kind_isolation_and_replay_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let state = setup_test_state(dir.path(), true).await;

    // Seed two SSH servers (one tagged "staging", one tagged "prod", and a third with access.view = false).
    let srv_stg = state.store.add_server("Staging App", "stg-app").unwrap();
    let srv_prod = state.store.add_server("Prod DB", "prod-db").unwrap();
    let srv_hidden = state.store.add_server("Hidden Node", "hidden-node").unwrap();
    state.prefs.set_tag(&srv_stg.id, "staging").unwrap();
    state.prefs.set_tag(&srv_prod.id, "prod").unwrap();
    state
        .store
        .set_access(
            &srv_hidden.id,
            srv_hidden.generation,
            srv_hidden.policy_revision,
            ServerAccess { view: false, guided_actions: false, interactive_shell: false },
        )
        .unwrap();

    // 1. Pair a CLI client restricted to tag "staging" and read:inventory + read:status.
    let started = state
        .automation
        .start_pairing(
            ClientKind::Cli,
            "ops-cli",
            "Ops CLI",
            &[AutomationScope::ReadInventory, AutomationScope::ReadStatus],
            &[],
            &["staging".into()],
            None,
            None,
        )
        .unwrap();
    let paired = pipe_pair_client(
        state.automation.pipe_name(),
        ClientKind::Cli,
        "ops-cli",
        &started.pairing_code,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();

    // Pairing code is single-use: attempting to reuse fails.
    assert!(pipe_pair_client(
        state.automation.pipe_name(),
        ClientKind::Cli,
        "ops-cli",
        &started.pairing_code,
        ServerExePolicy::DevOrTest,
    )
    .await
    .is_err());

    let mut cli_conn = AutomationClientConnection::connect(
        state.automation.pipe_name(),
        ClientKind::Cli,
        "ops-cli",
        &paired.key,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();

    let who = cli_conn.call("auth.whoami", Value::Null).await.unwrap();
    assert_eq!(who["clientSlug"], "ops-cli");
    assert_eq!(who["clientKind"], "cli");

    let list = cli_conn.call("core.assets.list", Value::Null).await.unwrap();
    let arr = list["assets"].as_array().unwrap();
    assert_eq!(arr.len(), 1, "Only staging-tagged viewable asset should be visible: {list}");
    assert_eq!(arr[0]["displayName"], "Staging App");

    // Scope denied: cli_conn does not have collect:live or read:checks.
    let err_scope = cli_conn
        .call("core.checks.run", json!({ "assetId": arr[0]["id"] }))
        .await
        .unwrap_err();
    assert_eq!(err_scope.code, "scopeDenied");

    // ClientKind isolation: CLI credential CANNOT call mcp.* capabilities.
    let err_kind = cli_conn.call("mcp.list_assets", Value::Null).await.unwrap_err();
    assert_eq!(err_kind.code, "wrongClientKind");

    // 2. Pair an MCP client and verify default require_session_prompt == true and ClientKind isolation.
    let mcp_start = state
        .automation
        .start_pairing(
            ClientKind::Mcp,
            "claude-local",
            "Claude Desktop",
            &[AutomationScope::McpRead],
            &[],
            &[],
            None,
            None,
        )
        .unwrap();
    assert!(mcp_start.pairing.require_session_prompt, "MCP session confirmation must default ON");
    let mcp_paired = pipe_pair_client(
        state.automation.pipe_name(),
        ClientKind::Mcp,
        "claude-local",
        &mcp_start.pairing_code,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();
    let mut mcp_conn = AutomationClientConnection::connect(
        state.automation.pipe_name(),
        ClientKind::Mcp,
        "claude-local",
        &mcp_paired.key,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();
    let err_mcp_core = mcp_conn.call("core.assets.list", Value::Null).await.unwrap_err();
    assert_eq!(err_mcp_core.code, "wrongClientKind");

    // 3. Replay rejection: send seq=1 twice over raw pipe.
    let raw = ClientOptions::new().open(state.automation.pipe_name()).unwrap();
    let (r, mut w) = tokio::io::split(raw);
    let mut br = BufReader::new(r);
    let cn_hex = generate_nonce_hex();
    let cn = validate_nonce_hex(&cn_hex).unwrap();
    let hello = ClientWireFrame::Hello {
        protocol_version: AUTOMATION_PROTOCOL_VERSION,
        client_kind: ClientKind::Cli,
        client_slug: "ops-cli".into(),
        client_nonce_hex: cn_hex,
    };
    let mut b = serde_json::to_vec(&hello).unwrap();
    b.push(b'\n');
    w.write_all(&b).await.unwrap();
    let mut ch_line = String::new();
    br.read_line(&mut ch_line).await.unwrap();
    let ServerWireFrame::Challenge { server_nonce_hex, .. } = serde_json::from_str(&ch_line).unwrap() else {
        panic!("expected challenge");
    };
    let sn = validate_nonce_hex(&server_nonce_hex).unwrap();
    let args_bytes = canonical_json_bytes(&Value::Null).unwrap();
    let req_mac = compute_client_request_mac(
        &paired.key,
        state.automation.pipe_name(),
        ClientKind::Cli,
        "ops-cli",
        &cn,
        &sn,
        1,
        "auth.whoami",
        &args_bytes,
    );
    let req = ClientWireFrame::Request {
        seq: 1,
        capability: "auth.whoami".into(),
        args: Value::Null,
        client_mac_hex: hex::encode(req_mac),
    };
    let mut rb = serde_json::to_vec(&req).unwrap();
    rb.push(b'\n');
    w.write_all(&rb).await.unwrap();
    let mut r1 = String::new();
    br.read_line(&mut r1).await.unwrap();
    assert!(r1.contains("\"ok\":true"));
    // Replay exact same frame (seq=1 again) -> rejected!
    w.write_all(&rb).await.unwrap();
    let mut r2 = String::new();
    br.read_line(&mut r2).await.unwrap();
    assert!(r2.contains("authFailed"), "Replay frame must be rejected: {r2}");

    // 4. Backup exclusion: workspace backup never contains automation client secrets or config.
    let backup_json = export_workspace_backup(&state.store, &state.prefs, state.store.db_path()).unwrap();
    let backup_str = serde_json::to_string(&backup_json).unwrap();
    assert!(!backup_str.contains("secretDpapiB64"));
    assert!(!backup_str.contains("ops-cli"));

    state.automation.shutdown_async(Some(&state)).await;
}

#[tokio::test]
async fn lifecycle_fail_closed_resume_does_not_unlock_revocation_aborts_and_toggle_rebinds() {
    let dir = tempfile::tempdir().unwrap();
    let state = setup_test_state(dir.path(), false).await;

    // Startup before mark_ready fails closed.
    assert_eq!(state.automation.ensure_accepting_connections().unwrap_err().code, "desktopNotRunning");

    state.automation.mark_ready(state.clone(), true);
    let mut cfg = AutomationConfig { enabled: true, ..Default::default() };
    state.automation.set_config(state.clone(), cfg.clone()).await.unwrap();

    // Toggle OFF then ON deterministically without handle drop race.
    cfg.enabled = false;
    state.automation.set_config(state.clone(), cfg.clone()).await.unwrap();
    cfg.enabled = true;
    state.automation.set_config(state.clone(), cfg).await.unwrap();

    let issued = state
        .automation
        .issue_cli_script_token(
            "life-cli",
            "Lifecycle CLI",
            &[AutomationScope::ReadInventory],
            &[],
            &[],
            Some(30),
            None,
        )
        .unwrap();
    let key = decode_client_token(&issued.token).unwrap();
    let mut conn = AutomationClientConnection::connect(
        state.automation.pipe_name(),
        ClientKind::Cli,
        "life-cli",
        &key,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();
    assert!(conn.call("auth.whoami", Value::Null).await.is_ok());

    // Simulate PBT_APMSUSPEND -> locks workstation, bumps epoch, aborts active connection.
    let epoch_before = state.automation.lifecycle_epoch();
    apply_power_action_with_probe(&state, classify_power_message(0x0218, 0x0004), || true);
    assert!(state.automation.is_workstation_locked());
    assert!(state.automation.lifecycle_epoch() > epoch_before);
    assert!(conn.call("auth.whoami", Value::Null).await.is_err());

    // Binding Requirement 2: PBT_APMRESUMEAUTOMATIC (0x0012) & PBT_APMRESUMESUSPEND (0x0007) MUST NOT unlock!
    apply_power_action_with_probe(&state, classify_power_message(0x0218, 0x0012), || true);
    assert!(state.automation.is_workstation_locked(), "PBT_APMRESUMEAUTOMATIC must not unlock");
    apply_power_action_with_probe(&state, classify_power_message(0x0218, 0x0007), || true);
    assert!(state.automation.is_workstation_locked(), "PBT_APMRESUMESUSPEND must not unlock");

    // WTS_SESSION_UNLOCK with failing probe stays locked; with verified probe unlocks.
    apply_power_action_with_probe(&state, classify_power_message(0x02B1, 0x0008), || false);
    assert!(state.automation.is_workstation_locked(), "Unverified unlock must stay locked");
    apply_power_action_with_probe(&state, classify_power_message(0x02B1, 0x0008), || true);
    assert!(!state.automation.is_workstation_locked());

    // Fresh auth works after verified unlock, then revoke_client aborts active session immediately!
    let mut conn2 = AutomationClientConnection::connect(
        state.automation.pipe_name(),
        ClientKind::Cli,
        "life-cli",
        &key,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();
    assert!(conn2.call("auth.whoami", Value::Null).await.is_ok());
    state.automation.revoke_client(&state, &issued.client.id).unwrap();
    assert!(conn2.call("auth.whoami", Value::Null).await.is_err());

    // New connect with revoked client fails.
    let reconnect = AutomationClientConnection::connect(
        state.automation.pipe_name(),
        ClientKind::Cli,
        "life-cli",
        &key,
        ServerExePolicy::DevOrTest,
    )
    .await;
    assert!(reconnect.is_err());

    // Recovery shutdown stops pipe cleanly.
    state.shutdown_for_recovery().await;
    assert!(!state.automation.is_ready());
}

#[tokio::test]
async fn cli_binary_rejects_token_flag_runs_offline_doctor_and_authenticates_via_token_stdin() {
    let bin = env!("CARGO_BIN_EXE_sshbay-cli");

    // 1. --token flag is hard-rejected with exit code 2.
    let banned = Command::new(bin)
        .args(["--token", "sba_v1_fake", "status"])
        .output()
        .unwrap();
    assert_eq!(banned.status.code(), Some(exit_codes::USAGE));

    // 2. Offline doctor works with Desktop stopped and creates ZERO SQLite database!
    let offline_dir = tempfile::tempdir().unwrap();
    let doc_out = Command::new(bin)
        .env("SSHBAY_DEV_DATA_DIR", offline_dir.path())
        .args(["--json", "doctor"])
        .output()
        .unwrap();
    assert_eq!(doc_out.status.code(), Some(exit_codes::OK));
    let doc_val: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_val["offlineSafe"], true);
    assert_eq!(doc_val["pipeReachable"], false);
    assert!(!offline_dir.path().join("control.sqlite3").exists(), "Offline doctor must never open/create SQLite");

    // 3. --token-stdin authenticates end-to-end against live test AppState Named Pipe!
    let live_dir = tempfile::tempdir().unwrap();
    let state = setup_test_state(live_dir.path(), true).await;
    state.store.add_server("CLI Smoke Host", "cli-smoke").unwrap();
    let issued = state
        .automation
        .issue_cli_script_token(
            "stdin-runner",
            "Stdin Runner",
            &[AutomationScope::ReadInventory],
            &[],
            &[],
            Some(15),
            None,
        )
        .unwrap();

    let mut child = Command::new(bin)
        .env("SSHBAY_DEV_DATA_DIR", live_dir.path())
        .args(["--json", "--client", "stdin-runner", "--token-stdin", "assets", "list"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{}", issued.token).unwrap();
    }
    let out = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(exit_codes::OK),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["count"], 1);
    assert_eq!(parsed["assets"][0]["displayName"], "CLI Smoke Host");

    // Also verify wrong key fails with AUTH_OR_LOCKED (4).
    let wrong_tok = sshbay_lib::automation_crypto::encode_client_token(&generate_client_key());
    let mut bad_child = Command::new(bin)
        .env("SSHBAY_DEV_DATA_DIR", live_dir.path())
        .args(["--json", "--client", "stdin-runner", "--token-stdin", "auth", "whoami"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = bad_child.stdin.take().unwrap();
        writeln!(stdin, "{}", *wrong_tok).unwrap();
    }
    let bad_out = tokio::task::spawn_blocking(move || bad_child.wait_with_output().unwrap())
        .await
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(exit_codes::AUTH_OR_LOCKED));

    state.automation.shutdown_async(Some(&state)).await;
}

#[tokio::test]
async fn review_regressions_multi_transport_isolation_epoch_unlock_delete_abort_pairing_cap_and_mcp_allowlist() {
    let dir = tempfile::tempdir().unwrap();
    let state = setup_test_state(dir.path(), true).await;

    // H-01: Multi-SSH-transport asset where primary SSH server is tagged "prod" (disallowed) and secondary is "staging" (allowed).
    let srv_primary = state.store.add_server("Prod Primary", "prod-prim").unwrap();
    let srv_secondary = state.store.add_server("Staging Secondary", "stg-sec").unwrap();
    state.prefs.set_tag(&srv_primary.id, "prod").unwrap();
    state.prefs.set_tag(&srv_secondary.id, "staging").unwrap();
    let asset_primary = state.asset_store.get_asset_for_server(&srv_primary.id).unwrap();
    let asset_secondary = state.asset_store.get_asset_for_server(&srv_secondary.id).unwrap();
    let (merged, _) = state
        .asset_store
        .merge_assets_with_affected(&asset_primary.id, &asset_secondary.id, false, asset_primary.identity_epoch, Some(asset_secondary.identity_epoch))
        .unwrap();

    // Seed an operation on the disallowed primary server and one on the allowed secondary server.
    state
        .store
        .save_operation("op-prod", "plan-prod", &srv_primary.id, "succeeded", &json!({"id":"op-prod","serverId":srv_primary.id,"status":"succeeded"}).to_string())
        .unwrap();
    state
        .store
        .save_operation("op-stg", "plan-stg", &srv_secondary.id, "succeeded", &json!({"id":"op-stg","serverId":srv_secondary.id,"status":"succeeded"}).to_string())
        .unwrap();

    let issued = state
        .automation
        .issue_cli_script_token(
            "scoped-cli",
            "Scoped CLI",
            &[
                AutomationScope::ReadInventory,
                AutomationScope::ReadStatus,
                AutomationScope::ReadOperations,
            ],
            &[],
            &["staging".into()],
            Some(30),
            None,
        )
        .unwrap();
    let key = decode_client_token(&issued.token).unwrap();
    let mut conn = AutomationClientConnection::connect(
        state.automation.pipe_name(),
        ClientKind::Cli,
        "scoped-cli",
        &key,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();

    // H-01: assets.get only exposes the allowed staging transport and selects it as primarySshServerId.
    let detail = conn.call("core.assets.get", json!({ "assetId": merged.id })).await.unwrap();
    assert_eq!(detail["primarySshServerId"], srv_secondary.id);
    assert_eq!(detail["transports"].as_array().unwrap().len(), 1);
    assert_eq!(detail["transports"][0]["sshServerId"], srv_secondary.id);

    // H-01, M-12 & L-3: operations.list & operations.status NEVER leak op-prod or existence oracle from disallowed primary transport.
    let ops = conn.call("core.operations.list", Value::Null).await.unwrap();
    assert_eq!(ops["count"], 1);
    assert_eq!(ops["operations"][0]["id"], "op-stg");
    assert_eq!(
        conn.call("core.operations.status", json!({ "operationId": "op-prod" }))
            .await
            .unwrap_err()
            .code,
        "operationNotFound"
    );
    assert_eq!(
        conn.call("core.operations.status", json!({ "operationId": "op-nonexistent" }))
            .await
            .unwrap_err()
            .code,
        "operationNotFound"
    );

    // H-07: core.status scopes counts to allowed assets and omits global activeClientCount for scoped callers.
    let st = conn.call("core.status", Value::Null).await.unwrap();
    assert_eq!(st["scoped"], true);
    assert_eq!(st["sshServerCount"], 1);
    assert!(st["automation"].get("activeClientCount").is_none());

    // H-04: delete_client aborts active session immediately!
    state.automation.delete_client(&state, &issued.client.id).unwrap();
    assert!(conn.call("auth.whoami", Value::Null).await.is_err());

    // H-03: Stale unlock epoch CANNOT clear a newer lock.
    let epoch_before = state.automation.lifecycle_epoch();
    state.automation.lock_and_bump_epoch("lock");
    assert!(state.automation.is_workstation_locked());
    assert!(!state.automation.mark_workstation_unlocked_if_epoch(true, epoch_before));
    assert!(state.automation.is_workstation_locked());
    let cur_epoch = state.automation.lifecycle_epoch();
    assert!(state.automation.mark_workstation_unlocked_if_epoch(true, cur_epoch));
    assert!(!state.automation.is_workstation_locked());

    // H-09: 5 mismatched pairing attempts exhaust and wipe the pending pairing session.
    let _p = state
        .automation
        .start_pairing(
            ClientKind::Cli,
            "victim-slug",
            "Victim",
            &[AutomationScope::ReadInventory],
            &[],
            &[],
            None,
            None,
        )
        .unwrap();
    for _ in 0..5 {
        let err = pipe_pair_client(
            state.automation.pipe_name(),
            ClientKind::Cli,
            "wrong-slug",
            "sbp_0123456789abcdef0123456789abcdef",
            ServerExePolicy::DevOrTest,
        )
        .await
        .expect_err("wrong slug must fail");
        assert_eq!(err.code, "pairingInvalid");
    }
    assert!(state.automation.status().pending_pairing.is_none(), "5 mismatches must wipe pairing");

    // M-13: Unrecognized mcp.* capability fails closed with unknownCapability even with McpRead scope.
    let mcp_start = state
        .automation
        .start_pairing(
            ClientKind::Mcp,
            "mcp-test",
            "MCP Test",
            &[AutomationScope::McpRead],
            &[],
            &[],
            None,
            None,
        )
        .unwrap();
    let mcp_paired = pipe_pair_client(
        state.automation.pipe_name(),
        ClientKind::Mcp,
        "mcp-test",
        &mcp_start.pairing_code,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();
    let mut mcp_conn = AutomationClientConnection::connect(
        state.automation.pipe_name(),
        ClientKind::Mcp,
        "mcp-test",
        &mcp_paired.key,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();
    assert_eq!(
        mcp_conn.call("mcp.unrecognized_write_tool", Value::Null).await.unwrap_err().code,
        "unknownCapability"
    );

    state.automation.shutdown_async(Some(&state)).await;
}

#[tokio::test]
#[ignore = "live disposable Docker/WSL2 Ubuntu SSH + Named Pipe CLI status gate"]
async fn live_ubuntu_cli_status_and_assets_over_named_pipe() {
    use sha2::{Digest, Sha256};
    use sshbay_lib::asset_store::AssetStore;
    use sshbay_lib::ssh_discovery::DirectSshConfig;
    use sshbay_lib::ssh_trust_store::{append_line_atomic, pinned_known_hosts_path};
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn hash_tree(dir: &Path, map: &mut BTreeMap<PathBuf, String>) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_dir() {
                hash_tree(&p, map);
            } else if p.is_file() {
                if let Ok(bytes) = fs::read(&p) {
                    map.insert(p, hex::encode(Sha256::digest(&bytes)));
                }
            }
        }
    }
    fn snapshot_host_ssh() -> BTreeMap<PathBuf, String> {
        let mut map = BTreeMap::new();
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let ssh_dir = PathBuf::from(profile).join(".ssh");
            if ssh_dir.is_dir() {
                hash_tree(&ssh_dir, &mut map);
            }
        }
        let pd = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let sys_kh = pd.join("ssh").join("ssh_known_hosts");
        if sys_kh.is_file() {
            if let Ok(bytes) = fs::read(&sys_kh) {
                map.insert(sys_kh, hex::encode(Sha256::digest(&bytes)));
            }
        }
        map
    }
    struct ContainerGuard(String);
    impl Drop for ContainerGuard {
        fn drop(&mut self) {
            let _ = Command::new("wsl")
                .args(["-d", "Ubuntu-24.04", "--", "docker", "rm", "-f", &self.0])
                .output();
        }
    }
    fn wsl_docker(args: &[&str]) -> String {
        let out = Command::new("wsl")
            .args(["-d", "Ubuntu-24.04", "--", "docker"])
            .args(args)
            .output()
            .expect("run wsl docker");
        assert!(
            out.status.success(),
            "docker {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    let ssh_before = snapshot_host_ssh();
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("id_ed25519_wp3_live");
    let kg = Command::new(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe")
        .args(["-t", "ed25519", "-N", "", "-C", "sshbay-wp3-live", "-f"])
        .arg(&key_path)
        .output()
        .expect("ssh-keygen");
    assert!(kg.status.success(), "ssh-keygen failed");
    let pub_key = fs::read_to_string(dir.path().join("id_ed25519_wp3_live.pub"))
        .unwrap()
        .trim()
        .to_string();

    let cname = format!("sshbay-wp3-cli-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let _guard = ContainerGuard(cname.clone());
    wsl_docker(&["run", "-d", "--name", &cname, "-p", "127.0.0.1::22", "ubuntu:24.04", "sleep", "600"]);
    let bootstrap = format!(
        r#"set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends openssh-server python3 >/dev/null
printf 'a1b2c3d4e5f60718293a4b5c6d7e8f90\n' > /etc/machine-id
mkdir -p /run/sshd
ssh-keygen -A >/dev/null 2>&1
id -u ops >/dev/null 2>&1 || useradd -m -s /bin/bash ops
usermod -p '*' ops
mkdir -p /home/ops/.ssh
printf '%s\n' '{pub_key}' > /home/ops/.ssh/authorized_keys
chown -R ops:ops /home/ops/.ssh
chmod 700 /home/ops/.ssh
chmod 600 /home/ops/.ssh/authorized_keys
cat > /etc/ssh/sshd_config <<'EOF'
Port 22
UsePAM yes
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
EOF
rm -rf /etc/ssh/sshd_config.d/*
/usr/sbin/sshd -t
/usr/sbin/sshd -E /var/log/sshd.log
"#
    );
    wsl_docker(&["exec", &cname, "bash", "-lc", &bootstrap]);

    let port_raw = wsl_docker(&["port", &cname, "22/tcp"]);
    let port: u16 = port_raw
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or_else(|| panic!("parse port from `{port_raw}`"));
    let host_pub = wsl_docker(&["exec", &cname, "cat", "/etc/ssh/ssh_host_ed25519_key.pub"]);
    let mut parts = host_pub.split_whitespace();
    let algo = parts.next().unwrap();
    let key_b64 = parts.next().unwrap();
    let kh_line = format!("[127.0.0.1]:{port} {algo} {key_b64}");

    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    append_line_atomic(&pinned_known_hosts_path(&data_dir), &kh_line).unwrap();

    let state = setup_test_state(&data_dir, true).await;
    let srv = state
        .store
        .add_server_with_direct(
            "WP3 Live Ubuntu",
            "wp3-live-ubuntu",
            Some(DirectSshConfig {
                host: "127.0.0.1".into(),
                user: "ops".into(),
                port,
                identity_file: Some(key_path.to_string_lossy().into_owned()),
                proxy_jump: None,
            }),
        )
        .unwrap();
    state
        .store
        .set_access(
            &srv.id,
            srv.generation,
            srv.policy_revision,
            ServerAccess { view: true, guided_actions: false, interactive_shell: false },
        )
        .unwrap();
    let srv = state.store.get_server(&srv.id).unwrap();
    state.observations.connect(&srv.id, srv.generation).await.expect("live Ubuntu SSH connect");
    let asset = AssetStore::open(data_dir.join("control.sqlite3"))
        .unwrap()
        .get_asset_for_server(&srv.id)
        .unwrap();

    let issued = state
        .automation
        .issue_cli_script_token(
            "wp3-live-cli",
            "WP3 Live CLI",
            &[
                AutomationScope::ReadInventory,
                AutomationScope::ReadStatus,
                AutomationScope::ReadChecks,
                AutomationScope::CollectLive,
            ],
            &[],
            &[],
            Some(30),
            None,
        )
        .unwrap();

    // Verify directly over AutomationClientConnection in all build profiles
    let key = decode_client_token(&issued.token).unwrap();
    let mut conn = AutomationClientConnection::connect(
        state.automation.pipe_name(),
        ClientKind::Cli,
        "wp3-live-cli",
        &key,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();
    let status_val = conn
        .call("core.assets.status", json!({ "assetId": &asset.id }))
        .await
        .unwrap();
    assert_eq!(status_val["asset"]["osFamily"], "linux");
    assert_eq!(status_val["asset"]["osSource"], "probe_verified");
    assert_eq!(status_val["connection"]["state"], "connected");

    // Verify compiled sshbay-cli.exe subprocess end-to-end with --token-stdin
    // Offload blocking child wait so the single-threaded tokio test runtime keeps serving the Named Pipe.
    #[cfg(debug_assertions)]
    {
        async fn run_cli(data_dir: &Path, token: &str, args: &[&str]) -> Value {
            let data_dir = data_dir.to_path_buf();
            let token = token.to_string();
            let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            tokio::task::spawn_blocking(move || {
                let mut child = Command::new(env!("CARGO_BIN_EXE_sshbay-cli"))
                    .args(&owned_args)
                    .env("SSHBAY_DEV_DATA_DIR", &data_dir)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn sshbay-cli");
                {
                    let mut stdin = child.stdin.take().unwrap();
                    writeln!(stdin, "{token}").unwrap();
                }
                let out = child.wait_with_output().unwrap();
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(
                    out.status.success(),
                    "sshbay-cli {:?} failed (rc={:?}):\nstdout: {stdout}\nstderr: {stderr}",
                    owned_args,
                    out.status.code()
                );
                serde_json::from_str(&stdout)
                    .unwrap_or_else(|e| panic!("invalid JSON `{stdout}`: {e}"))
            })
            .await
            .unwrap()
        }

        let list_json = run_cli(
            &data_dir,
            &issued.token,
            &["--json", "--client", "wp3-live-cli", "--token-stdin", "assets", "list"],
        )
        .await;
        let assets_arr = list_json["assets"].as_array().unwrap();
        assert_eq!(assets_arr.len(), 1);
        assert_eq!(assets_arr[0]["osFamily"], "linux");

        let st_json = run_cli(
            &data_dir,
            &issued.token,
            &[
                "--json",
                "--client",
                "wp3-live-cli",
                "--token-stdin",
                "assets",
                "status",
                &asset.id,
            ],
        )
        .await;
        assert_eq!(st_json["asset"]["osFamily"], "linux");
        assert_eq!(st_json["asset"]["osSource"], "probe_verified");
        assert_eq!(st_json["connection"]["state"], "connected");

        let ws_json = run_cli(
            &data_dir,
            &issued.token,
            &["--json", "--client", "wp3-live-cli", "--token-stdin", "status"],
        )
        .await;
        assert_eq!(ws_json["sshServerCount"], 1);
    }

    drop(conn);
    state.automation.shutdown_async(Some(&state)).await;
    drop(_guard);
    assert_eq!(ssh_before, snapshot_host_ssh(), "host SSH files must remain unmodified");
}

#[tokio::test]
async fn wp3_review_remediation_regressions() {
    use sshbay_lib::automation_store::{AutomationStore, ClientUpdatePatch};
    use sshbay_lib::automation_types::AutomationAuditEntry;
    use sshbay_lib::commands::dispatch_command_with_origin;
    use sshbay_lib::extensions::CallerOrigin;

    let dir = tempfile::tempdir().unwrap();
    let state = setup_test_state(dir.path(), false).await;

    // L-1: dispatch_command_with_origin fails closed for CallerOrigin::Automation.
    let err = dispatch_command_with_origin(state.clone(), "list_assets", Value::Null, CallerOrigin::Automation)
        .await
        .unwrap_err();
    assert_eq!(err.code, "desktopOnlyCommand");

    // H-1: serialized clients_io_mu + rev prevents stale touch_last_used / audit writes from resurrecting
    // revoked clients or cleared audit entries across restart.
    let issued = state
        .automation
        .store()
        .issue_cli_script_token(
            "rev-test-cli",
            "Rev Test",
            &[AutomationScope::ReadStatus],
            &[],
            &[],
            Some(30),
            None,
        )
        .unwrap();
    assert!(state.automation.store().touch_last_used(&issued.client.id));
    state.automation.revoke_client(&state, &issued.client.id).unwrap();
    state.automation.store().persist_clients_if_dirty().unwrap();
    let reloaded = AutomationStore::load(dir.path().to_path_buf());
    let reloaded_client = reloaded
        .list_clients()
        .into_iter()
        .find(|c| c.id == issued.client.id)
        .expect("revoked client record present");
    assert!(!reloaded_client.active);
    assert!(reloaded_client.revoked_at.is_some());

    state.automation.store().append_audit(AutomationAuditEntry {
        id: "aud-1".into(),
        occurred_at: "2026-12-07T00:00:00Z".into(),
        client_id: None,
        client_slug: Some("rev-test-cli".into()),
        client_kind: Some(ClientKind::Cli),
        capability: "core.status".into(),
        outcome: "allowed".into(),
        error_code: None,
        duration_ms: 1,
        target_summary: None,
        lifecycle_epoch: 1,
    });
    state.automation.store().clear_audit().unwrap();
    state.automation.store().persist_audit_if_dirty().unwrap();
    let reloaded2 = AutomationStore::load(dir.path().to_path_buf());
    assert!(reloaded2.list_audit(10).is_empty(), "cleared audit log must stay empty after reload");

    // M-2 & L-2: allow_pro_mcp disable cancels pending MCP pairing and aborts active MCP session;
    // update_client bumps epoch and aborts active sessions for updated client.
    let cfg = AutomationConfig { enabled: true, allow_pro_mcp: true, ..Default::default() };
    state.automation.mark_ready(Arc::clone(&state), true);
    state.automation.set_config(Arc::clone(&state), cfg).await.unwrap();

    // Start pending MCP pairing then disable allow_pro_mcp -> pending pairing cancelled.
    let _mcp_pair = state
        .automation
        .start_pairing(
            ClientKind::Mcp,
            "mcp-pending",
            "MCP Pending",
            &[AutomationScope::McpRead],
            &[],
            &[],
            Some(true),
            None,
        )
        .unwrap();
    assert!(state.automation.store().pending_pairing_view().is_some());
    let epoch_before = state.automation.lifecycle_epoch();
    state
        .automation
        .apply_config_update(Arc::clone(&state), |mut c| {
            c.allow_pro_mcp = false;
            c
        })
        .await
        .unwrap();
    assert!(state.automation.store().pending_pairing_view().is_none(), "disabling allow_pro_mcp must cancel pending MCP pairing");
    assert!(state.automation.lifecycle_epoch() > epoch_before);

    // L-2: update_client aborts active CLI session & bumps epoch.
    let cli2 = state
        .automation
        .store()
        .issue_cli_script_token(
            "upd-cli",
            "Update CLI",
            &[AutomationScope::ReadStatus],
            &[],
            &[],
            Some(30),
            None,
        )
        .unwrap();
    let key2 = decode_client_token(&cli2.token).unwrap();
    let mut conn2 = AutomationClientConnection::connect(
        state.automation.pipe_name(),
        ClientKind::Cli,
        "upd-cli",
        &key2,
        ServerExePolicy::DevOrTest,
    )
    .await
    .unwrap();
    assert!(conn2.call("auth.whoami", Value::Null).await.is_ok());
    let ep = state.automation.lifecycle_epoch();
    state
        .automation
        .update_client(
            &state,
            &cli2.client.id,
            ClientUpdatePatch {
                label: Some("Updated CLI"),
                scopes: Some(&[AutomationScope::ReadStatus, AutomationScope::ReadInventory]),
                allowed_asset_ids: None,
                allowed_tags: None,
                require_session_prompt: None,
                rate_limit_per_min: None,
            },
        )
        .unwrap();
    assert!(state.automation.lifecycle_epoch() > ep);
    assert!(conn2.call("auth.whoami", Value::Null).await.is_err(), "active session must abort after client policy update");

    state.automation.shutdown_async(Some(&state)).await;
}
