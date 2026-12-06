//! Live disposable Ubuntu 24.04 SSH, Trust Store, ProxyJump, SFTP v3, SCP, Bridge & DepCache gate.
//!
//! Strictly isolated from host SSH configuration:
//! - Spawns two disposable WSL2 Docker Ubuntu 24.04 containers on an isolated Docker bridge network
//!   with SSH mapped strictly to `127.0.0.1:<ephemeral_port>`.
//! - Uses an ephemeral Ed25519 keypair and `<tempdir>/pinned_known_hosts` only.
//! - Verifies pre- and post-run recursive SHA-256 digests of `~/.ssh/**` and
//!   `C:\ProgramData\ssh\ssh_known_hosts` to prove zero host SSH modification.
//! - Runs RAII `Drop` cleanup (`docker rm -f` + `docker network rm`) even on panic.
//!
//! Run explicitly with:
//! `cargo test --manifest-path src/desktop/Cargo.toml --test track_b_live_ubuntu_smoke -- --ignored --nocapture`

use sha2::{Digest, Sha256};
use sshbay_lib::collectors::collect_updates;
use sshbay_lib::commander_remote::remote_move;
use sshbay_lib::commander_transfer::TransferManager;
use sshbay_lib::observations::ObservationManager;
use sshbay_lib::scp_provider::validate_legacy_scp_remote_path;
use sshbay_lib::ssh::{resolve_binding, SshAliasBinding};
use sshbay_lib::ssh_auth::SshAuthMode;
use sshbay_lib::ssh_diagnostics::{test_connection_spec, test_connection_spec_with_mode};
use sshbay_lib::ssh_discovery::DirectSshConfig;
use sshbay_lib::ssh_hostkey::collect_revoked_fingerprints;
use sshbay_lib::ssh_key_authorize::prepare_ssh_key_authorization;
use sshbay_lib::ssh_trust_resolve::{
    resolve_authoritative_jump_hops_lines, resolve_authoritative_target_lines,
};
use sshbay_lib::ssh_trust_store::{
    append_line_atomic, pin_ssh_host_key, pinned_known_hosts_path, probe_candidate_host_key,
    PinHostKeyInput,
};
use sshbay_lib::storage::{ServerAccess, Store};
use sshbay_lib::transfer_types::{
    compute_part_suffix, make_part_filename, ConflictPolicy, TransferOptions, TransferProtocol,
};
use sshbay_lib::tunnels::TunnelManager;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tokio::sync::broadcast;
use uuid::Uuid;

struct DockerEnvGuard {
    containers: Vec<String>,
    network: String,
}

impl Drop for DockerEnvGuard {
    fn drop(&mut self) {
        for c in &self.containers {
            let _ = Command::new("wsl")
                .args(["-d", "Ubuntu-24.04", "--", "docker", "rm", "-f", c])
                .output();
        }
        let _ = Command::new("wsl")
            .args(["-d", "Ubuntu-24.04", "--", "docker", "network", "rm", &self.network])
            .output();
    }
}

fn wsl_docker(args: &[&str]) -> String {
    let out = Command::new("wsl")
        .args(["-d", "Ubuntu-24.04", "--", "docker"])
        .args(args)
        .output()
        .expect("run wsl docker");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "docker {:?} failed (rc={:?}):\nstdout: {stdout}\nstderr: {stderr}",
        args,
        out.status.code()
    );
    stdout
}

fn docker_exec(container: &str, script: &str) -> String {
    wsl_docker(&["exec", container, "bash", "-lc", script])
}

fn docker_exec_with_stdin(container: &str, script: &str, input: &[u8]) -> String {
    use std::io::Write;
    let mut child = Command::new("wsl")
        .args(["-d", "Ubuntu-24.04", "--", "docker", "exec", "-i", container, "bash", "-lc", script])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn docker exec with stdin");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        stdin.write_all(input).expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait docker exec with stdin");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "docker exec with stdin failed (rc={:?}):\nstdout: {stdout}\nstderr: {stderr}",
        out.status.code()
    );
    stdout
}

fn docker_exec_stdin_as(container: &str, user: &str, stdin_cmd: &str) -> String {
    use std::io::Write;
    let mut child = Command::new("wsl")
        .args(["-d", "Ubuntu-24.04", "--", "docker", "exec", "-i", "-u", user, container, "bash", "-l"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn docker exec stdin");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        stdin.write_all(stdin_cmd.as_bytes()).expect("write stdin");
        stdin.write_all(b"\n").expect("write newline");
    }
    let out = child.wait_with_output().expect("wait docker exec stdin");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "docker exec -u {user} stdin failed (rc={:?}):\nstdout: {stdout}\nstderr: {stderr}",
        out.status.code()
    );
    stdout
}

fn hash_tree_recursive(dir: &Path, map: &mut BTreeMap<PathBuf, String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_dir() {
            hash_tree_recursive(&p, map);
        } else if p.is_file() {
            if let Ok(bytes) = fs::read(&p) {
                map.insert(p, hex::encode(Sha256::digest(&bytes)));
            }
        }
    }
}

fn snapshot_host_ssh_hashes() -> BTreeMap<PathBuf, String> {
    let mut map = BTreeMap::new();
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let ssh_dir = PathBuf::from(profile).join(".ssh");
        if ssh_dir.is_dir() {
            hash_tree_recursive(&ssh_dir, &mut map);
        }
    }
    let real_pd = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let sys_kh = real_pd.join("ssh").join("ssh_known_hosts");
    if sys_kh.is_file() {
        if let Ok(bytes) = fs::read(&sys_kh) {
            map.insert(sys_kh, hex::encode(Sha256::digest(&bytes)));
        }
    }
    map
}

fn generate_ephemeral_keypair(dir: &Path, name: &str) -> (PathBuf, String) {
    let key_path = dir.join(name);
    let out = Command::new(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe")
        .args(["-t", "ed25519", "-N", "", "-C", "sshbay-trackb-live", "-f"])
        .arg(&key_path)
        .output()
        .expect("ssh-keygen.exe failed");
    assert!(
        out.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub")))
        .expect("read pubkey")
        .trim()
        .to_string();
    (key_path, pub_key)
}

fn sha256_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn start_ubuntu_node(
    network: &str,
    name: &str,
    net_alias: &str,
    pub_key: &str,
    machine_id: &str,
    extra_pkgs: &str,
    extra_setup: &str,
) -> (u16, String, String) {
    let _ = Command::new("wsl")
        .args(["-d", "Ubuntu-24.04", "--", "docker", "rm", "-f", name])
        .output();
    wsl_docker(&[
        "run",
        "-d",
        "--name",
        name,
        "--network",
        network,
        "--network-alias",
        net_alias,
        "-p",
        "127.0.0.1::22",
        "ubuntu:24.04",
        "sleep",
        "900",
    ]);

    let bootstrap = format!(
        r#"set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends openssh-server python3 {extra_pkgs} >/dev/null
printf '%s\n' '{machine_id}' > /etc/machine-id
mkdir -p /run/sshd
ssh-keygen -A >/dev/null 2>&1
id -u ops >/dev/null 2>&1 || useradd -m -s /bin/bash ops
usermod -p '*' ops
mkdir -p /home/ops/.ssh /home/ops/work
printf '%s\n' '{pub_key}' > /home/ops/.ssh/authorized_keys
chown -R ops:ops /home/ops/.ssh /home/ops/work
chmod 700 /home/ops/.ssh
chmod 600 /home/ops/.ssh/authorized_keys
cat > /etc/ssh/sshd_config <<'EOF'
Port 22
UsePAM yes
PermitRootLogin no
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AllowTcpForwarding yes
Subsystem sftp /usr/lib/openssh/sftp-server
EOF
rm -rf /etc/ssh/sshd_config.d/*
chmod 0644 /etc/ssh/sshd_config
{extra_setup}
/usr/sbin/sshd -t
/usr/sbin/sshd -E /var/log/sshd.log
"#
    );
    docker_exec(name, &bootstrap);

    let port_raw = wsl_docker(&["port", name, "22/tcp"]);
    let port: u16 = port_raw
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or_else(|| panic!("parse port from `{port_raw}`"));

    let host_pub = docker_exec(name, "cat /etc/ssh/ssh_host_ed25519_key.pub");
    let mut parts = host_pub.split_whitespace();
    let algo = parts.next().expect("host algo").to_string();
    let key_b64 = parts.next().expect("host b64").to_string();
    let kh_loopback = format!("[127.0.0.1]:{port} {algo} {key_b64}");
    let kh_alias = format!("{net_alias} {algo} {key_b64}");
    (port, kh_loopback, kh_alias)
}

#[tokio::test]
#[ignore = "live disposable Docker/WSL2 Ubuntu Track B SSH, SFTP v3, ProxyJump, and DepCache gate"]
async fn track_b_live_ubuntu_ssh_trust_sftp_proxyjump_and_depcache_gate() {
    let host_ssh_before = snapshot_host_ssh_hashes();
    let workspace = tempfile::tempdir().expect("temp workspace");
    let data_dir = workspace.path().join("data");
    fs::create_dir_all(&data_dir).expect("create data_dir");

    let (key_path, pub_key) = generate_ephemeral_keypair(workspace.path(), "id_ed25519_ops");
    let (pw_key_path, _pw_pub_key) = generate_ephemeral_keypair(workspace.path(), "id_ed25519_pwonly");
    let key_str = key_path.to_string_lossy().to_string();
    let pw_key_str = pw_key_path.to_string_lossy().to_string();

    let tag = &Uuid::new_v4().simple().to_string()[..8];
    let net_name = format!("sshbay-tb-net-{tag}");
    let node_a = format!("sshbay-tb-node-a-{tag}");
    let node_b = format!("sshbay-tb-node-b-{tag}");
    wsl_docker(&["network", "create", &net_name]);
    let _guard = DockerEnvGuard {
        containers: vec![node_a.clone(), node_b.clone()],
        network: net_name.clone(),
    };

    let pwonly_setup = r#"
id -u pwonly >/dev/null 2>&1 || useradd -m -s /bin/bash pwonly
printf 'pwonly:TempPass-2026!\n' | chpasswd
"#;

    let ca_setup = r#"
ssh-keygen -t ed25519 -N '' -f /tmp/live_ca -C 'live-host-ca' >/dev/null
ssh-keygen -s /tmp/live_ca -I 'node-b-cert' -h -n 'target-b,live-ca-alias,127.0.0.1' -V -5m:+1h /etc/ssh/ssh_host_ed25519_key.pub >/dev/null
printf '\nHostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub\n' >> /etc/ssh/sshd_config
"#;

    eprintln!("[track-b-live] Starting disposable Ubuntu 24.04 nodes A (bastion+apt) & B (target+HostCA)...");
    let (port_a, kh_a_loopback, _kh_a_alias) = start_ubuntu_node(
        &net_name,
        &node_a,
        "bastion-a",
        &pub_key,
        &format!("aaaa11111111111111111111{tag}"),
        "python3-apt",
        pwonly_setup,
    );
    let (port_b, kh_b_loopback, kh_b_alias) = start_ubuntu_node(
        &net_name,
        &node_b,
        "target-b",
        &pub_key,
        &format!("bbbb22222222222222222222{tag}"),
        "",
        ca_setup,
    );

    let db_path = data_dir.join("control.sqlite3");
    let store = Arc::new(Store::open(&db_path).expect("open store"));
    let (events_tx, _) = broadcast::channel(128);
    let obs = Arc::new(ObservationManager::new(data_dir.clone(), store.clone(), events_tx.clone()));
    let transfers = Arc::new(TransferManager::new(
        data_dir.clone(),
        store.clone(),
        obs.clone(),
        events_tx.clone(),
    ));

    let direct_a = DirectSshConfig {
        host: "127.0.0.1".into(),
        user: "ops".into(),
        port: port_a,
        identity_file: Some(key_str.clone()),
        proxy_jump: None,
    };
    let direct_b = DirectSshConfig {
        host: "127.0.0.1".into(),
        user: "ops".into(),
        port: port_b,
        identity_file: Some(key_str.clone()),
        proxy_jump: None,
    };
    let srv_a = store
        .add_server_with_direct("Node A", "tb-node-a", Some(direct_a.clone()))
        .unwrap();
    let srv_b = store
        .add_server_with_direct("Node B", "tb-node-b", Some(direct_b.clone()))
        .unwrap();
    for s in [&srv_a, &srv_b] {
        store
            .set_access(
                &s.id,
                s.generation,
                s.policy_revision,
                ServerAccess {
                    view: true,
                    guided_actions: false,
                    interactive_shell: true,
                },
            )
            .unwrap();
    }

    // 1. Live probe + pin into private pinned_known_hosts (independent verification).
    let probe_a = probe_candidate_host_key(&data_dir, &db_path, Some(&srv_a.id), None, None)
        .await
        .expect("probe node A");
    assert!(!probe_a.fingerprint.is_empty());
    let pin_res = pin_ssh_host_key(
        &data_dir,
        &db_path,
        PinHostKeyInput {
            server_id: Some(srv_a.id.clone()),
            alias: None,
            direct: None,
            expected_fingerprint: probe_a.fingerprint.clone(),
            known_host_line: probe_a.known_host_line.clone(),
            verification_method: "independent".into(),
            also_export_to_openssh: false,
        },
    )
    .await
    .expect("pin node A");
    assert!(!pin_res.exported_to_openssh);

    let pinned_store = pinned_known_hosts_path(&data_dir);
    append_line_atomic(&pinned_store, &kh_b_loopback).expect("pin node B loopback");
    append_line_atomic(&pinned_store, &kh_b_alias).expect("pin node B alias");

    // 2. Password-only Quick Connect background check fails closed (SSH_ASKPASS_REQUIRE=never),
    //    then active-terminal .pub authorization script installs key safely without touching sshd_config.
    let direct_pw = DirectSshConfig {
        host: "127.0.0.1".into(),
        user: "pwonly".into(),
        port: port_a,
        identity_file: Some(pw_key_str.clone()),
        proxy_jump: None,
    };
    let pw_diag = test_connection_spec_with_mode(
        &data_dir,
        "tb-pwonly",
        Some(direct_pw.clone()),
        SshAuthMode::Password,
    )
    .await
    .expect("pwonly diag");
    assert!(
        !pw_diag.reachable,
        "background SSH must never succeed or prompt on password-only user"
    );

    let sshd_before = docker_exec(&node_a, "sha256sum /etc/ssh/sshd_config");
    let prep_auth = prepare_ssh_key_authorization(&pw_key_str).expect("prepare pubkey auth");
    let out1 = docker_exec_stdin_as(&node_a, "pwonly", &prep_auth.script_preview);
    assert!(out1.contains("SSHBAY_KEY_AUTHORIZED_OK"), "first key auth output: {out1}");
    // Run a second time to verify duplicate-safe append.
    let out2 = docker_exec_stdin_as(&node_a, "pwonly", &prep_auth.script_preview);
    assert!(out2.contains("SSHBAY_KEY_AUTHORIZED_OK"), "second key auth output: {out2}");
    let auth_lines = docker_exec(&node_a, "wc -l < /home/pwonly/.ssh/authorized_keys");
    assert_eq!(auth_lines.trim(), "1", "authorized_keys append must be duplicate-safe");
    assert_eq!(
        sshd_before,
        docker_exec(&node_a, "sha256sum /etc/ssh/sshd_config"),
        "sshd_config must remain untouched"
    );
    let pw_after = test_connection_spec_with_mode(
        &data_dir,
        "tb-pwonly",
        Some(direct_pw),
        SshAuthMode::PublicKey,
    )
    .await
    .expect("pwonly after key auth");
    assert!(pw_after.reachable, "BatchMode key auth must succeed after .pub install: {pw_after:?}");

    // 3. Authoritative private trust precedence + @revoked + Host CA + HostKeyAlias.
    let fallback_kh = workspace.path().join("fallback_known_hosts");
    fs::write(&fallback_kh, format!("{kh_a_loopback}\n")).unwrap();
    let (_, bogus_pub) = generate_ephemeral_keypair(workspace.path(), "id_ed25519_bogus");
    let bogus_parts: Vec<&str> = bogus_pub.split_whitespace().collect();
    let bogus_line_a = format!("[127.0.0.1]:{port_a} {} {}", bogus_parts[0], bogus_parts[1]);

    let saved_store = fs::read_to_string(&pinned_store).unwrap();
    let rotated_store = saved_store.replace(&probe_a.known_host_line, &bogus_line_a);
    fs::write(&pinned_store, &rotated_store).unwrap();

    // Resolver MUST return only bogus_line_a from private store (never falling back to superseded kh_a_loopback).
    let resolved = resolve_authoritative_target_lines(
        &pinned_store,
        std::slice::from_ref(&fallback_kh),
        &collect_revoked_fingerprints(&[pinned_store.clone(), fallback_kh.clone()]),
        "127.0.0.1",
        port_a,
        false,
        None,
    )
    .unwrap();
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(resolved.lines[0], bogus_line_a);
    assert!(
        obs.connect(&srv_a.id, srv_a.generation).await.is_err(),
        "live connect MUST fail closed when private store rotated key differs from server even if fallback has old key"
    );

    // Restore valid private store, then verify global @revoked in fallback overrides private store.
    fs::write(&pinned_store, &saved_store).unwrap();
    let revoked_kh = workspace.path().join("revoked_known_hosts");
    fs::write(&revoked_kh, format!("@revoked {kh_a_loopback}\n")).unwrap();
    let revoked_fps = collect_revoked_fingerprints(&[pinned_store.clone(), revoked_kh]);
    let rev_err = resolve_authoritative_target_lines(
        &pinned_store,
        std::slice::from_ref(&fallback_kh),
        &revoked_fps,
        "127.0.0.1",
        port_a,
        false,
        None,
    )
    .unwrap_err();
    assert_eq!(rev_err.code, "hostKeyRevoked");

    // Verify Host CA (@cert-authority) + HostKeyAlias against live Node B's signed HostCertificate.
    let ca_pub = docker_exec(&node_b, "cat /tmp/live_ca.pub");
    let ca_parts: Vec<&str> = ca_pub.split_whitespace().collect();
    let ca_kh_file = workspace.path().join("ca_known_hosts");
    fs::write(
        &ca_kh_file,
        format!("@cert-authority live-ca-alias {} {}\n", ca_parts[0], ca_parts[1]),
    )
    .unwrap();
    let ca_out = Command::new(r"C:\Windows\System32\OpenSSH\ssh.exe")
        .args([
            "-F", "none",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "GlobalKnownHostsFile=none",
            "-o", &format!("UserKnownHostsFile=\"{}\"", ca_kh_file.to_string_lossy().replace('\\', "/")),
            "-o", "HostKeyAlias=live-ca-alias",
            "-o", "IdentitiesOnly=yes",
            "-i", &key_str,
            "-p", &port_b.to_string(),
            "ops@127.0.0.1",
            "printf CA_OK",
        ])
        .env("SSH_ASKPASS_REQUIRE", "never")
        .output()
        .expect("run live Host CA ssh");
    assert!(
        ca_out.status.success() && String::from_utf8_lossy(&ca_out.stdout) == "CA_OK",
        "Host CA + HostKeyAlias live handshake failed: stderr={}",
        String::from_utf8_lossy(&ca_out.stderr)
    );

    // 4. Live 2-hop ProxyJump (bastion-a -> target-b) + rotated jump-hop rejection.
    let direct_jump = DirectSshConfig {
        host: "target-b".into(),
        user: "ops".into(),
        port: 22,
        identity_file: Some(key_str.clone()),
        proxy_jump: Some(format!("ops@127.0.0.1:{port_a}")),
    };
    let jump_ok = test_connection_spec(&data_dir, "tb-jump", Some(direct_jump.clone()))
        .await
        .expect("live 2-hop proxyjump diag");
    assert!(jump_ok.reachable, "2-hop ProxyJump must succeed: {jump_ok:?}");

    // Rotate bastion key in private store while fallback holds old bastion key -> must fail closed!
    fs::write(&pinned_store, &rotated_store).unwrap();
    let jump_binding = resolve_binding(&SshAliasBinding {
        alias: "tb-jump".into(),
        host: "target-b".into(),
        account: "ops".into(),
        port: 22,
        known_hosts: vec![fallback_kh.clone()],
        direct: Some(direct_jump.clone()),
        proxy_jump: Some(format!("ops@127.0.0.1:{port_a}")),
        jump_hops: vec![],
        identity_override: Some(key_str.clone()),
        user_override: None,
        host_key_alias: None,
    })
    .await
    .unwrap();
    let (hop_lines, _) =
        resolve_authoritative_jump_hops_lines(&data_dir, &jump_binding.jump_hops, &jump_binding.known_hosts)
            .unwrap();
    assert_eq!(hop_lines, vec![bogus_line_a.clone()]);
    let jump_fail = test_connection_spec(&data_dir, "tb-jump", Some(direct_jump))
        .await
        .expect("rotated hop diag");
    assert!(
        !jump_fail.reachable,
        "2-hop ProxyJump MUST fail closed when bastion key is rotated in private store"
    );
    fs::write(&pinned_store, &saved_store).unwrap();

    // 5. Connect Node A & Node B via ObservationManager and run live SFTP v3, recursive,
    //    Unicode/spaces, conflict, resume, cross-host bridge, modern SCP, Legacy SCP (-O), and safe move.
    obs.connect(&srv_a.id, srv_a.generation).await.expect("connect node A");
    obs.connect(&srv_b.id, srv_b.generation).await.expect("connect node B");

    let local_stage = workspace.path().join("local_files");
    fs::create_dir_all(&local_stage).unwrap();

    // 5a. SFTP v3 upload + download with spaces & Unicode + SHA-256 verification.
    let uni_name = "release notes über 2026.txt";
    let uni_local = local_stage.join(uni_name);
    let uni_bytes = b"SSHBay live SFTP v3 unicode payload \xc3\xa4\xc3\xb6\xc3\xbc 2026\n".repeat(256);
    fs::write(&uni_local, &uni_bytes).unwrap();
    let expected_uni_sha = sha256_bytes(&uni_bytes);

    let up_uni = transfers
        .upload_local_with_opts(
            &srv_a.id,
            &uni_local.to_string_lossy(),
            "/home/ops/work",
            TransferOptions {
                protocol_override: Some(TransferProtocol::SftpOnly),
                conflict_policy: ConflictPolicy::Overwrite,
                ..Default::default()
            },
        )
        .await
        .expect("SFTP upload unicode");
    assert_eq!(up_uni.status, "completed");
    assert_eq!(up_uni.sha256.as_deref(), Some(expected_uni_sha.as_str()));

    // ConflictPolicy::Skip must leave remote file intact and report 0 bytes transferred.
    let skip_uni = transfers
        .upload_local_with_opts(
            &srv_a.id,
            &uni_local.to_string_lossy(),
            "/home/ops/work",
            TransferOptions {
                protocol_override: Some(TransferProtocol::SftpOnly),
                conflict_policy: ConflictPolicy::Skip,
                ..Default::default()
            },
        )
        .await
        .expect("SFTP skip conflict");
    assert_eq!(skip_uni.status, "completed");
    assert_eq!(skip_uni.files_skipped, Some(1));

    // Pre-seeded .sshbay-part.<8hex> partial upload resumes cleanly to exact full SHA-256.
    let resume_name = "resume_live_test.bin";
    let resume_local = local_stage.join(resume_name);
    let resume_bytes: Vec<u8> = (0u8..=255u8).cycle().take(192 * 1024).collect();
    fs::write(&resume_local, &resume_bytes).unwrap();
    let expected_resume_sha = sha256_bytes(&resume_bytes);
    let rmeta = fs::metadata(&resume_local).unwrap();
    let r_mtime = rmeta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let part_suffix = compute_part_suffix(&resume_local.to_string_lossy(), resume_bytes.len() as u64, r_mtime);
    let part_name = make_part_filename(resume_name, &part_suffix);
    docker_exec_with_stdin(
        &node_a,
        &format!(
            "cat > '/home/ops/work/{part_name}' && chown ops:ops '/home/ops/work/{part_name}'"
        ),
        &resume_bytes[..64 * 1024],
    );
    let up_resume = transfers
        .upload_local_with_opts(
            &srv_a.id,
            &resume_local.to_string_lossy(),
            "/home/ops/work",
            TransferOptions {
                protocol_override: Some(TransferProtocol::SftpOnly),
                conflict_policy: ConflictPolicy::Overwrite,
                resume: true,
                ..Default::default()
            },
        )
        .await
        .expect("SFTP resume upload");
    assert_eq!(up_resume.status, "completed");
    assert_eq!(up_resume.sha256.as_deref(), Some(expected_resume_sha.as_str()));
    assert_eq!(
        docker_exec(&node_a, "sha256sum /home/ops/work/resume_live_test.bin")
            .split_whitespace()
            .next()
            .unwrap_or(""),
        expected_resume_sha
    );
    let part_exists = docker_exec(&node_a, &format!("test -e '/home/ops/work/{part_name}' && echo YES || echo NO"));
    assert_eq!(part_exists.trim(), "NO", "resumed .sshbay-part file must be promoted/removed");

    let dl_dir = workspace.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let dl_uni = transfers
        .download_remote_with_opts(
            &srv_a.id,
            &format!("/home/ops/work/{uni_name}"),
            &dl_dir.to_string_lossy(),
            TransferOptions {
                protocol_override: Some(TransferProtocol::SftpOnly),
                conflict_policy: ConflictPolicy::Overwrite,
                ..Default::default()
            },
        )
        .await
        .expect("SFTP download unicode");
    assert_eq!(dl_uni.status, "completed");
    assert_eq!(sha256_bytes(&fs::read(dl_dir.join(uni_name)).unwrap()), expected_uni_sha);

    // 5b. Recursive directory upload + download.
    let tree_src = local_stage.join("nested_pack");
    fs::create_dir_all(tree_src.join("sub dir")).unwrap();
    fs::write(tree_src.join("root.txt"), b"root-content").unwrap();
    fs::write(tree_src.join("sub dir").join("leaf.bin"), vec![0x5Au8; 64 * 1024]).unwrap();
    let up_dir = transfers
        .upload_local_with_opts(
            &srv_a.id,
            &tree_src.to_string_lossy(),
            "/home/ops/work",
            TransferOptions {
                protocol_override: Some(TransferProtocol::SftpOnly),
                conflict_policy: ConflictPolicy::Overwrite,
                ..Default::default()
            },
        )
        .await
        .expect("SFTP recursive upload");
    assert_eq!(up_dir.status, "completed");
    assert_eq!(up_dir.files_completed, Some(2));

    let dl_tree_dir = workspace.path().join("dl_tree");
    fs::create_dir_all(&dl_tree_dir).unwrap();
    let dl_dir_res = transfers
        .download_remote_with_opts(
            &srv_a.id,
            "/home/ops/work/nested_pack",
            &dl_tree_dir.to_string_lossy(),
            TransferOptions {
                protocol_override: Some(TransferProtocol::SftpOnly),
                conflict_policy: ConflictPolicy::Overwrite,
                ..Default::default()
            },
        )
        .await
        .expect("SFTP recursive download");
    assert_eq!(dl_dir_res.status, "completed");
    assert_eq!(
        fs::read(dl_tree_dir.join("nested_pack").join("sub dir").join("leaf.bin")).unwrap(),
        vec![0x5Au8; 64 * 1024]
    );

    // 5c. Client-mediated Server A <-> Server B SFTP bridge (ForwardAgent=no).
    let bridge_res = transfers
        .bridge_remote_with_opts(
            &srv_a.id,
            &format!("/home/ops/work/{uni_name}"),
            &srv_b.id,
            "/home/ops/work",
            TransferOptions {
                conflict_policy: ConflictPolicy::Overwrite,
                ..Default::default()
            },
        )
        .await
        .expect("Server A -> Server B SFTP bridge");
    assert_eq!(bridge_res.status, "completed");
    let remote_b_sha = docker_exec(
        &node_b,
        &format!("sha256sum '/home/ops/work/{uni_name}'"),
    );
    assert_eq!(
        remote_b_sha.split_whitespace().next().unwrap_or(""),
        expected_uni_sha
    );

    // 5d. Modern scp.exe & explicit Legacy scp -O quarantine + metacharacter rejection.
    let scp_local = local_stage.join("scp_payload.txt");
    let scp_bytes = b"modern-and-legacy-scp-live-check\n".repeat(128);
    fs::write(&scp_local, &scp_bytes).unwrap();
    let expected_scp_sha = sha256_bytes(&scp_bytes);

    let mod_up = transfers
        .upload_local_with_opts(
            &srv_a.id,
            &scp_local.to_string_lossy(),
            "/home/ops/work",
            TransferOptions {
                protocol_override: Some(TransferProtocol::ModernScp),
                conflict_policy: ConflictPolicy::Overwrite,
                ..Default::default()
            },
        )
        .await
        .expect("Modern SCP upload");
    assert_eq!(mod_up.status, "completed");

    let leg_dl_dir = workspace.path().join("legacy_dl");
    fs::create_dir_all(&leg_dl_dir).unwrap();
    let leg_dl = transfers
        .download_remote_with_opts(
            &srv_a.id,
            "/home/ops/work/scp_payload.txt",
            &leg_dl_dir.to_string_lossy(),
            TransferOptions {
                protocol_override: Some(TransferProtocol::LegacyScp),
                conflict_policy: ConflictPolicy::Overwrite,
                ..Default::default()
            },
        )
        .await
        .expect("Legacy SCP (-O) quarantine download");
    assert_eq!(leg_dl.status, "completed");
    assert_eq!(
        sha256_bytes(&fs::read(leg_dl_dir.join("scp_payload.txt")).unwrap()),
        expected_scp_sha
    );
    assert_eq!(
        validate_legacy_scp_remote_path("/home/ops/work/bad;id").unwrap_err().code,
        "unsafeLegacyScpPath"
    );

    // 5e. Safe move on Node A.
    docker_exec(&node_a, "mkdir -p /tmp/ops-move-dst && chown ops:ops /tmp/ops-move-dst");
    let moved_path = remote_move(
        &data_dir,
        &store,
        &obs,
        &srv_a.id,
        "/home/ops/work/scp_payload.txt",
        "/tmp/ops-move-dst",
        true,
    )
    .await
    .expect("remote_move");
    assert_eq!(moved_path, "/tmp/ops-move-dst/scp_payload.txt");
    assert_eq!(
        docker_exec(&node_a, "sha256sum /tmp/ops-move-dst/scp_payload.txt")
            .split_whitespace()
            .next()
            .unwrap_or(""),
        expected_scp_sha
    );

    // 5f. Live SSH -N -L tunnel on dedicated 127.0.42.19 loopback IP (proves tunnels.rs + RDP-over-SSH bastion fix).
    let tunnels = TunnelManager::new(data_dir.clone(), store.clone(), obs.clone(), events_tx.clone());
    let probe_bind = std::net::TcpListener::bind(("127.0.42.19", 0)).expect("allocate ephemeral 127.0.42.19 port");
    let fwd_port = probe_bind.local_addr().unwrap().port();
    drop(probe_bind);
    let tunnel = tunnels
        .start_on_bind(&srv_a.id, "127.0.42.19", fwd_port, "target-b", 22, "Live Target-B", "local")
        .await
        .expect("start live -N -L tunnel on 127.0.42.19");
    let mut banner = [0u8; 32];
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect(("127.0.42.19", fwd_port)),
    )
    .await
    .expect("connect forwarded 127.0.42.19 port timeout")
    .expect("connect forwarded 127.0.42.19 port");
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::io::AsyncReadExt::read(&mut stream, &mut banner),
    )
    .await
    .expect("read forwarded SSH banner timeout")
    .expect("read forwarded SSH banner");
    let banner_str = String::from_utf8_lossy(&banner[..n]);
    assert!(
        banner_str.starts_with("SSH-2.0-"),
        "expected forwarded target-b SSH banner over 127.0.42.19:{fwd_port}, got `{banner_str}`"
    );
    tunnels.stop(&tunnel.id).expect("stop live tunnel");

    // 6. Live Ubuntu DepCache update collector + apt-mark hold verification on Node A.
    docker_exec(&node_a, "apt-mark hold bash >/dev/null");
    let (binding_a, _, _) = obs.verified_session(&srv_a.id).expect("verified session A");
    let upd = collect_updates(&binding_a, Some(&pinned_store))
        .await
        .expect("live Ubuntu DepCache collect_updates");
    assert!(
        matches!(upd.state.as_str(), "fresh" | "partial"),
        "live DepCache collector must run cleanly against Ubuntu 24.04 python3-apt: state={}",
        upd.state
    );
    assert!(upd.index_updated_at.is_some(), "live APT index timestamp must be populated");

    // Verify held package rejection via real production_apt.solve_package_upgrades inside Node A.
    let actions_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("remote")
        .join("actions");
    for file in ["contract.py", "linux_host.py", "production_policy.py", "production_apt.py"] {
        let content = fs::read(actions_dir.join(file)).expect("read helper py");
        docker_exec_with_stdin(
            &node_a,
            &format!("mkdir -p /tmp/sshbay-act && cat > /tmp/sshbay-act/{file}"),
            &content,
        );
    }
    let depcache_script = r#"import sys, apt, apt_pkg
sys.path.insert(0, '/tmp/sshbay-act')
from contract import Rejected
from production_apt import solve_package_upgrades

cache = apt.Cache()
try:
    solve_package_upgrades(cache, apt_pkg, ['bash'], {'bash'})
    raise AssertionError('held bash must be rejected')
except Rejected as e:
    assert e.code == 'heldPackage', f'expected heldPackage, got {e.code}'

try:
    solve_package_upgrades(cache, apt_pkg, ['coreutils'], set())
    raise AssertionError('up-to-date coreutils must be rejected as packageAlreadyCurrent')
except Rejected as e:
    assert e.code == 'packageAlreadyCurrent', f'expected packageAlreadyCurrent, got {e.code}'

print('DEPCACHE_LIVE_OK')
"#;
    let depcache_check = docker_exec_with_stdin(&node_a, "python3 -", depcache_script.as_bytes());
    assert!(
        depcache_check.contains("DEPCACHE_LIVE_OK"),
        "live DepCache helper check failed: {depcache_check}"
    );

    // 7. Final recursive host SSH isolation verification.
    let host_ssh_after = snapshot_host_ssh_hashes();
    assert_eq!(
        host_ssh_before, host_ssh_after,
        "Host SSH files (~/.ssh/** and ProgramData\\ssh\\ssh_known_hosts) MUST be 100% unchanged!"
    );
    eprintln!(
        "[track-b-live] ALL TRACK B LIVE GATES PASSED! Host SSH isolation verified across {} files.",
        host_ssh_after.len()
    );
}
