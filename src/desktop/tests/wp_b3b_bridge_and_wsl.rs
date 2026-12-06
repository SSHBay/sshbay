use sha2::{Digest, Sha256};
use sshbay_lib::commander_transfer::TransferManager;
use sshbay_lib::commander_types::TransferInfo;
use sshbay_lib::commander_wsl::parse_wsl_lxss_reg_output;
use sshbay_lib::observations::ObservationManager;
use sshbay_lib::sftp_client::SftpSession;
use sshbay_lib::sftp_wire::{
    read_packet, write_packet, SftpAttrs, WireBuf, WireReader, SSH_FXF_EXCL, SSH_FXF_TRUNC, SSH_FXP_ATTRS,
    SSH_FXP_CLOSE, SSH_FXP_DATA, SSH_FXP_EXTENDED, SSH_FXP_FSTAT, SSH_FXP_HANDLE, SSH_FXP_INIT,
    SSH_FXP_LSTAT, SSH_FXP_MKDIR, SSH_FXP_NAME, SSH_FXP_OPEN, SSH_FXP_OPENDIR, SSH_FXP_READ,
    SSH_FXP_READDIR, SSH_FXP_READLINK, SSH_FXP_REALPATH, SSH_FXP_REMOVE, SSH_FXP_RENAME,
    SSH_FXP_SETSTAT, SSH_FXP_STAT, SSH_FXP_STATUS, SSH_FXP_VERSION, SSH_FXP_WRITE, SSH_FX_EOF,
    SSH_FX_FAILURE, SSH_FX_NO_SUCH_FILE, SSH_FX_OK, SSH_FX_PERMISSION_DENIED,
};
use sshbay_lib::storage::Store;
use sshbay_lib::transfer_bridge::run_sftp_bridge_sessions;
use sshbay_lib::transfer_queue::TransferQueueState;
use sshbay_lib::transfer_types::{BandwidthLimiter, CancelReason, ConflictPolicy, TransferOptions, TransferSettings};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, oneshot};

async fn send_status<W: AsyncWrite + Unpin>(w: &mut W, id: u32, code: u32, msg: &str) {
    let mut wb = WireBuf::with_capacity(24 + msg.len());
    wb.push_u32(id);
    wb.push_u32(code);
    wb.push_str(msg);
    wb.push_str("en");
    let _ = write_packet(w, SSH_FXP_STATUS, &wb.into_inner()).await;
}

/// Mock SFTP v3 server backed by a temp directory plus optional virtual symlinks for deterministic tests.
async fn run_mock_sftp<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    mut writer: W,
    mut reader: R,
    root: PathBuf,
    virtual_symlinks: HashMap<String, String>,
    fail_writes: bool,
) {
    let mut file_handles: HashMap<Vec<u8>, PathBuf> = HashMap::new();
    let mut dir_handles: HashMap<Vec<u8>, (String, bool)> = HashMap::new();
    let mut next_h = 1u32;

    let map_path = |raw: &str| -> PathBuf {
        let rel = raw.trim_start_matches('/');
        root.join(rel)
    };

    loop {
        let Ok((ty, payload)) = read_packet(&mut reader, false).await else {
            break;
        };
        match ty {
            SSH_FXP_INIT => {
                let mut wb = WireBuf::with_capacity(64);
                wb.push_u32(3);
                wb.push_str("posix-rename@openssh.com");
                wb.push_str("1");
                wb.push_str("fsync@openssh.com");
                wb.push_str("1");
                let _ = write_packet(&mut writer, SSH_FXP_VERSION, &wb.into_inner()).await;
            }
            SSH_FXP_REALPATH => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let raw = r.read_string().unwrap();
                let norm = if raw == "." { "/home/ops".into() } else { raw };
                let mut wb = WireBuf::with_capacity(64);
                wb.push_u32(id);
                wb.push_u32(1);
                wb.push_str(&norm);
                wb.push_str(&norm);
                wb.push_attrs(&SftpAttrs { permissions: Some(0o040755), ..Default::default() });
                let _ = write_packet(&mut writer, SSH_FXP_NAME, &wb.into_inner()).await;
            }
            SSH_FXP_READLINK => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let raw = r.read_string().unwrap();
                if let Some(target) = virtual_symlinks.get(&raw) {
                    let mut wb = WireBuf::with_capacity(64);
                    wb.push_u32(id);
                    wb.push_u32(1);
                    wb.push_str(target);
                    wb.push_str(target);
                    wb.push_attrs(&SftpAttrs::default());
                    let _ = write_packet(&mut writer, SSH_FXP_NAME, &wb.into_inner()).await;
                } else {
                    send_status(&mut writer, id, SSH_FX_NO_SUCH_FILE, "not a link").await;
                }
            }
            SSH_FXP_LSTAT | SSH_FXP_STAT => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let raw = r.read_string().unwrap();
                if virtual_symlinks.contains_key(&raw) && ty == SSH_FXP_LSTAT {
                    let mut wb = WireBuf::with_capacity(48);
                    wb.push_u32(id);
                    wb.push_attrs(&SftpAttrs { size: Some(12), permissions: Some(0o120777), ..Default::default() });
                    let _ = write_packet(&mut writer, SSH_FXP_ATTRS, &wb.into_inner()).await;
                    continue;
                }
                let p = map_path(&raw);
                if let Ok(m) = std::fs::metadata(&p) {
                    let mut wb = WireBuf::with_capacity(48);
                    wb.push_u32(id);
                    wb.push_attrs(&SftpAttrs {
                        size: Some(m.len()),
                        permissions: Some(if m.is_dir() { 0o040755 } else { 0o100644 }),
                        mtime: Some(1_700_000_000),
                        ..Default::default()
                    });
                    let _ = write_packet(&mut writer, SSH_FXP_ATTRS, &wb.into_inner()).await;
                } else {
                    send_status(&mut writer, id, SSH_FX_NO_SUCH_FILE, "not found").await;
                }
            }
            SSH_FXP_FSTAT => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let h = r.read_bytes().unwrap().to_vec();
                if let Some(p) = file_handles.get(&h) {
                    let sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                    let mut wb = WireBuf::with_capacity(48);
                    wb.push_u32(id);
                    wb.push_attrs(&SftpAttrs { size: Some(sz), permissions: Some(0o100644), ..Default::default() });
                    let _ = write_packet(&mut writer, SSH_FXP_ATTRS, &wb.into_inner()).await;
                } else {
                    send_status(&mut writer, id, SSH_FX_NO_SUCH_FILE, "bad handle").await;
                }
            }
            SSH_FXP_OPENDIR => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let raw = r.read_string().unwrap();
                let h = next_h.to_be_bytes().to_vec();
                next_h += 1;
                dir_handles.insert(h.clone(), (raw, false));
                let mut wb = WireBuf::with_capacity(16);
                wb.push_u32(id);
                wb.push_bytes(&h);
                let _ = write_packet(&mut writer, SSH_FXP_HANDLE, &wb.into_inner()).await;
            }
            SSH_FXP_READDIR => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let h = r.read_bytes().unwrap().to_vec();
                let Some((dir_path, sent)) = dir_handles.get_mut(&h) else {
                    send_status(&mut writer, id, SSH_FX_NO_SUCH_FILE, "bad dir").await;
                    continue;
                };
                if *sent {
                    send_status(&mut writer, id, SSH_FX_EOF, "").await;
                    continue;
                }
                *sent = true;
                let disk_dir = map_path(dir_path);
                let mut items: Vec<(String, SftpAttrs)> = Vec::new();
                if let Ok(rd) = std::fs::read_dir(&disk_dir) {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().into_owned();
                        let meta = e.metadata().unwrap();
                        items.push((
                            name,
                            SftpAttrs {
                                size: Some(meta.len()),
                                permissions: Some(if meta.is_dir() { 0o040755 } else { 0o100644 }),
                                mtime: Some(1_700_000_000),
                                ..Default::default()
                            },
                        ));
                    }
                }
                let prefix = format!("{}/", dir_path.trim_end_matches('/'));
                for sym_path in virtual_symlinks.keys() {
                    if let Some(rest) = sym_path.strip_prefix(&prefix) {
                        if !rest.contains('/') {
                            items.push((
                                rest.to_string(),
                                SftpAttrs { size: Some(12), permissions: Some(0o120777), ..Default::default() },
                            ));
                        }
                    }
                }
                if items.is_empty() {
                    send_status(&mut writer, id, SSH_FX_EOF, "").await;
                } else {
                    let mut wb = WireBuf::with_capacity(256);
                    wb.push_u32(id);
                    wb.push_u32(items.len() as u32);
                    for (name, attrs) in items {
                        wb.push_str(&name);
                        wb.push_str(&name);
                        wb.push_attrs(&attrs);
                    }
                    let _ = write_packet(&mut writer, SSH_FXP_NAME, &wb.into_inner()).await;
                }
            }
            SSH_FXP_MKDIR => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let p = map_path(&r.read_string().unwrap());
                let _ = r.read_attrs();
                let _ = std::fs::create_dir_all(&p);
                send_status(&mut writer, id, SSH_FX_OK, "").await;
            }
            SSH_FXP_OPEN => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let p = map_path(&r.read_string().unwrap());
                let flags = r.read_u32().unwrap();
                let _ = r.read_attrs();
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if flags & SSH_FXF_EXCL != 0 && p.exists() {
                    send_status(&mut writer, id, SSH_FX_FAILURE, "file already exists (EXCL)").await;
                    continue;
                }
                if flags & SSH_FXF_TRUNC != 0 {
                    let _ = std::fs::write(&p, b"");
                } else if !p.exists() && (flags & 0x08 != 0) {
                    let _ = std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(&p);
                }
                let h = next_h.to_be_bytes().to_vec();
                next_h += 1;
                file_handles.insert(h.clone(), p);
                let mut wb = WireBuf::with_capacity(16);
                wb.push_u32(id);
                wb.push_bytes(&h);
                let _ = write_packet(&mut writer, SSH_FXP_HANDLE, &wb.into_inner()).await;
            }
            SSH_FXP_WRITE => {
                use std::io::{Seek, SeekFrom, Write};
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let h = r.read_bytes().unwrap().to_vec();
                let off = r.read_u64().unwrap();
                let data = r.read_bytes().unwrap();
                if fail_writes {
                    send_status(&mut writer, id, SSH_FX_PERMISSION_DENIED, "disk quota exceeded").await;
                    continue;
                }
                if let Some(p) = file_handles.get(&h) {
                    let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(p).unwrap();
                    f.seek(SeekFrom::Start(off)).unwrap();
                    f.write_all(data).unwrap();
                    send_status(&mut writer, id, SSH_FX_OK, "").await;
                }
            }
            SSH_FXP_READ => {
                use std::io::{Read, Seek, SeekFrom};
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let h = r.read_bytes().unwrap().to_vec();
                let off = r.read_u64().unwrap();
                let len = r.read_u32().unwrap() as usize;
                if let Some(p) = file_handles.get(&h) {
                    let mut f = std::fs::File::open(p).unwrap();
                    let flen = f.metadata().unwrap().len();
                    if off >= flen {
                        send_status(&mut writer, id, SSH_FX_EOF, "").await;
                    } else {
                        f.seek(SeekFrom::Start(off)).unwrap();
                        let mut buf = vec![0u8; len];
                        let n = f.read(&mut buf).unwrap();
                        let mut wb = WireBuf::with_capacity(16 + n);
                        wb.push_u32(id);
                        wb.push_bytes(&buf[..n]);
                        let _ = write_packet(&mut writer, SSH_FXP_DATA, &wb.into_inner()).await;
                    }
                }
            }
            SSH_FXP_CLOSE => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let h = r.read_bytes().unwrap().to_vec();
                file_handles.remove(&h);
                dir_handles.remove(&h);
                send_status(&mut writer, id, SSH_FX_OK, "").await;
            }
            SSH_FXP_REMOVE => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let p = map_path(&r.read_string().unwrap());
                let _ = std::fs::remove_file(&p);
                send_status(&mut writer, id, SSH_FX_OK, "").await;
            }
            SSH_FXP_RENAME => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let old_p = map_path(&r.read_string().unwrap());
                let new_p = map_path(&r.read_string().unwrap());
                let _ = std::fs::rename(&old_p, &new_p);
                send_status(&mut writer, id, SSH_FX_OK, "").await;
            }
            SSH_FXP_SETSTAT => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                send_status(&mut writer, id, SSH_FX_OK, "").await;
            }
            SSH_FXP_EXTENDED => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let name = r.read_string().unwrap();
                if name == "posix-rename@openssh.com" {
                    let old_p = map_path(&r.read_string().unwrap());
                    let new_p = map_path(&r.read_string().unwrap());
                    let _ = std::fs::remove_file(&new_p);
                    let _ = std::fs::rename(&old_p, &new_p);
                }
                send_status(&mut writer, id, SSH_FX_OK, "").await;
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn cross_host_bridge_streams_single_file_and_recursive_dir_with_conflicts_and_symlink_skip() {
    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();

    // Seed Server A: single 180 KiB file + recursive release/ directory + virtual symlink
    let src_data: Vec<u8> = (0..(180 * 1024)).map(|i| ((i * 37 + 13) % 251) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&src_data));
    std::fs::create_dir_all(tmp_a.path().join("srv/artifacts")).unwrap();
    std::fs::write(tmp_a.path().join("srv/artifacts/payload.bin"), &src_data).unwrap();
    std::fs::create_dir_all(tmp_a.path().join("srv/release/nested")).unwrap();
    std::fs::write(tmp_a.path().join("srv/release/conf.toml"), b"port = 8080\n").unwrap();
    std::fs::write(tmp_a.path().join("srv/release/nested/app.bin"), b"binary-v2").unwrap();
    std::fs::create_dir_all(tmp_b.path().join("srv/deploy")).unwrap();

    let mut syms_a = HashMap::new();
    syms_a.insert("/srv/release/current".to_string(), "/opt/release-4".to_string());

    let (a_c2s_w, a_c2s_r) = tokio::io::duplex(256 * 1024);
    let (a_s2c_w, a_s2c_r) = tokio::io::duplex(256 * 1024);
    let (b_c2s_w, b_c2s_r) = tokio::io::duplex(256 * 1024);
    let (b_s2c_w, b_s2c_r) = tokio::io::duplex(256 * 1024);

    let srv_a = tokio::spawn(run_mock_sftp(a_s2c_w, a_c2s_r, tmp_a.path().to_path_buf(), syms_a, false));
    let srv_b = tokio::spawn(run_mock_sftp(b_s2c_w, b_c2s_r, tmp_b.path().to_path_buf(), HashMap::new(), false));

    let mut sess_a = SftpSession::new(a_c2s_w, a_s2c_r);
    let mut sess_b = SftpSession::new(b_c2s_w, b_s2c_r);
    sess_a.handshake().await.unwrap();
    sess_b.handshake().await.unwrap();

    // Verify SFTP READLINK resolves symlink target on Server A
    let target = sess_a.readlink("/srv/release/current").await.unwrap();
    assert_eq!(target, "/opt/release-4");

    let limiter = BandwidthLimiter::new(0);
    // 1. Single file bridge A -> B
    let (_tx1, rx1) = oneshot::channel();
    let out = run_sftp_bridge_sessions(
        &mut sess_a,
        &mut sess_b,
        "/srv/artifacts/payload.bin",
        "/srv/deploy",
        &TransferOptions { preserve_timestamps: true, ..Default::default() },
        &limiter,
        rx1,
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(out.bytes, src_data.len() as u64);
    assert_eq!(out.sha256.as_deref(), Some(expected_sha.as_str()));
    assert_eq!(out.files_completed, 1);
    assert_eq!(std::fs::read(tmp_b.path().join("srv/deploy/payload.bin")).unwrap(), src_data);
    // Zero stray .sshbay-part files left on Server B
    let b_names: HashSet<String> = std::fs::read_dir(tmp_b.path().join("srv/deploy"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(b_names.iter().all(|n| !n.contains(".sshbay-part.")));

    // 2. Ask conflict rejects duplicate; Rename creates numbered copy; Skip counts skipped
    let (_tx2, rx2) = oneshot::channel();
    let err = run_sftp_bridge_sessions(
        &mut sess_a, &mut sess_b, "/srv/artifacts/payload.bin", "/srv/deploy",
        &TransferOptions { conflict_policy: ConflictPolicy::Ask, ..Default::default() },
        &limiter, rx2, |_| {},
    ).await.unwrap_err();
    assert_eq!(err.code, "fileExists");

    let (_tx3, rx3) = oneshot::channel();
    let renamed = run_sftp_bridge_sessions(
        &mut sess_a, &mut sess_b, "/srv/artifacts/payload.bin", "/srv/deploy",
        &TransferOptions { conflict_policy: ConflictPolicy::Rename, ..Default::default() },
        &limiter, rx3, |_| {},
    ).await.unwrap();
    assert!(renamed.dest_path.ends_with("payload (1).bin"));
    assert_eq!(std::fs::read(tmp_b.path().join("srv/deploy/payload (1).bin")).unwrap(), src_data);

    let (_tx4, rx4) = oneshot::channel();
    let skipped = run_sftp_bridge_sessions(
        &mut sess_a, &mut sess_b, "/srv/artifacts/payload.bin", "/srv/deploy",
        &TransferOptions { conflict_policy: ConflictPolicy::Skip, ..Default::default() },
        &limiter, rx4, |_| {},
    ).await.unwrap();
    assert_eq!(skipped.files_skipped, 1);

    // 3. Recursive directory bridge skips symlinks and preserves subdirectory hierarchy
    let (_tx5, rx5) = oneshot::channel();
    let dir_out = run_sftp_bridge_sessions(
        &mut sess_a, &mut sess_b, "/srv/release", "/srv/deploy",
        &TransferOptions::default(), &limiter, rx5, |_| {},
    ).await.unwrap();
    assert_eq!(dir_out.files_completed, 2);
    assert_eq!(dir_out.files_total, 2);
    assert_eq!(dir_out.symlinks_skipped, 1);
    assert_eq!(std::fs::read(tmp_b.path().join("srv/deploy/release/conf.toml")).unwrap(), b"port = 8080\n");
    assert_eq!(std::fs::read(tmp_b.path().join("srv/deploy/release/nested/app.bin")).unwrap(), b"binary-v2");
    assert!(!tmp_b.path().join("srv/deploy/release/current").exists());

    drop(sess_a);
    drop(sess_b);
    let _ = srv_a.await;
    let _ = srv_b.await;
}

#[tokio::test]
async fn bridge_rejects_same_server_enforces_shell_and_dual_host_queue_cancel() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(tmp.path().join("control.sqlite3")).unwrap());
    let (tx, _rx) = broadcast::channel(32);
    let obs = Arc::new(ObservationManager::new(tmp.path().to_path_buf(), store.clone(), tx.clone()));
    let mgr = TransferManager::new(tmp.path().to_path_buf(), store.clone(), obs, tx.clone());

    let srv_a = store.add_server("Staging A", "staging-a").unwrap();
    let srv_b = store.add_server("Prod B RO", "prod-b").unwrap();

    // Same-server rejected
    let same_err = mgr
        .bridge_remote_with_opts(&srv_a.id, "/etc/hosts", &srv_a.id, "/tmp", TransferOptions::default())
        .await
        .unwrap_err();
    assert_eq!(same_err.code, "sameServer");

    // Read-only destination rejected with shellDenied
    let ro_err = mgr
        .bridge_remote_with_opts(&srv_a.id, "/etc/hosts", &srv_b.id, "/tmp", TransferOptions::default())
        .await
        .unwrap_err();
    assert_eq!(ro_err.code, "shellDenied");

    // Dual-host slot accounting & cancel_for_server on source host
    let q = TransferQueueState::new(store.clone(), tx);
    q.update_settings(TransferSettings { max_concurrent: 4, max_per_host: 1, bandwidth_limit_kbps: 0, preserve_timestamps: false }).unwrap();
    let info1 = TransferInfo::new_queued("br-1".into(), &srv_b.id, "bridge", "a:/x".into(), "b:/x".into(), 10, "sftpBridge");
    let rx1 = q.enqueue_with_secondary(info1, None, Some(srv_a.id.clone())).unwrap();
    q.acquire_slot("br-1", &srv_b.id).await.unwrap();
    // Second job targeting srv_a must stay queued while br-1 holds srv_a via secondary_server_id
    let info2 = TransferInfo::new_queued("br-2".into(), &srv_a.id, "upload", "local".into(), "/x".into(), 10, "sftp");
    let _rx2 = q.enqueue(info2, None).unwrap();
    assert_eq!(q.active_or_queued_count(), 2);

    // Disconnecting source server A cancels both active br-1 (signal) and queued br-2 (immediate)
    q.cancel_for_server(&srv_a.id);
    assert_eq!(rx1.await.unwrap(), CancelReason::UserCancel);
    q.finish("br-1", "cancelled", Default::default());
    assert_eq!(q.active_or_queued_count(), 0);

    // WSL registry parser sanity check
    let wsl = parse_wsl_lxss_reg_output("    DistributionName    REG_SZ    Ubuntu-24.04\n    DistributionName    REG_SZ    docker-desktop-data\n");
    assert_eq!(wsl.len(), 1);
    assert_eq!(wsl[0].path, r"\\wsl.localhost\Ubuntu-24.04");
}

#[tokio::test]
async fn bridge_large_file_write_error_terminates_without_duplex_deadlock() {
    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let big = vec![0xABu8; 600 * 1024];
    std::fs::create_dir_all(tmp_a.path().join("srv")).unwrap();
    std::fs::write(tmp_a.path().join("srv/big.bin"), &big).unwrap();
    std::fs::create_dir_all(tmp_b.path().join("dst")).unwrap();

    let (a_c2s_w, a_c2s_r) = tokio::io::duplex(256 * 1024);
    let (a_s2c_w, a_s2c_r) = tokio::io::duplex(256 * 1024);
    let (b_c2s_w, b_c2s_r) = tokio::io::duplex(256 * 1024);
    let (b_s2c_w, b_s2c_r) = tokio::io::duplex(256 * 1024);
    let srv_a = tokio::spawn(run_mock_sftp(a_s2c_w, a_c2s_r, tmp_a.path().to_path_buf(), HashMap::new(), false));
    let srv_b = tokio::spawn(run_mock_sftp(b_s2c_w, b_c2s_r, tmp_b.path().to_path_buf(), HashMap::new(), true));

    let mut sess_a = SftpSession::new(a_c2s_w, a_s2c_r);
    let mut sess_b = SftpSession::new(b_c2s_w, b_s2c_r);
    sess_a.handshake().await.unwrap();
    sess_b.handshake().await.unwrap();

    let (_tx, rx) = oneshot::channel();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        run_sftp_bridge_sessions(
            &mut sess_a, &mut sess_b, "/srv/big.bin", "/dst",
            &TransferOptions::default(), &BandwidthLimiter::new(0), rx, |_| {},
        ),
    )
    .await
    .expect("bridge must not deadlock when destination write fails on >256 KiB file");
    let err = res.unwrap_err();
    assert_eq!(err.code, "permissionDenied");

    drop(sess_a);
    drop(sess_b);
    let _ = srv_a.await;
    let _ = srv_b.await;
}

#[tokio::test]
async fn bridge_mid_stream_user_cancel_and_lock_interrupt_terminate_cleanly() {
    for (reason, expected_code) in [
        (CancelReason::UserCancel, "transferCancelled"),
        (CancelReason::LockInterrupt, "sessionInterrupted"),
    ] {
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();
        let big = vec![0x42u8; 640 * 1024];
        std::fs::create_dir_all(tmp_a.path().join("srv")).unwrap();
        std::fs::write(tmp_a.path().join("srv/stream.bin"), &big).unwrap();
        std::fs::create_dir_all(tmp_b.path().join("dst")).unwrap();

        let (a_c2s_w, a_c2s_r) = tokio::io::duplex(256 * 1024);
        let (a_s2c_w, a_s2c_r) = tokio::io::duplex(256 * 1024);
        let (b_c2s_w, b_c2s_r) = tokio::io::duplex(256 * 1024);
        let (b_s2c_w, b_s2c_r) = tokio::io::duplex(256 * 1024);
        let srv_a = tokio::spawn(run_mock_sftp(a_s2c_w, a_c2s_r, tmp_a.path().to_path_buf(), HashMap::new(), false));
        let srv_b = tokio::spawn(run_mock_sftp(b_s2c_w, b_c2s_r, tmp_b.path().to_path_buf(), HashMap::new(), false));

        let mut sess_a = SftpSession::new(a_c2s_w, a_s2c_r);
        let mut sess_b = SftpSession::new(b_c2s_w, b_s2c_r);
        sess_a.handshake().await.unwrap();
        sess_b.handshake().await.unwrap();

        let (tx, rx) = oneshot::channel();
        let _ = tx.send(reason);
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            run_sftp_bridge_sessions(
                &mut sess_a, &mut sess_b, "/srv/stream.bin", "/dst",
                &TransferOptions::default(), &BandwidthLimiter::new(0), rx, |_| {},
            ),
        )
        .await
        .expect("bridge cancel/lock must terminate promptly");
        assert_eq!(res.unwrap_err().code, expected_code);
        assert!(!tmp_b.path().join("dst/stream.bin").exists());

        drop(sess_a);
        drop(sess_b);
        let _ = srv_a.await;
        let _ = srv_b.await;
    }
}
