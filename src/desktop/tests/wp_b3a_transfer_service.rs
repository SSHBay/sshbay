use sha2::{Digest, Sha256};
use sshbay_lib::action_types::ChangeOperation;
use sshbay_lib::commander_local_guard::{ensure_allowed_local_commander_path, ensure_safe_local_delete};
use sshbay_lib::commander_types::{validate_local_disk_path, TransferInfo};
use sshbay_lib::scp_provider::{
    audit_and_promote_quarantine, validate_legacy_scp_remote_path, ScpQuarantineGuard,
};
use sshbay_lib::sftp_client::{classify_sftp_handshake_failure, SftpSession};
use sshbay_lib::sftp_path::{ensure_safe_sftp_mutate, normalize_sftp_input_path};
use sshbay_lib::sftp_transfer::{sftp_download_single_file, sftp_upload_single_file};
use sshbay_lib::sftp_wire::{
    read_packet, write_packet, SftpAttrs, WireBuf, WireReader, SSH_FXF_TRUNC, SSH_FXP_ATTRS,
    SSH_FXP_CLOSE, SSH_FXP_DATA, SSH_FXP_EXTENDED, SSH_FXP_FSTAT, SSH_FXP_HANDLE, SSH_FXP_INIT,
    SSH_FXP_LSTAT, SSH_FXP_OPEN, SSH_FXP_READ, SSH_FXP_REMOVE, SSH_FXP_RENAME, SSH_FXP_STAT,
    SSH_FXP_STATUS, SSH_FXP_VERSION, SSH_FXP_WRITE, SSH_FX_EOF, SSH_FX_NO_SUCH_FILE, SSH_FX_OK,
};
use sshbay_lib::ssh_auth::SshAuthMode;
use sshbay_lib::storage::Store;
use sshbay_lib::transfer_queue::{FinishUpdate, TransferQueueState};
use sshbay_lib::transfer_types::{
    compute_part_suffix, make_part_filename, BandwidthLimiter, CancelReason, ConflictPolicy,
    TransferOptions, TransferSettings,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, oneshot};

/// In-process mock SFTP v3 server backed by a real temp directory, supporting optional short reads.
async fn run_mock_sftp_server<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    mut writer: W,
    mut reader: R,
    root: PathBuf,
    short_read_cap: Option<usize>,
) {
    let mut handles: HashMap<Vec<u8>, PathBuf> = HashMap::new();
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
            SSH_FXP_LSTAT | SSH_FXP_STAT => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let p = map_path(&r.read_string().unwrap());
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
                if let Some(p) = handles.get(&h) {
                    let sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                    let mut wb = WireBuf::with_capacity(48);
                    wb.push_u32(id);
                    wb.push_attrs(&SftpAttrs { size: Some(sz), permissions: Some(0o100644), ..Default::default() });
                    let _ = write_packet(&mut writer, SSH_FXP_ATTRS, &wb.into_inner()).await;
                } else {
                    send_status(&mut writer, id, SSH_FX_NO_SUCH_FILE, "bad handle").await;
                }
            }
            SSH_FXP_OPEN => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let p = map_path(&r.read_string().unwrap());
                let flags = r.read_u32().unwrap();
                let _ = r.read_attrs();
                if flags & SSH_FXF_TRUNC != 0 {
                    let _ = std::fs::write(&p, b"");
                } else if !p.exists() && (flags & 0x08 != 0) {
                    let _ = std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(&p);
                }
                let h = next_h.to_be_bytes().to_vec();
                next_h += 1;
                handles.insert(h.clone(), p);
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
                if let Some(p) = handles.get(&h) {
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
                let cap = short_read_cap.map(|c| c.min(len)).unwrap_or(len);
                if let Some(p) = handles.get(&h) {
                    let mut f = std::fs::File::open(p).unwrap();
                    let flen = f.metadata().unwrap().len();
                    if off >= flen {
                        send_status(&mut writer, id, SSH_FX_EOF, "").await;
                    } else {
                        f.seek(SeekFrom::Start(off)).unwrap();
                        let mut buf = vec![0u8; cap];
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
                handles.remove(&h);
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
                let old = map_path(&r.read_string().unwrap());
                let new = map_path(&r.read_string().unwrap());
                let _ = std::fs::rename(&old, &new);
                send_status(&mut writer, id, SSH_FX_OK, "").await;
            }
            SSH_FXP_EXTENDED => {
                let mut r = WireReader::new(&payload);
                let id = r.read_u32().unwrap();
                let ext = r.read_string().unwrap();
                if ext == "posix-rename@openssh.com" {
                    let old = map_path(&r.read_string().unwrap());
                    let new = map_path(&r.read_string().unwrap());
                    let _ = std::fs::rename(&old, &new);
                }
                send_status(&mut writer, id, SSH_FX_OK, "").await;
            }
            _ => {}
        }
    }
}

async fn send_status<W: AsyncWrite + Unpin>(writer: &mut W, id: u32, code: u32, msg: &str) {
    let mut wb = WireBuf::with_capacity(24 + msg.len());
    wb.push_u32(id);
    wb.push_u32(code);
    wb.push_str(msg);
    wb.push_str("en");
    let _ = write_packet(writer, SSH_FXP_STATUS, &wb.into_inner()).await;
}

#[tokio::test]
async fn sftp_pipelined_upload_download_short_read_and_part_resume_match_exact_sha256() {
    let remote_dir = tempfile::tempdir().unwrap();
    let local_dir = tempfile::tempdir().unwrap();

    // 140 KiB deterministic payload (> 4 chunks) to test pipelining, short reads, and mid-file resume.
    let payload: Vec<u8> = (0..(140 * 1024)).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let src_file = local_dir.path().join("artifact.bin");
    std::fs::write(&src_file, &payload).unwrap();

    // Pre-seed a 50 KiB partial file on the "remote" side to verify upload byte-offset resume!
    let meta = std::fs::metadata(&src_file).unwrap();
    let mtime = meta.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let suffix = compute_part_suffix(&src_file.to_string_lossy(), payload.len() as u64, mtime);
    let part_name = make_part_filename("artifact.bin", &suffix);
    std::fs::write(remote_dir.path().join(&part_name), &payload[..(50 * 1024)]).unwrap();

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let (cr, cw) = tokio::io::split(client_io);
    let (sr, sw) = tokio::io::split(server_io);
    // Simulate a server returning short reads of 7,000 bytes (< 32 KiB) mid-file!
    let srv_task = tokio::spawn(run_mock_sftp_server(sw, sr, remote_dir.path().to_path_buf(), Some(7_000)));

    let mut session = SftpSession::new(cw, cr);
    session.handshake().await.unwrap();
    assert!(session.supports_posix_rename && session.supports_fsync);

    let limiter = BandwidthLimiter::new(0);
    let opts_resume = TransferOptions {
        conflict_policy: ConflictPolicy::Overwrite,
        resume: true,
        ..Default::default()
    };
    let (_tx, mut rx) = oneshot::channel();
    let (sent, up_sha, remote_dest) = sftp_upload_single_file(
        &mut session,
        &src_file,
        "/",
        "artifact.bin",
        &opts_resume,
        &limiter,
        &mut rx,
        |_, _, _| {},
    )
    .await
    .unwrap();
    assert_eq!(sent, payload.len() as u64);
    assert_eq!(up_sha, expected_sha);
    assert_eq!(remote_dest, "/artifact.bin");
    assert_eq!(std::fs::read(remote_dir.path().join("artifact.bin")).unwrap(), payload);

    // Pre-seed a 30 KiB local partial file and download with short reads (7,000B) + resume!
    let dl_dir = local_dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let dl_suffix = compute_part_suffix("/artifact.bin", payload.len() as u64, 1_700_000_000);
    let dl_part = dl_dir.join(make_part_filename("artifact.bin", &dl_suffix));
    std::fs::write(&dl_part, &payload[..(30 * 1024)]).unwrap();

    let (_tx2, mut rx2) = oneshot::channel();
    let (got, dl_sha, final_local) = sftp_download_single_file(
        &mut session,
        "/artifact.bin",
        &dl_dir,
        &opts_resume,
        &limiter,
        &mut rx2,
        |_, _, _, _| {},
    )
    .await
    .unwrap();
    assert_eq!(got, payload.len() as u64);
    assert_eq!(dl_sha, expected_sha);
    assert_eq!(std::fs::read(&final_local).unwrap(), payload);

    drop(session);
    let _ = srv_task.await;
}

#[test]
fn sftp_subsystem_unavailable_never_silently_downgrades_and_blocks_revoked() {
    let good_fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let revoked_fp = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    let revoked = HashSet::from([revoked_fp.to_string()]);
    let err_sub = classify_sftp_handshake_failure(
        sshbay_lib::error::AppError::unavailable("sftpStreamClosed", "closed"),
        &format!(
            "debug1: Server host key: ssh-ed25519 {good_fp}\n\
             debug1: Host '10.0.0.5' is known and matches the ED25519 host key.\n\
             debug1: Authenticated to 10.0.0.5\n\
             subsystem request failed on channel 0\n"
        ),
        1,
        SshAuthMode::Auto,
        false,
        good_fp,
        &revoked,
    );
    assert_eq!(err_sub.code, "sftpSubsystemUnavailable");

    // Case A: OpenSSH itself rejected the @revoked host key during KEX.
    let err_rev_ssh = classify_sftp_handshake_failure(
        sshbay_lib::error::AppError::unavailable("sftpStreamClosed", "closed"),
        &format!("debug1: Server host key: ssh-ed25519 {revoked_fp}\nHost key for 10.0.0.5 is revoked\n"),
        255,
        SshAuthMode::Auto,
        false,
        revoked_fp,
        &revoked,
    );
    assert_eq!(err_rev_ssh.code, "hostKeyRevoked");

    // Case B: Defense-in-depth when stderr matches a key present in the collected revoked set.
    let err_rev_local = classify_sftp_handshake_failure(
        sshbay_lib::error::AppError::unavailable("sftpStreamClosed", "closed"),
        &format!(
            "debug1: Server host key: ssh-ed25519 {revoked_fp}\n\
             debug1: Host '10.0.0.5' is known and matches the ED25519 host key.\n"
        ),
        255,
        SshAuthMode::Auto,
        false,
        revoked_fp,
        &revoked,
    );
    assert_eq!(err_rev_local.code, "hostKeyRevoked");

    // H3 regression: sftpBannerPollution after auth MUST stay sftpBannerPollution (never sftpSubsystemUnavailable).
    let err_banner = classify_sftp_handshake_failure(
        sshbay_lib::error::AppError::unavailable("sftpBannerPollution", "banner text"),
        &format!(
            "debug1: Server host key: ssh-ed25519 {good_fp}\n\
             debug1: Host '10.0.0.5' is known and matches the ED25519 host key.\n\
             debug1: Authenticated to 10.0.0.5 ([10.0.0.5]:22) using \"publickey\".\n"
        ),
        1,
        SshAuthMode::Auto,
        false,
        good_fp,
        &revoked,
    );
    assert_eq!(err_banner.code, "sftpBannerPollution");
}

#[test]
fn scp_cve_2019_6111_quarantine_and_cve_2020_15778_metachar_defenses() {
    // C1 + CVE-2020-15778 strict allowlist rejection in Legacy SCP (-O), including spaces & flag splitting.
    for bad in [
        "/tmp/`id`",
        "/tmp/$(calc)",
        "/tmp/a;rm -rf /",
        "/tmp/file\nname",
        "/tmp/*.conf",
        "/tmp/'quoted'",
        "/tmp/a -S /tmp/evil",
        "/tmp/a /etc/passwd",
        "/tmp/foo#bar",
        "/tmp/a=b",
    ] {
        assert_eq!(validate_legacy_scp_remote_path(bad).unwrap_err().code, "unsafeLegacyScpPath", "should reject: {bad}");
    }
    assert!(validate_legacy_scp_remote_path("/home/ops/release-1.0.tar.gz").is_ok());

    // C7 regression: SFTP path guards block `.` segments, `~/..\..\Windows`, drive-relative, and NTFS ADS roots.
    assert!(normalize_sftp_input_path("/etc/.").is_err());
    assert!(normalize_sftp_input_path("~/..\\..\\Windows\\System32").is_err());
    assert!(normalize_sftp_input_path("C:relative.txt").is_err());
    assert_eq!(ensure_safe_sftp_mutate("/C:/Windows.", None).unwrap_err().code, "protectedPath");
    assert_eq!(ensure_safe_sftp_mutate("/C:/Windows::$DATA", None).unwrap_err().code, "protectedPath");

    // CVE-2019-6111 quarantine audit blocks wrong filename & unrequested sibling files.
    let dest = tempfile::tempdir().unwrap();
    {
        let q = ScpQuarantineGuard::create(dest.path()).unwrap();
        std::fs::write(q.dir.join("evil.txt"), b"pwned").unwrap();
        let err = audit_and_promote_quarantine(&q.dir, "expected.txt", dest.path(), ConflictPolicy::Overwrite).unwrap_err();
        assert_eq!(err.code, "scpQuarantineViolation");
    }
    assert!(!dest.path().join("evil.txt").exists());

    // Unrequested extra sibling file alongside expected file -> blocked!
    {
        let q = ScpQuarantineGuard::create(dest.path()).unwrap();
        std::fs::write(q.dir.join("expected.txt"), b"ok").unwrap();
        std::fs::write(q.dir.join(".bashrc"), b"bad").unwrap();
        let err = audit_and_promote_quarantine(&q.dir, "expected.txt", dest.path(), ConflictPolicy::Overwrite).unwrap_err();
        assert_eq!(err.code, "scpQuarantineViolation");
    }
    assert!(!dest.path().join(".bashrc").exists());
    assert!(!dest.path().join("expected.txt").exists());

    // Clean expected file promotes cleanly and removes staging dir on drop.
    let stage_path = {
        let q = ScpQuarantineGuard::create(dest.path()).unwrap();
        std::fs::write(q.dir.join("good.txt"), b"hello-scp").unwrap();
        let (final_p, bytes, sha, cnt) =
            audit_and_promote_quarantine(&q.dir, "good.txt", dest.path(), ConflictPolicy::Ask).unwrap();
        assert_eq!(final_p, dest.path().join("good.txt"));
        assert_eq!(bytes, 9);
        assert_eq!(cnt, 1);
        assert!(sha.is_some());
        q.dir.clone()
    };
    assert!(!stage_path.exists());
}

#[cfg(windows)]
#[test]
fn wsl_localhost_paths_allowed_while_wsl_ssh_and_arbitrary_smb_unc_blocked() {
    assert!(validate_local_disk_path(r"\\wsl.localhost\Ubuntu-24.04\home\ops\file.txt").is_ok());
    assert!(ensure_allowed_local_commander_path(std::path::Path::new(
        r"\\wsl.localhost\Ubuntu-24.04\home\ops\file.txt"
    ))
    .is_ok());

    assert_eq!(
        ensure_allowed_local_commander_path(std::path::Path::new(
            r"\\wsl.localhost\Ubuntu-24.04\home\ops\.ssh\id_ed25519"
        ))
        .unwrap_err()
        .code,
        "protectedPath"
    );
    assert_eq!(
        ensure_safe_local_delete(std::path::Path::new(r"\\wsl.localhost\Ubuntu-24.04\etc"))
            .unwrap_err()
            .code,
        "protectedPath"
    );
    assert_eq!(
        validate_local_disk_path(r"\\192.0.2.1\share\secret.txt").unwrap_err().code,
        "invalidPath"
    );
    assert_eq!(
        validate_local_disk_path(r"\\attacker.example\smb\a").unwrap_err().code,
        "invalidPath"
    );
    // C6 regression: WSL2 `/mnt/<drive>` projection blocks `%LOCALAPPDATA%\SSHBay`, `C:\Windows`, and `\\wsl$\`.
    assert_eq!(
        ensure_allowed_local_commander_path(std::path::Path::new(r"\\wsl$\Ubuntu-24.04\home\ops\a.txt"))
            .unwrap_err()
            .code,
        "uncBlocked"
    );
    assert_eq!(
        ensure_safe_local_delete(std::path::Path::new(r"\\wsl.localhost\Ubuntu-24.04\mnt\c\Windows"))
            .unwrap_err()
            .code,
        "protectedPath"
    );
    if let Some(local_app) = dirs::data_local_dir() {
        let la_str = local_app.to_string_lossy();
        if let Some((drive, rest)) = la_str.split_once(":\\") {
            let wsl_sshbay = format!(r"\\wsl.localhost\Ubuntu-24.04\mnt\{}\{}\SSHBay\control.sqlite3", drive.to_ascii_lowercase(), rest);
            assert_eq!(
                ensure_allowed_local_commander_path(std::path::Path::new(&wsl_sshbay))
                    .unwrap_err()
                    .code,
                "protectedPath"
            );
        }
    }
}

#[tokio::test]
async fn bounded_transfer_queue_schedules_10_jobs_without_quota_error_and_marks_lock_interrupted() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path().join("control.sqlite3")).unwrap());
    let s1 = store.add_server("Node 1", "n1").unwrap();
    let (tx, _rx) = broadcast::channel(128);
    let q = Arc::new(TransferQueueState::new(store.clone(), tx));
    q.update_settings(TransferSettings { max_concurrent: 4, max_per_host: 2, bandwidth_limit_kbps: 0, preserve_timestamps: false }).unwrap();

    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in 0..10 {
        let tid = format!("job-{i}");
        let info = TransferInfo::new_queued(tid.clone(), &s1.id, "upload", format!("f{i}.bin"), format!("/tmp/f{i}.bin"), 100, "sftp");
        let _rx = q.enqueue(info, None).unwrap();
        let q2 = q.clone();
        let sid = s1.id.clone();
        let fl = in_flight.clone();
        let pk = peak.clone();
        handles.push(tokio::spawn(async move {
            q2.acquire_slot(&tid, &sid).await.unwrap();
            let cur = fl.fetch_add(1, Ordering::SeqCst) + 1;
            pk.fetch_max(cur, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            fl.fetch_sub(1, Ordering::SeqCst);
            q2.finish(
                &tid,
                "completed",
                FinishUpdate {
                    bytes: Some(100),
                    total: Some(100),
                    sha256: Some("a".repeat(64)),
                    files_completed: Some(1),
                    files_total: Some(1),
                    ..Default::default()
                },
            );
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert!(peak.load(Ordering::SeqCst) <= 2);
    assert_eq!(q.list().len(), 10);
    // H5 regression: every SQLite `operations` `fileTransfer` row deserializes cleanly into `ChangeOperation`.
    let ops = store.list_operations(&s1.id).unwrap();
    assert!(ops.len() >= 10);
    let parsed: ChangeOperation = serde_json::from_str(&ops[0]).expect("fileTransfer row must deserialize as ChangeOperation");
    assert_eq!(parsed.kind, "fileTransfer");
    assert_eq!(parsed.status, "succeeded");
    assert!(!parsed.events.is_empty());

    // C3 regression: live worker receiving CancelReason::LockInterrupt preserves `.sshbay-part.*` and progress bytes!
    let dl_dir = tempfile::tempdir().unwrap();
    let part_file = dl_dir.path().join(".big.iso.sshbay-part.deadbeef");
    std::fs::write(&part_file, b"partial-bytes-kept").unwrap();
    let mut lock_info = TransferInfo::new_queued("lock-job".into(), &s1.id, "download", "/tmp/big.iso".into(), dl_dir.path().join("big.iso").to_string_lossy().into_owned(), 1000, "sftp");
    lock_info.partial_path = Some(part_file.to_string_lossy().into_owned());
    let rx = q.enqueue(lock_info, None).unwrap();
    q.acquire_slot("lock-job", &s1.id).await.unwrap();
    q.update_progress("lock-job", 420, 1000, "running", Some(0), Some(1), None);
    q.interrupt_all_for_lock();
    assert_eq!(rx.await.unwrap(), CancelReason::LockInterrupt);
    q.finish("lock-job", "interrupted", FinishUpdate { error_code: Some("sessionInterrupted".into()), error: Some("locked".into()), ..Default::default() });
    let found = q.list().into_iter().find(|t| t.transfer_id == "lock-job").unwrap();
    assert_eq!(found.status, "interrupted");
    assert_eq!(found.bytes_transferred, 420);
    assert!(found.resumable);
    assert!(part_file.exists(), "Windows Lock interruption must preserve .sshbay-part.* file");
}
