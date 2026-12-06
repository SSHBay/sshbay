//! Cancellable live log streaming (`journalctl -f` / `docker|podman logs -f`) over pinned OpenSSH (OS-09).
//! Enforces strict target validation, runtime cap (30 min), bounded line reading, batched flushing,
//! early host-key verification before emitting data, and cleanup on disconnect/close/lock.

use crate::commander_types::verified_fresh_binding;
use crate::containers::{validate_container_id, validate_runtime};
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{
    acquire_pinned_known_hosts, ssh_executable, stderr_contains_verified_fingerprint,
    REQUIRED_OPTIONS,
};
use crate::storage::Store;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

const MAX_LOG_STREAMS: usize = 6;
const MAX_STREAM_SECS: u64 = 1800;
const MAX_LINE_CHARS: usize = 512;
const MAX_RAW_LINE_BYTES: usize = 4096;
const BATCH_FLUSH_LINES: usize = 64;
const BATCH_FLUSH_MS: u64 = 75;
const PRE_VERIFY_BUFFER_CAP: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogStreamInfo {
    pub stream_id: String,
    pub server_id: String,
    pub kind: String,
    pub target_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
}

struct ActiveLogStream {
    info: LogStreamInfo,
    stop_tx: Option<oneshot::Sender<()>>,
}

pub struct LogStreamManager {
    data_dir: PathBuf,
    store: Arc<Store>,
    observations: Arc<ObservationManager>,
    events_tx: broadcast::Sender<(String, Value)>,
    streams: Arc<Mutex<HashMap<String, ActiveLogStream>>>,
    teardown_epoch: Mutex<Arc<AtomicU64>>,
}

pub fn validate_systemd_unit(raw: &str) -> AppResult<String> {
    static UNIT_RE: OnceLock<Regex> = OnceLock::new();
    let trimmed = raw.trim();
    let re = UNIT_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$").unwrap());
    if !re.is_match(trimmed) || trimmed.contains("..") {
        return Err(AppError::bad_request("invalidUnit", "Invalid systemd unit name."));
    }
    Ok(trimmed.to_string())
}

pub fn build_follow_remote_cmd(kind: &str, target_id: &str, runtime: Option<&str>, tail: u16) -> AppResult<(String, String, Option<String>)> {
    let lines = tail.clamp(10, 500);
    match kind.trim().to_ascii_lowercase().as_str() {
        "systemd" => {
            let unit = validate_systemd_unit(target_id)?;
            let cmd = format!(
                "/usr/bin/timeout --signal=TERM --kill-after=2s {MAX_STREAM_SECS}s /usr/bin/journalctl --no-pager --output=short-iso -n {lines} -f -u '{unit}' 2>&1"
            );
            Ok((cmd, unit, None))
        }
        "container" => {
            let rt = validate_runtime(runtime.unwrap_or("docker"))?;
            let cid = validate_container_id(target_id)?;
            let cmd = if rt == "docker" {
                format!(
                    "/usr/bin/timeout --signal=TERM --kill-after=2s {MAX_STREAM_SECS}s docker --config /nonexistent-sshbay-read-config logs --timestamps --tail {lines} -f -- '{cid}' 2>&1"
                )
            } else {
                format!(
                    "/usr/bin/timeout --signal=TERM --kill-after=2s {MAX_STREAM_SECS}s podman logs --timestamps --tail {lines} -f -- '{cid}' 2>&1"
                )
            };
            Ok((cmd, cid, Some(rt.to_string())))
        }
        _ => Err(AppError::bad_request(
            "invalidStreamKind",
            "Live log streaming supports systemd units and Docker/Podman containers.",
        )),
    }
}

pub fn sanitize_log_line(raw: &str) -> String {
    raw.trim_end_matches(['\r', '\n'])
        .chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .take(MAX_LINE_CHARS)
        .collect()
}

/// O(1)-memory incremental line splitter capping each raw line at `max_bytes`
/// and splitting on both `\n` and `\r` (coalescing `\r\n`).
pub(crate) struct BoundedLineSplitter {
    buf: Vec<u8>,
    max_bytes: usize,
    discarding: bool,
    last_was_cr: bool,
}

impl BoundedLineSplitter {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(256),
            max_bytes,
            discarding: false,
            last_was_cr: false,
        }
    }

    pub(crate) fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        let mut lines = Vec::new();
        for &b in chunk {
            if b == b'\n' && self.last_was_cr {
                self.last_was_cr = false;
                continue;
            }
            self.last_was_cr = b == b'\r';
            if b == b'\n' || b == b'\r' {
                let text = String::from_utf8_lossy(&self.buf);
                lines.push(sanitize_log_line(&text));
                self.buf.clear();
                self.discarding = false;
                continue;
            }
            if !self.discarding {
                if self.buf.len() < self.max_bytes {
                    self.buf.push(b);
                } else {
                    self.discarding = true;
                }
            }
        }
        lines
    }

    pub(crate) fn flush(&mut self) -> Option<String> {
        if self.buf.is_empty() {
            return None;
        }
        let text = String::from_utf8_lossy(&self.buf);
        let out = sanitize_log_line(&text);
        self.buf.clear();
        self.discarding = false;
        self.last_was_cr = false;
        Some(out)
    }
}

impl LogStreamManager {
    pub fn new(
        data_dir: PathBuf,
        store: Arc<Store>,
        observations: Arc<ObservationManager>,
        events_tx: broadcast::Sender<(String, Value)>,
    ) -> Self {
        Self {
            data_dir,
            store,
            observations,
            events_tx,
            streams: Arc::new(Mutex::new(HashMap::new())),
            teardown_epoch: Mutex::new(Arc::new(AtomicU64::new(0))),
        }
    }

    pub fn set_teardown_epoch(&self, epoch: Arc<AtomicU64>) { *self.teardown_epoch.lock().unwrap() = epoch; }
    fn current_epoch(&self) -> u64 { self.teardown_epoch.lock().unwrap().load(Ordering::SeqCst) }

    pub fn list(&self) -> Vec<LogStreamInfo> {
        self.streams.lock().unwrap().values().map(|s| s.info.clone()).collect()
    }

    pub async fn start(
        &self,
        server_id: &str,
        kind: &str,
        target_id: &str,
        runtime: Option<&str>,
        tail: u16,
    ) -> AppResult<LogStreamInfo> {
        let start_epoch = self.current_epoch();
        let profile = self.store.get_server(server_id)?;
        crate::asset_query::require_linux_server(self.store.db_path(), server_id, "Live log streaming")?;
        if !profile.access.view {
            return Err(AppError::forbidden("viewDenied", "View access is required to stream logs."));
        }
        let (remote_cmd, clean_target, clean_rt) = build_follow_remote_cmd(kind, target_id, runtime, tail)?;
        if self.streams.lock().unwrap().len() >= MAX_LOG_STREAMS {
            return Err(AppError::conflict("logStreamQuota", "Maximum concurrent live log streams reached (6)."));
        }
        let (fresh, target) = verified_fresh_binding(&self.observations, server_id).await?;
        let lease = acquire_pinned_known_hosts(&self.data_dir, &fresh, &target.host_key)?;
        let ssh = ssh_executable()?;

        let mut args = Vec::new();
        for opt in REQUIRED_OPTIONS {
            args.push("-o".into());
            args.push((*opt).into());
        }
        let kh = lease.path.to_string_lossy().replace('\\', "/");
        args.extend([
            "-o".into(), "GlobalKnownHostsFile=none".into(),
            "-o".into(), format!("UserKnownHostsFile=\"{kh}\""),
            "-o".into(), "ServerAliveInterval=15".into(),
            "-o".into(), "ServerAliveCountMax=2".into(),
            "-v".into(), "-o".into(), "LogLevel=DEBUG1".into(),
        ]);
        fresh.push_target_args_with_lease(&mut args, Some(&lease.path))?;
        args.push(remote_cmd);

        let mut cmd = Command::new(ssh);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .env_remove("SSH_ASKPASS")
            .env_remove("SSH_SK_PROVIDER")
            .env_remove("OPENSSH_STDIO_MODE")
            .env("SSH_ASKPASS_REQUIRE", "never");
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd
            .spawn()
            .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not start OpenSSH log stream."))?;
        crate::job_object::assign_child_to_job(child.id());
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();

        let stream_id = Uuid::new_v4().to_string();
        let info = LogStreamInfo {
            stream_id: stream_id.clone(),
            server_id: server_id.into(),
            kind: kind.trim().to_ascii_lowercase(),
            target_id: clean_target,
            runtime: clean_rt,
        };
        let (stop_tx, mut stop_rx) = oneshot::channel();
        {
            let mut guard = self.streams.lock().unwrap();
            let ok = self.current_epoch() == start_epoch && self.store.get_server(server_id).is_ok_and(|p| p.access.view);
            if !ok {
                let _ = child.start_kill();
                return Err(AppError::conflict("sessionInterrupted", "Log stream cancelled because workspace locked or permissions changed."));
            }
            if guard.len() >= MAX_LOG_STREAMS {
                let _ = child.start_kill();
                return Err(AppError::conflict("logStreamQuota", "Maximum concurrent live log streams reached (6)."));
            }
            guard.insert(stream_id.clone(), ActiveLogStream { info: info.clone(), stop_tx: Some(stop_tx) });
        }

        let streams_ref = self.streams.clone();
        let events_tx = self.events_tx.clone();
        let sid = stream_id.clone();
        let expected_hk = target.host_key;

        tokio::spawn(async move {
            let _lease = lease;
            let (hk_tx, mut hk_rx) = oneshot::channel::<bool>();
            let expected_hk_task = expected_hk.clone();
            let stderr_task = tokio::spawn(async move {
                let mut acc = Vec::new();
                let mut buf = [0u8; 2048];
                let mut tx_opt = Some(hk_tx);
                loop {
                    match stderr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if acc.len() < 32 * 1024 {
                                let take = (32 * 1024 - acc.len()).min(n);
                                acc.extend_from_slice(&buf[..take]);
                                if let Some(tx) = tx_opt.take() {
                                    let text = String::from_utf8_lossy(&acc);
                                    if stderr_contains_verified_fingerprint(&text, &expected_hk_task) {
                                        let _ = tx.send(true);
                                    } else {
                                        tx_opt = Some(tx);
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(tx) = tx_opt.take() {
                    let text = String::from_utf8_lossy(&acc);
                    let _ = tx.send(stderr_contains_verified_fingerprint(&text, &expected_hk_task));
                }
            });

            let mut splitter = BoundedLineSplitter::new(MAX_RAW_LINE_BYTES);
            let mut chunk_buf = [0u8; 4096];
            let mut batch: Vec<String> = Vec::new();
            let mut pre_verify_buf: Vec<String> = Vec::new();
            let mut host_key_verified = false;
            let mut reason = "ended".to_string();
            let deadline = tokio::time::sleep(Duration::from_secs(MAX_STREAM_SECS));
            tokio::pin!(deadline);
            let mut flush_tick = tokio::time::interval(Duration::from_millis(BATCH_FLUSH_MS));
            flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = &mut stop_rx => {
                        reason = "stopped".into();
                        let _ = child.kill().await;
                        break;
                    }
                    _ = &mut deadline => {
                        reason = "runtime-limit".into();
                        let _ = child.kill().await;
                        break;
                    }
                    hk_res = &mut hk_rx, if !host_key_verified => {
                        if matches!(hk_res, Ok(true)) {
                            host_key_verified = true;
                            batch.append(&mut pre_verify_buf);
                            if batch.len() >= BATCH_FLUSH_LINES {
                                let _ = events_tx.send((
                                    "log-stream-data".into(),
                                    json!({ "streamId": sid, "lines": std::mem::take(&mut batch) }),
                                ));
                            }
                        } else {
                            reason = "host-key-unverified".into();
                            pre_verify_buf.clear();
                            let _ = child.kill().await;
                            break;
                        }
                    }
                    _ = flush_tick.tick() => {
                        if host_key_verified && !batch.is_empty() {
                            let _ = events_tx.send((
                                "log-stream-data".into(),
                                json!({ "streamId": sid, "lines": std::mem::take(&mut batch) }),
                            ));
                        }
                    }
                    res = stdout.read(&mut chunk_buf) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                for ln in splitter.push(&chunk_buf[..n]) {
                                    if host_key_verified {
                                        batch.push(ln);
                                        if batch.len() >= BATCH_FLUSH_LINES {
                                            let _ = events_tx.send((
                                                "log-stream-data".into(),
                                                json!({ "streamId": sid, "lines": std::mem::take(&mut batch) }),
                                            ));
                                        }
                                    } else if pre_verify_buf.len() < PRE_VERIFY_BUFFER_CAP {
                                        pre_verify_buf.push(ln);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(tail_line) = splitter.flush() {
                if host_key_verified {
                    batch.push(tail_line);
                } else if pre_verify_buf.len() < PRE_VERIFY_BUFFER_CAP {
                    pre_verify_buf.push(tail_line);
                }
            }
            let _ = child.wait().await;
            let _ = stderr_task.await;
            if !host_key_verified && reason == "ended" {
                match hk_rx.try_recv() {
                    Ok(true) => {
                        host_key_verified = true;
                        batch.append(&mut pre_verify_buf);
                    }
                    _ => {
                        reason = "host-key-unverified".into();
                        pre_verify_buf.clear();
                    }
                }
            }
            if host_key_verified && !batch.is_empty() {
                let _ = events_tx.send(("log-stream-data".into(), json!({ "streamId": sid, "lines": batch })));
            }
            streams_ref.lock().unwrap().remove(&sid);
            let _ = events_tx.send(("log-stream-closed".into(), json!({ "streamId": sid, "reason": reason })));
        });

        Ok(info)
    }

    pub fn stop(&self, stream_id: &str) -> bool {
        if let Some(mut s) = self.streams.lock().unwrap().remove(stream_id) {
            if let Some(tx) = s.stop_tx.take() {
                let _ = tx.send(());
            }
            return true;
        }
        false
    }

    pub fn stop_for_server(&self, server_id: &str) {
        self.stop_matching(server_id, None);
    }

    pub fn stop_matching(&self, server_id: &str, target_id: Option<&str>) {
        let ids: Vec<String> = self
            .streams
            .lock()
            .unwrap()
            .values()
            .filter(|s| {
                s.info.server_id == server_id
                    && target_id.map(|tid| s.info.target_id == tid).unwrap_or(true)
            })
            .map(|s| s.info.stream_id.clone())
            .collect();
        for id in ids {
            let _ = self.stop(&id);
        }
    }

    pub fn stop_all(&self) {
        let ids: Vec<String> = self.streams.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.stop(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_stream_validators_reject_injection_and_sanitize_lines() {
        assert_eq!(validate_systemd_unit("nginx.service").unwrap(), "nginx.service");
        assert_eq!(validate_systemd_unit("postgresql@16-main.service").unwrap(), "postgresql@16-main.service");
        assert!(validate_systemd_unit("nginx; rm -rf /").is_err());
        assert!(validate_systemd_unit("-bad.service").is_err());
        assert!(validate_systemd_unit("../etc/passwd").is_err());

        let (cmd, unit, rt) = build_follow_remote_cmd("systemd", "docker.service", None, 100).unwrap();
        assert!(cmd.contains("journalctl") && cmd.contains("-f -u 'docker.service'") && unit == "docker.service" && rt.is_none());

        let (ccmd, cid, crt) = build_follow_remote_cmd("container", "web_app-1", Some("podman"), 50).unwrap();
        assert!(ccmd.contains("podman logs") && ccmd.contains("-f -- 'web_app-1'") && cid == "web_app-1" && crt.as_deref() == Some("podman"));

        assert!(build_follow_remote_cmd("container", "bad;id", Some("docker"), 50).is_err());
        assert!(build_follow_remote_cmd("custom", "x", None, 50).is_err());
        assert_eq!(sanitize_log_line("hello\x07\x1bworld\r\n"), "helloworld");
    }

    #[test]
    fn bounded_line_splitter_caps_overlong_lines_and_splits_cr_lf() {
        let mut sp = BoundedLineSplitter::new(4096);
        let mut payload = vec![b'X'; 20_000];
        payload.extend_from_slice(b"\r\nsecond\rthird");
        let lines = sp.push(&payload);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), MAX_LINE_CHARS);
        assert_eq!(lines[1], "second");
        assert_eq!(sp.flush().as_deref(), Some("third"));
    }
}
