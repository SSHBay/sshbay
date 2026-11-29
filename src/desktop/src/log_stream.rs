//! Cancellable live log streaming (`journalctl -f` / `docker|podman logs -f`) over pinned OpenSSH (OS-09).
//! Enforces strict target validation, runtime cap (30 min), host-key verification, and cleanup on disconnect/lock.

use crate::containers::{validate_container_id, validate_runtime};
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{
    acquire_pinned_known_hosts, resolve_binding, ssh_executable, verified_fingerprint_from_stderr,
    REQUIRED_OPTIONS,
};
use crate::storage::Store;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

const MAX_LOG_STREAMS: usize = 6;
const MAX_STREAM_SECS: u64 = 1800;
const MAX_LINE_CHARS: usize = 512;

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
        }
    }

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
        let profile = self.store.get_server(server_id)?;
        if !profile.access.view {
            return Err(AppError::forbidden("viewDenied", "View access is required to stream logs."));
        }
        let (remote_cmd, clean_target, clean_rt) = build_follow_remote_cmd(kind, target_id, runtime, tail)?;
        if self.streams.lock().unwrap().len() >= MAX_LOG_STREAMS {
            return Err(AppError::conflict("logStreamQuota", "Maximum concurrent live log streams reached (6)."));
        }
        let (binding, target, _) = self.observations.verified_binding(server_id)?;
        let fresh = resolve_binding(&binding).await?;
        if fresh.account != target.account || fresh.endpoint() != target.endpoint {
            return Err(AppError::conflict("configurationDrift", "OpenSSH alias configuration changed."));
        }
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
        fresh.push_target_args(&mut args);
        args.push(remote_cmd);

        let mut cmd = Command::new(ssh);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .env_remove("SSH_ASKPASS")
            .env_remove("SSH_SK_PROVIDER")
            .env("SSH_ASKPASS_REQUIRE", "never");
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd
            .spawn()
            .map_err(|_| AppError::unavailable("nativeClientUnavailable", "Could not start OpenSSH log stream."))?;
        let stdout = child.stdout.take().unwrap();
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
            let stderr_task = tokio::spawn(async move {
                let mut acc = Vec::new();
                let mut buf = [0u8; 2048];
                while acc.len() < 32 * 1024 {
                    match stderr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => acc.extend_from_slice(&buf[..n]),
                    }
                }
                String::from_utf8_lossy(&acc).into_owned()
            });

            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let mut batch: Vec<String> = Vec::new();
            let mut reason = "ended".to_string();
            let deadline = tokio::time::sleep(std::time::Duration::from_secs(MAX_STREAM_SECS));
            tokio::pin!(deadline);

            loop {
                line.clear();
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
                    res = reader.read_line(&mut line) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                batch.push(sanitize_log_line(&line));
                                if batch.len() >= 16 || !line.is_empty() {
                                    let _ = events_tx.send((
                                        "log-stream-data".into(),
                                        json!({ "streamId": sid, "lines": std::mem::take(&mut batch) }),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            if !batch.is_empty() {
                let _ = events_tx.send(("log-stream-data".into(), json!({ "streamId": sid, "lines": batch })));
            }
            let _ = child.wait().await;
            let stderr_str = stderr_task.await.unwrap_or_default();
            if reason == "ended" && !stderr_str.is_empty() && verified_fingerprint_from_stderr(&stderr_str).as_deref() != Some(expected_hk.as_str()) {
                reason = "host-key-unverified".into();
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
        let ids: Vec<String> = self
            .streams
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.info.server_id == server_id)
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
}
