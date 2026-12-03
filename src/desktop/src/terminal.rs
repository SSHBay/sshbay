//! Native ConPTY SSH terminal sessions using `portable-pty` and pinned known_hosts.
//! Output streams as base64 chunks over the unified event bus (`terminal-output` / `terminal-closed`).

use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, resolve_binding, ssh_executable, PinnedKnownHostsLease, REQUIRED_OPTIONS};
use crate::storage::Store;
use base64::Engine;
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;
use uuid::Uuid;

const MAX_TERMINALS: usize = 8;
const REPLAY_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalSessionInfo {
    pub session_id: String,
    pub server_id: String,
    pub display_name: String,
    pub alias: String,
    pub account: String,
    pub endpoint: String,
    pub close_on_exit: String,
}

pub fn build_default_dir_command_for_os(dir: &str, os_family: &str) -> Option<String> {
    if !matches!(os_family, "linux" | "macos") {
        return None;
    }
    let trimmed = dir.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "~" {
        return Some("cd -- \"$HOME\" 2>/dev/null || true; exec \"${SHELL:-/bin/sh}\" -l".into());
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let escaped = rest.replace('\'', "'\\''");
        return Some(format!("cd -- \"$HOME\"/'{escaped}' 2>/dev/null || true; exec \"${{SHELL:-/bin/sh}}\" -l"));
    }
    let escaped = trimmed.replace('\'', "'\\''");
    Some(format!("cd -- '{escaped}' 2>/dev/null || true; exec \"${{SHELL:-/bin/sh}}\" -l"))
}

struct ActiveTerminal {
    info: TerminalSessionInfo,
    master: Option<Box<dyn MasterPty + Send>>,
    writer_tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    replay: Arc<Mutex<(u64, VecDeque<u8>)>>,
    _lease: PinnedKnownHostsLease,
}

pub(crate) fn push_replay_bytes(ring: &mut VecDeque<u8>, chunk: &[u8], cap: usize) {
    if chunk.len() >= cap {
        ring.clear();
        ring.extend(&chunk[chunk.len() - cap..]);
        return;
    }
    let excess = (ring.len() + chunk.len()).saturating_sub(cap);
    if excess > 0 {
        ring.drain(..excess);
    }
    ring.extend(chunk);
}

pub struct TerminalManager {
    data_dir: PathBuf,
    store: Arc<Store>,
    observations: Arc<ObservationManager>,
    events_tx: broadcast::Sender<(String, Value)>,
    sessions: Arc<Mutex<HashMap<String, ActiveTerminal>>>,
    teardown_epoch: Mutex<Arc<AtomicU64>>,
}

impl TerminalManager {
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
            sessions: Arc::new(Mutex::new(HashMap::new())),
            teardown_epoch: Mutex::new(Arc::new(AtomicU64::new(0))),
        }
    }

    pub fn set_teardown_epoch(&self, epoch: Arc<AtomicU64>) {
        *self.teardown_epoch.lock().unwrap() = epoch;
    }

    fn current_epoch(&self) -> u64 {
        self.teardown_epoch.lock().unwrap().load(Ordering::SeqCst)
    }

    pub fn list(&self) -> Vec<TerminalSessionInfo> {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .map(|s| s.info.clone())
            .collect()
    }

    pub async fn open(
        &self,
        server_id: &str,
        generation: i64,
        cols: u16,
        rows: u16,
    ) -> AppResult<TerminalSessionInfo> {
        self.open_with_command(server_id, generation, cols, rows, None, None)
            .await
    }

    pub async fn open_with_command(
        &self,
        server_id: &str,
        generation: i64,
        cols: u16,
        rows: u16,
        remote_cmd: Option<&str>,
        label_suffix: Option<&str>,
    ) -> AppResult<TerminalSessionInfo> {
        let start_epoch = self.current_epoch();
        let profile = self.store.get_server(server_id)?;
        if profile.generation != generation {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
        }
        if !profile.access.view || !profile.access.interactive_shell {
            return Err(AppError::forbidden("shellDenied", "Interactive shell access is disabled for this server."));
        }
        if self.sessions.lock().unwrap().len() >= MAX_TERMINALS {
            return Err(AppError::conflict("terminalQuota", "Maximum concurrent terminal sessions reached."));
        }
        let (binding, target, _) = self.observations.verified_binding(server_id)?;
        let fresh = resolve_binding(&binding).await?;
        if fresh.account != target.account || fresh.endpoint() != target.endpoint {
            return Err(AppError::conflict("configurationDrift", "OpenSSH alias configuration changed."));
        }
        let lease = acquire_pinned_known_hosts(&self.data_dir, &fresh, &target.host_key)?;
        let ssh = ssh_executable()?;

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: rows.clamp(10, 200),
                cols: cols.clamp(40, 400),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| AppError::unavailable("terminalUnavailable", format!("Could not open PTY: {e}")))?;

        let mut cmd = CommandBuilder::new(ssh);
        for opt in REQUIRED_OPTIONS {
            let effective = match *opt {
                "RequestTTY=no" => "RequestTTY=force",
                "StdinNull=yes" => "StdinNull=no",
                other => other,
            };
            cmd.arg("-o");
            cmd.arg(effective);
        }
        let kh = lease.path.to_string_lossy().replace('\\', "/");
        cmd.arg("-o");
        cmd.arg(format!("UserKnownHostsFile=\"{kh}\""));
        cmd.arg("-o");
        cmd.arg("GlobalKnownHostsFile=none");
        cmd.arg("-o");
        cmd.arg("LogLevel=ERROR");
        if profile.ssh_options.keepalive_interval > 0 {
            cmd.arg("-o");
            cmd.arg(format!("ServerAliveInterval={}", profile.ssh_options.keepalive_interval));
            cmd.arg("-o");
            cmd.arg("ServerAliveCountMax=2");
        } else {
            cmd.arg("-o");
            cmd.arg("ServerAliveInterval=0");
        }
        cmd.arg("-tt");
        let mut target_args = Vec::new();
        fresh.push_target_args_with_lease(&mut target_args, Some(&lease.path))?;
        for arg in target_args {
            cmd.arg(arg);
        }
        if let Some(rc) = remote_cmd {
            cmd.arg(rc);
        } else if let Some(ref dir) = profile.ssh_options.default_remote_dir {
            let os_fam = crate::asset_query::get_server_os_family(self.store.db_path(), server_id)
                .unwrap_or_else(|_| "unknown".into());
            if let Some(cd_cmd) = build_default_dir_command_for_os(dir, &os_fam) {
                cmd.arg(cd_cmd);
            }
        }
        cmd.env_remove("SSH_ASKPASS");
        cmd.env_remove("SSH_SK_PROVIDER");
        cmd.env("SSH_ASKPASS_REQUIRE", "never");
        cmd.env("TERM", "xterm-256color");

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| AppError::unavailable("terminalUnavailable", format!("Could not start SSH terminal: {e}")))?;
        crate::job_object::assign_child_to_job(child.process_id());
        drop(pair.slave);

        let mut reader = match pair.master.try_clone_reader() {
            Ok(r) => r,
            Err(e) => {
                let _ = child.kill();
                return Err(AppError::unavailable("terminalUnavailable", format!("Could not attach PTY reader: {e}")));
            }
        };
        let mut writer = match pair.master.take_writer() {
            Ok(w) => w,
            Err(e) => {
                let _ = child.kill();
                return Err(AppError::unavailable("terminalUnavailable", format!("Could not attach PTY writer: {e}")));
            }
        };

        let session_id = Uuid::new_v4().to_string();
        let label = match label_suffix.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sfx) => format!("{} · {sfx}", profile.display_name),
            None => profile.display_name,
        };
        let info = TerminalSessionInfo {
            session_id: session_id.clone(),
            server_id: profile.id,
            display_name: label,
            alias: profile.alias,
            account: target.account,
            endpoint: target.endpoint,
            close_on_exit: profile.ssh_options.close_on_exit.clone(),
        };

        let killer = child.clone_killer();
        let (writer_tx, writer_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
        let replay = Arc::new(Mutex::new((0u64, VecDeque::with_capacity(4096))));
        {
            let mut guard = self.sessions.lock().unwrap();
            let latest_ok = self.current_epoch() == start_epoch
                && self
                    .store
                    .get_server(&info.server_id)
                    .is_ok_and(|p| p.generation == generation && p.access.view && p.access.interactive_shell);
            if !latest_ok {
                let _ = child.kill();
                return Err(AppError::conflict(
                    "sessionInterrupted",
                    "Terminal session cancelled because workspace locked or server permissions changed.",
                ));
            }
            if guard.len() >= MAX_TERMINALS {
                let _ = child.kill();
                return Err(AppError::conflict("terminalQuota", "Maximum concurrent terminal sessions reached."));
            }
            guard.insert(
                session_id.clone(),
                ActiveTerminal {
                    info: info.clone(),
                    master: Some(pair.master),
                    writer_tx: Some(writer_tx),
                    killer,
                    replay: replay.clone(),
                    _lease: lease,
                },
            );
        }

        std::thread::spawn(move || {
            while let Ok(bytes) = writer_rx.recv() {
                if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                    break;
                }
            }
        });

        let exit_code_slot: Arc<Mutex<Option<i32>>> = Arc::new(Mutex::new(None));
        let exit_code_wait = exit_code_slot.clone();
        let sessions_wait = self.sessions.clone();
        let sid_wait = session_id.clone();
        std::thread::spawn(move || {
            let code = child.wait().ok().map(|s| s.exit_code() as i32);
            *exit_code_wait.lock().unwrap() = code;
            std::thread::sleep(std::time::Duration::from_millis(40));
            let pair_handles = sessions_wait
                .lock()
                .unwrap()
                .get_mut(&sid_wait)
                .map(|s| (s.writer_tx.take(), s.master.take()));
            drop(pair_handles);
        });

        let sessions_ref = self.sessions.clone();
        let events_tx = self.events_tx.clone();
        let sid_thread = session_id.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let seq = {
                            let mut guard = replay.lock().unwrap();
                            push_replay_bytes(&mut guard.1, &buf[..n], REPLAY_BUFFER_BYTES);
                            guard.0 = guard.0.saturating_add(1);
                            guard.0
                        };
                        let b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                        let _ = events_tx.send((
                            "terminal-output".into(),
                            json!({ "sessionId": sid_thread, "data": b64, "seq": seq }),
                        ));
                    }
                }
            }
            let removed = sessions_ref.lock().unwrap().remove(&sid_thread);
            if let Some(mut active) = removed {
                let _ = active.killer.kill();
                drop(active.master.take());
                let exit_code = *exit_code_slot.lock().unwrap();
                let clean_exit = exit_code == Some(0);
                let _ = events_tx.send((
                    "terminal-closed".into(),
                    json!({ "sessionId": sid_thread, "exitCode": exit_code, "cleanExit": clean_exit, "userClosed": false }),
                ));
            }
        });

        Ok(info)
    }

    pub fn write(&self, session_id: &str, data: &str) -> AppResult<()> {
        if data.len() > 64 * 1024 {
            return Err(AppError::bad_request("inputTooLarge", "Terminal input chunk exceeds limit."));
        }
        let tx = {
            let guard = self.sessions.lock().unwrap();
            guard
                .get(session_id)
                .and_then(|s| s.writer_tx.clone())
                .ok_or_else(|| AppError::not_found("terminalNotFound", "Terminal session is closed."))?
        };
        tx.try_send(data.as_bytes().to_vec())
            .map_err(|_| AppError::unavailable("terminalWriteFailed", "Terminal input buffer is full or closed."))?;
        Ok(())
    }

    pub fn resize(&self, session_id: &str, cols: u16, rows: u16) -> AppResult<()> {
        let guard = self.sessions.lock().unwrap();
        let sess = guard
            .get(session_id)
            .ok_or_else(|| AppError::not_found("terminalNotFound", "Terminal session is closed."))?;
        let master = sess
            .master
            .as_ref()
            .ok_or_else(|| AppError::not_found("terminalNotFound", "Terminal session is closing."))?;
        master
            .resize(PtySize {
                rows: rows.clamp(10, 200),
                cols: cols.clamp(40, 400),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| AppError::unavailable("terminalResizeFailed", format!("Resize failed: {e}")))?;
        Ok(())
    }

    pub fn close(&self, session_id: &str) -> AppResult<()> {
        let removed = self.sessions.lock().unwrap().remove(session_id);
        if let Some(mut sess) = removed {
            let _ = sess.killer.kill();
            drop(sess.master.take());
            let _ = self.events_tx.send((
                "terminal-closed".into(),
                json!({ "sessionId": session_id, "exitCode": Value::Null, "cleanExit": true, "userClosed": true }),
            ));
        }
        Ok(())
    }

    pub fn close_for_server(&self, server_id: &str) {
        let ids: Vec<String> = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.info.server_id == server_id)
            .map(|s| s.info.session_id.clone())
            .collect();
        for id in ids {
            let _ = self.close(&id);
        }
    }

    pub fn read_replay_base64(&self, session_id: &str) -> AppResult<(String, u64)> {
        let replay = {
            let guard = self.sessions.lock().unwrap();
            guard
                .get(session_id)
                .map(|s| s.replay.clone())
                .ok_or_else(|| AppError::not_found("terminalNotFound", "Terminal session is closed."))?
        };
        let guard = replay.lock().unwrap();
        let seq = guard.0;
        let bytes: Vec<u8> = guard.1.iter().copied().collect();
        Ok((base64::engine::general_purpose::STANDARD.encode(bytes), seq))
    }

    pub fn close_all(&self) {
        let ids: Vec<String> = self.sessions.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.close(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_replay_ringbuffer_caps_at_64_kib_preserving_tail() {
        let mut ring = VecDeque::new();
        let first = vec![b'A'; 40_000];
        let second = vec![b'B'; 40_000];
        push_replay_bytes(&mut ring, &first, REPLAY_BUFFER_BYTES);
        push_replay_bytes(&mut ring, &second, REPLAY_BUFFER_BYTES);
        assert_eq!(ring.len(), REPLAY_BUFFER_BYTES);
        let collected: Vec<u8> = ring.iter().copied().collect();
        assert_eq!(&collected[..25_536], &vec![b'A'; 25_536][..]);
        assert_eq!(&collected[25_536..], &vec![b'B'; 40_000][..]);
    }

    #[cfg(windows)]
    #[test]
    fn conpty_natural_child_exit_flushes_output_and_reaches_eof_on_master_drop() {
        let pty = native_pty_system();
        let pair = pty
            .openpty(PtySize { rows: 24, cols: 80, pixel_width: 0, pixel_height: 0 })
            .unwrap();
        let mut cmd = CommandBuilder::new("cmd.exe");
        cmd.args(["/C", "echo logout"]);
        let mut child = pair.slave.spawn_command(cmd).unwrap();
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader().unwrap();
        let mut writer = pair.master.take_writer().unwrap();
        // Reply to ConPTY's initial DSR cursor-position query (\x1b[6n]) just like xterm.js does.
        let _ = writer.write_all(b"\x1b[1;1R");
        let _ = writer.flush();
        let master_slot = Arc::new(Mutex::new(Some(pair.master)));
        let master_wait = master_slot.clone();
        std::thread::spawn(move || {
            let _ = child.wait();
            std::thread::sleep(std::time::Duration::from_millis(40));
            drop(writer);
            let m = master_wait.lock().unwrap().take();
            drop(m);
        });
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut all = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => all.extend_from_slice(&buf[..n]),
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&all).into_owned());
        });
        let output = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("ConPTY reader must reach EOF automatically after child exits");
        assert!(output.contains("logout"), "expected output to include logout, got: {output:?}");
    }
}
