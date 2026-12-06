//! Native ConPTY SSH terminal sessions using `portable-pty` and pinned known_hosts.
//! Output streams as base64 chunks over the unified event bus (`terminal-output` / `terminal-closed`).

use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{
    acquire_pinned_known_hosts, resolve_binding, resolve_profile_with_identity, ssh_executable,
    PinnedKnownHostsLease,
};
use crate::ssh_auth::get_server_auth_mode;
use crate::ssh_trust_store::acquire_known_endpoint_lease;
use crate::storage::Store;
pub use crate::terminal_spawn::build_default_dir_command_for_os;
use crate::terminal_spawn::{build_terminal_ssh_command, push_replay_bytes, TerminalCommandSpec};
use base64::Engine;
use portable_pty::{native_pty_system, ChildKiller, MasterPty, PtySize};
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
    #[serde(default)]
    pub interactive_auth: bool,
}

struct ActiveTerminal {
    info: TerminalSessionInfo,
    master: Option<Box<dyn MasterPty + Send>>,
    writer_tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    replay: Arc<Mutex<(u64, VecDeque<u8>)>>,
    _lease: PinnedKnownHostsLease,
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
        let auth_mode = get_server_auth_mode(self.store.db_path(), server_id)?;
        let (fresh, lease, account, endpoint, interactive_auth) = match self.observations.verified_binding(server_id) {
            Ok((binding, target, _)) => {
                let fresh = resolve_binding(&binding).await?;
                if fresh.account != target.account || fresh.endpoint() != target.endpoint {
                    return Err(AppError::conflict("configurationDrift", "OpenSSH alias configuration changed."));
                }
                let lease = acquire_pinned_known_hosts(&self.data_dir, &fresh, &target.host_key)?;
                (fresh, lease, target.account, target.endpoint, auth_mode.is_interactive_primary())
            }
            Err(err) if err.code == "serverNotConnected" && remote_cmd.is_none() && auth_mode.allows_interactive_tty() => {
                let fresh = resolve_profile_with_identity(&profile, self.store.db_path()).await?;
                let (lease, _, _) = acquire_known_endpoint_lease(&self.data_dir, &fresh)?;
                let account = fresh.account.clone();
                let endpoint = fresh.endpoint();
                (fresh, lease, account, endpoint, true)
            }
            Err(err) => return Err(err),
        };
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

        let os_fam = if remote_cmd.is_none() && profile.ssh_options.default_remote_dir.is_some() {
            crate::asset_query::get_server_os_family(self.store.db_path(), server_id)
                .unwrap_or_else(|_| "unknown".into())
        } else {
            "unknown".into()
        };
        let cmd = build_terminal_ssh_command(TerminalCommandSpec {
            ssh: &ssh,
            binding: &fresh,
            lease_path: &lease.path,
            profile: &profile,
            auth_mode,
            os_family: &os_fam,
            remote_cmd,
        })?;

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
            account,
            endpoint,
            close_on_exit: profile.ssh_options.close_on_exit.clone(),
            interactive_auth,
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
