//! ConPTY SSH command builder, POSIX default-dir quoting, and replay ring buffer helpers.
//! Extracted from `terminal.rs` to keep both modules cleanly under the 500-line CI limit.

use crate::error::AppResult;
use crate::ssh::SshAliasBinding;
use crate::ssh_auth::{build_interactive_pty_ssh_options, SshAuthMode};
use crate::storage::ServerProfile;
use portable_pty::CommandBuilder;
use std::collections::VecDeque;
use std::path::Path;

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
        return Some(format!(
            "cd -- \"$HOME\"/'{escaped}' 2>/dev/null || true; exec \"${{SHELL:-/bin/sh}}\" -l"
        ));
    }
    let escaped = trimmed.replace('\'', "'\\''");
    Some(format!(
        "cd -- '{escaped}' 2>/dev/null || true; exec \"${{SHELL:-/bin/sh}}\" -l"
    ))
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

pub(crate) struct TerminalCommandSpec<'a> {
    pub ssh: &'a Path,
    pub binding: &'a SshAliasBinding,
    pub lease_path: &'a Path,
    pub profile: &'a ServerProfile,
    pub auth_mode: SshAuthMode,
    pub os_family: &'a str,
    pub remote_cmd: Option<&'a str>,
}

pub(crate) fn build_terminal_ssh_command(spec: TerminalCommandSpec<'_>) -> AppResult<CommandBuilder> {
    let mut cmd = CommandBuilder::new(spec.ssh);
    for opt in build_interactive_pty_ssh_options(spec.auth_mode) {
        cmd.arg("-o");
        cmd.arg(opt);
    }
    let kh = spec.lease_path.to_string_lossy().replace('\\', "/");
    cmd.arg("-o");
    cmd.arg(format!("UserKnownHostsFile=\"{kh}\""));
    cmd.arg("-o");
    cmd.arg("GlobalKnownHostsFile=none");
    cmd.arg("-o");
    cmd.arg("LogLevel=ERROR");
    if spec.profile.ssh_options.keepalive_interval > 0 {
        cmd.arg("-o");
        cmd.arg(format!("ServerAliveInterval={}", spec.profile.ssh_options.keepalive_interval));
        cmd.arg("-o");
        cmd.arg("ServerAliveCountMax=2");
    } else {
        cmd.arg("-o");
        cmd.arg("ServerAliveInterval=0");
    }
    cmd.arg("-tt");
    let mut target_args = Vec::new();
    spec.binding
        .push_target_args_with_lease(&mut target_args, Some(spec.lease_path))?;
    for arg in target_args {
        cmd.arg(arg);
    }
    if let Some(rc) = spec.remote_cmd {
        cmd.arg(rc);
    } else if let Some(ref dir) = spec.profile.ssh_options.default_remote_dir {
        if let Some(cd_cmd) = build_default_dir_command_for_os(dir, spec.os_family) {
            cmd.arg(cd_cmd);
        }
    }
    cmd.env_remove("SSH_ASKPASS");
    cmd.env_remove("SSH_SK_PROVIDER");
    cmd.env_remove("OPENSSH_STDIO_MODE");
    cmd.env("SSH_ASKPASS_REQUIRE", "never");
    cmd.env("TERM", "xterm-256color");
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use portable_pty::{native_pty_system, PtySize};
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    const TEST_REPLAY_CAP: usize = 64 * 1024;

    #[test]
    fn default_dir_command_only_applies_to_posix_targets() {
        assert!(build_default_dir_command_for_os("/srv/app", "windows").is_none());
        assert!(build_default_dir_command_for_os("/srv/app", "unknown").is_none());
        let linux = build_default_dir_command_for_os("~/work/a'b", "linux").unwrap();
        assert!(linux.contains("$HOME") && linux.contains("a'\\''b"));
        let mac = build_default_dir_command_for_os("/opt/app", "macos").unwrap();
        assert!(mac.contains("'/opt/app'"));
    }

    #[test]
    fn terminal_replay_ringbuffer_caps_at_64_kib_preserving_tail() {
        let mut ring = VecDeque::new();
        let first = vec![b'A'; 40_000];
        let second = vec![b'B'; 40_000];
        push_replay_bytes(&mut ring, &first, TEST_REPLAY_CAP);
        push_replay_bytes(&mut ring, &second, TEST_REPLAY_CAP);
        assert_eq!(ring.len(), TEST_REPLAY_CAP);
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
