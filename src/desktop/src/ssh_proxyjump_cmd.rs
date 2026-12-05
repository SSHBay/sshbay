//! Known-hosts lookup (including hashed `|1|...` via `ssh-keygen -F`) and nested
//! hardened `-o ProxyCommand` construction for resolved ProxyJump hop chains.

use crate::error::{AppError, AppResult};
use crate::ssh::is_valid_host;
use crate::ssh_hostkey::known_host_line_fingerprint;
use crate::ssh_proxyjump::{ssh_keygen_executable, ResolvedJumpHop};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// Collects matching non-`@revoked` known_hosts lines for `(host, port)`, supporting both
/// plain entries and hashed `|1|...` entries via `ssh-keygen -F`.
pub fn find_known_host_lines_for_endpoint(
    known_hosts: &[PathBuf],
    host: &str,
    port: u16,
) -> AppResult<(Vec<String>, Option<String>)> {
    if !is_valid_host(host) {
        return Ok((vec![], None));
    }
    let clean_host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let target_bracket = format!("[{clean_host}]:{port}");
    let lookup_target = if port == 22 { clean_host.clone() } else { target_bracket.clone() };

    let mut revoked_fps = HashSet::new();
    let mut matched = Vec::new();
    let mut hashed_files = Vec::new();

    for path in known_hosts {
        let Ok(meta) = std::fs::metadata(path) else { continue };
        if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(path) else { continue };
        let mut saw_hash = false;
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(first) = line.split_whitespace().next() else { continue };
            if first.eq_ignore_ascii_case("@revoked") {
                if let Some(fp) = known_host_line_fingerprint(line) {
                    revoked_fps.insert(fp);
                }
                continue;
            }
            if first.starts_with('@') {
                continue;
            }
            if first.starts_with("|1|") {
                saw_hash = true;
                continue;
            }
            let hits = first.split(',').any(|p| {
                let pat = p.trim().to_ascii_lowercase();
                if port == 22 { pat == clean_host || pat == target_bracket } else { pat == target_bracket }
            });
            if hits && known_host_line_fingerprint(line).is_some() {
                matched.push(line.to_string());
            }
        }
        if saw_hash {
            hashed_files.push(path.clone());
        }
    }

    if !hashed_files.is_empty() {
        if let Ok(keygen) = ssh_keygen_executable() {
            let mut seen: HashSet<String> = matched.iter().cloned().collect();
            for kh_path in hashed_files {
                let mut cmd = std::process::Command::new(&keygen);
                cmd.arg("-F").arg(&lookup_target).arg("-f").arg(&kh_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null());
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }
                if let Ok(child) = cmd.spawn() {
                    crate::job_object::assign_child_to_job(Some(child.id()));
                    if let Ok(out) = child.wait_with_output() {
                        if out.status.success() {
                            for raw in String::from_utf8_lossy(&out.stdout).lines() {
                                let line = raw.trim();
                                if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
                                    continue;
                                }
                                if known_host_line_fingerprint(line).is_some() && seen.insert(line.to_string()) {
                                    matched.push(line.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut first_fp = None;
    for line in &matched {
        if let Some(fp) = known_host_line_fingerprint(line) {
            if revoked_fps.contains(&fp) {
                return Err(AppError::forbidden(
                    "hostTrustRequired",
                    format!("Verified SSH host key for '{lookup_target}' is marked @revoked in known_hosts."),
                ));
            }
            if first_fp.is_none() {
                first_fp = Some(fp);
            }
        }
    }
    Ok((matched, first_fp))
}

fn quote_ssh_path_arg(p: &Path) -> String {
    let clean = p.to_string_lossy().replace('\\', "/").replace('"', "\\\"");
    format!("\"{clean}\"")
}

/// Escapes an OpenSSH `-o Option=...` argument so nested ProxyCommand invocations (1..=4 hops)
/// preserve backslash escapes without rewriting `\"` into `/\"`.
fn quote_nested_cmd_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Formats `UserKnownHostsFile=...` as a single quoted argv token whose inner quotes survive
/// Windows `CommandLineToArgvW` when paths contain spaces.
fn format_known_hosts_option(paths: &[PathBuf]) -> String {
    let mut inner = String::new();
    for (idx, p) in paths.iter().enumerate() {
        if idx > 0 {
            inner.push(' ');
        }
        let fwd = p.to_string_lossy().replace('\\', "/");
        if fwd.contains(' ') {
            inner.push_str(&format!("\\\"{fwd}\\\""));
        } else {
            inner.push_str(&fwd);
        }
    }
    format!("UserKnownHostsFile=\"{inner}\"")
}

/// Builds a hardened nested OpenSSH `ProxyCommand` for 1..=4 jump hops where EVERY hop
/// enforces `-F none`, `BatchMode=yes`, `StrictHostKeyChecking=yes`, and the pinned lease
/// (or pre-validated user `known_hosts` during initial connect before target lease exists).
pub fn build_hardened_proxy_command(
    ssh_exe: &Path,
    hops: &[ResolvedJumpHop],
    pinned_kh: Option<&Path>,
) -> AppResult<Option<String>> {
    if hops.is_empty() {
        return Ok(None);
    }
    let ssh_str = quote_ssh_path_arg(ssh_exe);
    let mut prev_cmd: Option<String> = None;

    for hop in hops {
        let kh_arg = if let Some(kh) = pinned_kh {
            format_known_hosts_option(&[kh.to_path_buf()])
        } else {
            let (lines, _) = find_known_host_lines_for_endpoint(&hop.known_hosts, &hop.host, hop.port)?;
            if lines.is_empty() {
                return Err(AppError::forbidden(
                    "hostKeyMissing",
                    format!("ProxyJump hop '{}' is not pinned in known_hosts yet.", hop.spec),
                ));
            }
            let kh_files: Vec<PathBuf> = hop.known_hosts.iter().filter(|p| p.is_file()).cloned().collect();
            if kh_files.is_empty() {
                return Err(AppError::forbidden(
                    "hostKeyMissing",
                    format!("ProxyJump hop '{}' has no readable known_hosts file.", hop.spec),
                ));
            }
            format_known_hosts_option(&kh_files)
        };
        let mut parts: Vec<String> = vec![
            ssh_str.clone(),
            "-F".into(),
            "none".into(),
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "LogLevel=QUIET".into(),
            "-o".into(),
            "StrictHostKeyChecking=yes".into(),
            "-o".into(),
            "UpdateHostKeys=no".into(),
            "-o".into(),
            "PasswordAuthentication=no".into(),
            "-o".into(),
            "KbdInteractiveAuthentication=no".into(),
            "-o".into(),
            "PreferredAuthentications=publickey".into(),
            "-o".into(),
            "HostbasedAuthentication=no".into(),
            "-o".into(),
            "PermitLocalCommand=no".into(),
            "-o".into(),
            "ForwardAgent=no".into(),
            "-o".into(),
            "ForwardX11=no".into(),
            "-o".into(),
            "ClearAllForwardings=yes".into(),
            "-o".into(),
            "ControlMaster=no".into(),
            "-o".into(),
            "ControlPath=none".into(),
            "-o".into(),
            "ConnectTimeout=10".into(),
            "-o".into(),
            "GlobalKnownHostsFile=none".into(),
            "-o".into(),
            kh_arg,
        ];
        if let Some(ref inner) = prev_cmd {
            parts.push("-o".into());
            parts.push(format!("ProxyCommand={}", quote_nested_cmd_arg(inner)));
        }
        if hop.identities_only && !hop.identity_files.is_empty() {
            parts.push("-o".into());
            parts.push("IdentitiesOnly=yes".into());
        }
        for id in &hop.identity_files {
            parts.push("-i".into());
            parts.push(quote_ssh_path_arg(id));
        }
        parts.push("-p".into());
        parts.push(hop.port.to_string());
        parts.push("-l".into());
        parts.push(hop.user.clone());
        parts.push("-W".into());
        parts.push("[%h]:%p".into());
        parts.push("--".into());
        parts.push(hop.host.clone());
        prev_cmd = Some(parts.join(" "));
    }
    Ok(prev_cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_proxy_command_enforces_batch_and_pinned_kh_on_all_hops() {
        let hops = vec![
            ResolvedJumpHop {
                spec: "ops@198.51.100.2:2222".into(),
                host: "198.51.100.2".into(),
                user: "ops".into(),
                port: 2222,
                identity_files: vec![],
                identities_only: false,
                known_hosts: vec![],
            },
            ResolvedJumpHop {
                spec: "admin@10.0.0.5".into(),
                host: "10.0.0.5".into(),
                user: "admin".into(),
                port: 22,
                identity_files: vec![],
                identities_only: false,
                known_hosts: vec![],
            },
        ];
        let cmd = build_hardened_proxy_command(
            Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe"),
            &hops,
            Some(Path::new(r"C:\Users\ops\AppData\Local\SSHBay\tmp\kh-1.hosts")),
        )
        .unwrap()
        .unwrap();
        assert!(cmd.contains("BatchMode=yes"));
        assert!(cmd.contains("LogLevel=QUIET"));
        assert!(cmd.contains("StrictHostKeyChecking=yes"));
        assert!(cmd.contains("GlobalKnownHostsFile=none"));
        assert!(cmd.contains("UserKnownHostsFile="));
        assert!(cmd.contains("ProxyCommand="));
        assert!(cmd.contains("198.51.100.2"));
        assert!(cmd.contains("10.0.0.5"));
        assert!(!cmd.contains(" -J "));
    }

    #[test]
    fn hardened_proxy_command_preserves_escaping_for_three_hops_and_spaces_in_path() {
        let hops = vec![
            ResolvedJumpHop { spec: "h1".into(), host: "198.51.100.1".into(), user: "ops".into(), port: 22, identity_files: vec![], identities_only: false, known_hosts: vec![] },
            ResolvedJumpHop { spec: "h2".into(), host: "198.51.100.2".into(), user: "ops".into(), port: 22, identity_files: vec![], identities_only: false, known_hosts: vec![] },
            ResolvedJumpHop { spec: "h3".into(), host: "198.51.100.3".into(), user: "ops".into(), port: 22, identity_files: vec![], identities_only: false, known_hosts: vec![] },
        ];
        let cmd = build_hardened_proxy_command(
            Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe"),
            &hops,
            Some(Path::new(r"C:\Users\Jane Doe\AppData\Local\SSHBay\tmp\kh-1.hosts")),
        )
        .unwrap()
        .unwrap();
        assert!(!cmd.contains("/\\\""), "must not corrupt backslash escapes into forward slashes: {cmd}");
        assert!(cmd.contains("Jane Doe"));
        assert!(cmd.contains("198.51.100.1") && cmd.contains("198.51.100.2") && cmd.contains("198.51.100.3"));
    }
}
