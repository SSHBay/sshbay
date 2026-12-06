//! Known-hosts lookup (including hashed `|1|...` via `ssh-keygen -F`) and nested
//! hardened `-o ProxyCommand` construction for resolved ProxyJump hop chains.

use crate::error::{AppError, AppResult};
use crate::ssh::is_valid_host;
use crate::ssh_hostkey::{host_pattern_matches_list, known_host_line_fingerprint};
use crate::ssh_proxyjump::{ssh_keygen_executable, ResolvedJumpHop};
use crate::ssh_trust_resolve::{
    ensure_known_hosts_size_bounds, is_printable_ascii_token, parse_validated_revoked_raw_line,
    split_lines_cr_lf, trim_ascii_horiz,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

/// Collects matching non-`@revoked` known_hosts lines (including `@cert-authority` and hashed `|1|...`)
/// for `(host, port)`.
pub fn find_known_host_lines_for_endpoint(
    known_hosts: &[PathBuf],
    host: &str,
    port: u16,
) -> AppResult<(Vec<String>, Option<String>)> {
    find_known_host_lines_for_target(known_hosts, host, port, false)
}

/// Target-aware lookup supporting `HostKeyAlias` (`allow_bare_host_on_non22 = true`),
/// `@cert-authority` host CA lines, `@revoked` fail-closed precedence, and hashed `|1|...` lines.
pub fn find_known_host_lines_for_target(
    known_hosts: &[PathBuf],
    host: &str,
    port: u16,
    allow_bare_host_on_non22: bool,
) -> AppResult<(Vec<String>, Option<String>)> {
    if !is_valid_host(host) {
        return Ok((vec![], None));
    }
    let clean_host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let target_bracket = format!("[{clean_host}]:{port}");
    let lookup_target = if port == 22 || allow_bare_host_on_non22 {
        clean_host.clone()
    } else {
        target_bracket.clone()
    };

    let mut revoked_fps = HashSet::new();
    let mut matched = Vec::new();
    let mut ca_matched = Vec::new();
    let mut hashed_files = Vec::new();

    ensure_known_hosts_size_bounds(known_hosts)?;
    for path in known_hosts {
        let Ok(meta) = std::fs::metadata(path) else { continue };
        if !meta.is_file() {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else { continue };
        let mut saw_hash = false;
        for raw in split_lines_cr_lf(&bytes) {
            let trimmed = trim_ascii_horiz(raw);
            if trimmed.is_empty() || trimmed.starts_with(b"#") {
                continue;
            }
            if let Some((_, fp)) = parse_validated_revoked_raw_line(trimmed)? {
                revoked_fps.insert(fp);
                continue;
            }
            if trimmed.contains(&0) {
                continue;
            }
            let tokens: Vec<&[u8]> = trimmed
                .split(|&b| b == b' ' || b == b'\t')
                .filter(|s| !s.is_empty())
                .collect();
            let Some(&first_b) = tokens.first() else { continue };
            if first_b.eq_ignore_ascii_case(b"@cert-authority") {
                if tokens.len() < 4
                    || !is_printable_ascii_token(tokens[1])
                    || !is_printable_ascii_token(tokens[2])
                    || !is_printable_ascii_token(tokens[3])
                    || tokens[3].len() > 3800
                {
                    continue;
                }
                let host_pats = std::str::from_utf8(tokens[1]).unwrap_or("");
                let key_type = std::str::from_utf8(tokens[2]).unwrap_or("");
                let b64 = std::str::from_utf8(tokens[3]).unwrap_or("");
                let canonical = format!("@cert-authority {host_pats} {key_type} {b64}");
                if host_pattern_matches_list(host_pats, host, port, allow_bare_host_on_non22)
                    && known_host_line_fingerprint(&canonical).is_some()
                {
                    ca_matched.push(canonical);
                }
                continue;
            }
            if first_b.starts_with(b"@") {
                continue;
            }
            if first_b.starts_with(b"|1|") {
                saw_hash = true;
                continue;
            }
            if tokens.len() < 3
                || !is_printable_ascii_token(first_b)
                || !is_printable_ascii_token(tokens[1])
                || !is_printable_ascii_token(tokens[2])
                || tokens[2].len() > 3800
            {
                continue;
            }
            let first = std::str::from_utf8(first_b).unwrap_or("");
            let key_type = std::str::from_utf8(tokens[1]).unwrap_or("");
            let b64 = std::str::from_utf8(tokens[2]).unwrap_or("");
            let canonical = format!("{first} {key_type} {b64}");
            if host_pattern_matches_list(first, host, port, allow_bare_host_on_non22)
                && known_host_line_fingerprint(&canonical).is_some()
            {
                matched.push(canonical);
            }
        }
        if saw_hash {
            hashed_files.push(path.clone());
        }
    }

    if !hashed_files.is_empty() {
        if let Ok(keygen) = ssh_keygen_executable() {
            let mut seen: HashSet<String> = matched.iter().cloned().collect();
            let hash_targets: Vec<&str> = if allow_bare_host_on_non22 && port != 22 {
                vec![clean_host.as_str(), target_bracket.as_str()]
            } else {
                vec![lookup_target.as_str()]
            };
            for kh_path in hashed_files {
                for ht in &hash_targets {
                    let mut cmd = std::process::Command::new(&keygen);
                    cmd.arg("-F").arg(ht).arg("-f").arg(&kh_path)
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .env_remove("SSH_ASKPASS")
                        .env_remove("SSH_SK_PROVIDER")
                        .env_remove("OPENSSH_STDIO_MODE")
                        .env("SSH_ASKPASS_REQUIRE", "never");
                    #[cfg(windows)]
                    {
                        use std::os::windows::process::CommandExt;
                        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                        cmd.creation_flags(CREATE_NO_WINDOW);
                    }
                    if let Ok(mut child) = cmd.spawn() {
                        crate::job_object::assign_child_to_job(Some(child.id()));
                        let deadline = Instant::now() + Duration::from_secs(4);
                        let done = loop {
                            match child.try_wait() {
                                Ok(Some(_)) => break true,
                                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(15)),
                                _ => {
                                    let _ = child.kill();
                                    let _ = child.wait();
                                    break false;
                                }
                            }
                        };
                        if done {
                            if let Ok(out) = child.wait_with_output() {
                                if out.status.success() {
                                    for raw in split_lines_cr_lf(&out.stdout) {
                                        let trimmed = trim_ascii_horiz(raw);
                                        if trimmed.is_empty()
                                            || trimmed.starts_with(b"#")
                                            || trimmed.starts_with(b"@")
                                            || trimmed.contains(&0)
                                        {
                                            continue;
                                        }
                                        let tokens: Vec<&[u8]> = trimmed
                                            .split(|&b| b == b' ' || b == b'\t')
                                            .filter(|s| !s.is_empty())
                                            .collect();
                                        if tokens.len() < 3
                                            || !is_printable_ascii_token(tokens[0])
                                            || !is_printable_ascii_token(tokens[1])
                                            || !is_printable_ascii_token(tokens[2])
                                            || tokens[2].len() > 3800
                                        {
                                            continue;
                                        }
                                        let canonical = format!(
                                            "{} {} {}",
                                            std::str::from_utf8(tokens[0]).unwrap_or(""),
                                            std::str::from_utf8(tokens[1]).unwrap_or(""),
                                            std::str::from_utf8(tokens[2]).unwrap_or(""),
                                        );
                                        if known_host_line_fingerprint(&canonical).is_some()
                                            && seen.insert(canonical.clone())
                                        {
                                            matched.push(canonical);
                                        }
                                    }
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
                    "hostKeyRevoked",
                    format!("Verified SSH host key for '{lookup_target}' is marked @revoked in known_hosts."),
                ));
            }
            if first_fp.is_none() {
                first_fp = Some(fp);
            }
        }
    }
    let mut seen: HashSet<String> = matched.iter().cloned().collect();
    for ca_line in ca_matched {
        if let Some(ca_fp) = known_host_line_fingerprint(&ca_line) {
            if !revoked_fps.contains(&ca_fp) && seen.insert(ca_line.clone()) {
                matched.push(ca_line);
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
/// (failing closed if no authoritative `known_hosts` lease is provided).
pub fn build_hardened_proxy_command(
    ssh_exe: &Path,
    hops: &[ResolvedJumpHop],
    pinned_kh: Option<&Path>,
) -> AppResult<Option<String>> {
    if hops.is_empty() {
        return Ok(None);
    }
    let Some(kh) = pinned_kh else {
        return Err(AppError::forbidden(
            "hostTrustRequired",
            "ProxyJump hops require a pinned known_hosts lease before connecting.",
        ));
    };
    let ssh_str = quote_ssh_path_arg(ssh_exe);
    let kh_arg = format_known_hosts_option(&[kh.to_path_buf()]);
    let mut prev_cmd: Option<String> = None;

    for hop in hops {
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
            kh_arg.clone(),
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
        if let Some(ref hka) = hop.host_key_alias {
            parts.push("-o".into());
            parts.push(format!("HostKeyAlias={hka}"));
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
                host_key_alias: None,
            },
            ResolvedJumpHop {
                spec: "admin@10.0.0.5".into(),
                host: "10.0.0.5".into(),
                user: "admin".into(),
                port: 22,
                identity_files: vec![],
                identities_only: false,
                known_hosts: vec![],
                host_key_alias: None,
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
            ResolvedJumpHop { spec: "h1".into(), host: "198.51.100.1".into(), user: "ops".into(), port: 22, identity_files: vec![], identities_only: false, known_hosts: vec![], host_key_alias: None },
            ResolvedJumpHop { spec: "h2".into(), host: "198.51.100.2".into(), user: "ops".into(), port: 22, identity_files: vec![], identities_only: false, known_hosts: vec![], host_key_alias: None },
            ResolvedJumpHop { spec: "h3".into(), host: "198.51.100.3".into(), user: "ops".into(), port: 22, identity_files: vec![], identities_only: false, known_hosts: vec![], host_key_alias: None },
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

    #[test]
    fn hardened_proxy_command_rejects_unleased_hops_fail_closed() {
        let hops = vec![ResolvedJumpHop {
            spec: "ops@198.51.100.2".into(),
            host: "198.51.100.2".into(),
            user: "ops".into(),
            port: 22,
            identity_files: vec![],
            identities_only: false,
            known_hosts: vec![],
            host_key_alias: None,
        }];
        let err = build_hardened_proxy_command(
            Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe"),
            &hops,
            None,
        )
        .unwrap_err();
        assert_eq!(err.code, "hostTrustRequired");
    }
}
