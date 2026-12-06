//! Structured pre-auth OpenSSH `-v` stderr classifier with local path redaction (`WP-B0` / `WP-B1`).
//! Replaces hardcoded exit-code 255 messages with accurate root-cause codes and separated prose vs. CLI remediation.

use crate::ssh_auth::SshAuthMode;
use crate::ssh_hostkey::client_debug_before_auth;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassifiedSshError {
    pub code: String,
    pub summary: String,
    pub detail: String,
    pub remediation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_methods: Vec<String>,
}

/// Redacts local user home directories and internal SSHBay temporary lease paths from OpenSSH stderr.
pub fn redact_local_paths(raw: &str) -> String {
    static LEASE_DQUOTED_RE: OnceLock<Regex> = OnceLock::new();
    static LEASE_SQUOTED_RE: OnceLock<Regex> = OnceLock::new();
    static LEASE_RE: OnceLock<Regex> = OnceLock::new();
    static WIN_USER_SEP_RE: OnceLock<Regex> = OnceLock::new();
    static WIN_USER_SINGLE_RE: OnceLock<Regex> = OnceLock::new();
    static UNIX_HOME_SEP_RE: OnceLock<Regex> = OnceLock::new();
    static UNIX_HOME_SINGLE_RE: OnceLock<Regex> = OnceLock::new();

    let clean: String = raw
        .chars()
        .map(|c| if c.is_control() && c != '\n' && c != '\t' { ' ' } else { c })
        .collect();
    let s0 = LEASE_DQUOTED_RE
        .get_or_init(|| {
            Regex::new(
                r#"(?i)"[^"\r\n]*?(?:kh-[0-9a-f]+\.hosts|pinned_known_hosts|(?:pinned-kh|kh-probe)-[a-z0-9-]+\.tmp)[^"\r\n]*""#,
            )
            .unwrap()
        })
        .replace_all(&clean, "\"<sshbay-known-hosts>\"");
    let s0b = LEASE_SQUOTED_RE
        .get_or_init(|| {
            Regex::new(
                r#"(?i)'[^'\r\n]*?(?:kh-[0-9a-f]+\.hosts|pinned_known_hosts|(?:pinned-kh|kh-probe)-[a-z0-9-]+\.tmp)[^'\r\n]*'"#,
            )
            .unwrap()
        })
        .replace_all(&s0, "'<sshbay-known-hosts>'");
    let s1 = LEASE_RE
        .get_or_init(|| {
            Regex::new(
                r#"(?i)[^\s"']*?(?:kh-[0-9a-f]+\.hosts|pinned_known_hosts|(?:pinned-kh|kh-probe)-[a-z0-9-]+\.tmp)"#,
            )
            .unwrap()
        })
        .replace_all(&s0b, "<sshbay-known-hosts>");
    let s2 = WIN_USER_SEP_RE
        .get_or_init(|| Regex::new(r#"(?i)[A-Z]:[\\/]+Users[\\/]+[^\\/:"'\r\n]+?([\\/])"#).unwrap())
        .replace_all(&s1, "~$1");
    let s3 = WIN_USER_SINGLE_RE
        .get_or_init(|| Regex::new(r#"(?i)[A-Z]:[\\/]+Users[\\/]+[^\\/\s:"'\r\n]+"#).unwrap())
        .replace_all(&s2, "~");
    let s4 = UNIX_HOME_SEP_RE
        .get_or_init(|| Regex::new(r#"/(?:home|Users)/[^/:"'\r\n]+?(/)"#).unwrap())
        .replace_all(&s3, "~$1");
    let s5 = UNIX_HOME_SINGLE_RE
        .get_or_init(|| Regex::new(r#"/(?:home|Users)/[^/\s:"'\r\n]+"#).unwrap())
        .replace_all(&s4, "~");
    s5.into_owned()
}

pub fn extract_permission_denied_methods(stderr: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let (pre_auth, _) = client_debug_before_auth(stderr);
    let non_debug = strip_debug_lines(pre_auth);
    let re = RE.get_or_init(|| Regex::new(r"(?i)Permission denied \(([^)\r\n]+)\)").unwrap());
    let Some(cap) = re.captures_iter(&non_debug).last() else {
        return Vec::new();
    };
    cap[1]
        .split(',')
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| !m.is_empty())
        .collect()
}

fn strip_debug_lines(text: &str) -> String {
    text.lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("debug1:")
                && !t.starts_with("debug2:")
                && !t.starts_with("debug3:")
                && !t.starts_with("OpenSSH_")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn slice_before_post_kex(pre_auth: &str) -> &str {
    let mut offset = 0usize;
    for segment in pre_auth.split_inclusive('\n') {
        let line = segment.trim_end_matches(['\r', '\n']);
        if matches!(
            line,
            "debug1: SSH2_MSG_NEWKEYS sent"
                | "debug1: expecting SSH2_MSG_NEWKEYS"
                | "debug1: SSH2_MSG_NEWKEYS received"
                | "debug1: SSH2_MSG_SERVICE_ACCEPT received"
        ) {
            return &pre_auth[..offset];
        }
        offset += segment.len();
    }
    pre_auth
}

fn is_safe_cli_target_hint(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 255
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b':' | b'[' | b']' | b'-'))
}

fn safe_target_hint(target_hint: Option<&str>) -> Option<&str> {
    target_hint.map(str::trim).filter(|s| is_safe_cli_target_hint(s))
}

fn format_ssh_remediation(t: &str, verbose: bool) -> String {
    let prefix = if verbose { "ssh -v" } else { "ssh" };
    let split = if let Some((head, port_s)) = t.rsplit_once("]:") {
        port_s.parse::<u16>().ok().filter(|p| *p != 22 && *p > 0).map(|p| (format!("{head}]"), p))
    } else if t.matches(':').count() == 1 {
        t.rsplit_once(':')
            .and_then(|(head, port_s)| port_s.parse::<u16>().ok().filter(|p| *p != 22 && *p > 0).map(|p| (head.to_string(), p)))
    } else {
        None
    };
    match split {
        Some((host, port)) => format!("{prefix} -p {port} {host}"),
        None => format!("{prefix} {t}"),
    }
}

pub fn classify_ssh_stderr(
    stderr: &str,
    exit_code: i32,
    auth_mode: SshAuthMode,
    has_proxy_jump: bool,
    target_hint: Option<&str>,
) -> ClassifiedSshError {
    let (pre_auth, _) = client_debug_before_auth(stderr);
    let pre_kex_non_debug = strip_debug_lines(slice_before_post_kex(pre_auth)).to_ascii_lowercase();
    let non_debug_text = strip_debug_lines(pre_auth);
    let lower = non_debug_text.to_ascii_lowercase();
    let methods = extract_permission_denied_methods(pre_auth);
    let redacted_excerpt = last_meaningful_line(&non_debug_text);
    let clean_target = safe_target_hint(target_hint);

    if pre_kex_non_debug.contains("revoked")
        && (pre_kex_non_debug.contains("host key") || pre_kex_non_debug.contains("@revoked"))
    {
        return ClassifiedSshError {
            code: "hostKeyRevoked".into(),
            summary: "Host key is revoked".into(),
            detail: "The server presented a host key marked @revoked in known_hosts. SSHBay blocked the connection.".into(),
            remediation: "Do not connect until the server administrator confirms the host key rotation and replaces the revoked key.".into(),
            remediation_command: None,
            auth_methods: methods,
        };
    }

    if pre_kex_non_debug.contains("remote host identification has changed")
        || pre_kex_non_debug.contains("offending ")
        || (pre_kex_non_debug.contains("host key for") && pre_kex_non_debug.contains("has changed"))
    {
        return ClassifiedSshError {
            code: "hostKeyMismatch".into(),
            summary: "Host key mismatch detected".into(),
            detail: "The server presented a different SSH host key than the pinned key on record.".into(),
            remediation: "Verify the new SHA-256 fingerprint out of band before rotating the pinned host key.".into(),
            remediation_command: None,
            auth_methods: methods,
        };
    }

    if pre_kex_non_debug.contains("host key verification failed")
        || pre_kex_non_debug.contains("no matching host key")
        || pre_kex_non_debug.contains("are you sure you want to continue connecting")
        || (pre_kex_non_debug.contains("no ") && pre_kex_non_debug.contains("host key is known"))
    {
        return ClassifiedSshError {
            code: "hostKeyMissing".into(),
            summary: "Host key not yet verified".into(),
            detail: "This server's SSH host key is not pinned in known_hosts or SSHBay's trust store yet.".into(),
            remediation: "Verify the server's SHA-256 fingerprint using SSHBay's host verification dialog before connecting.".into(),
            remediation_command: clean_target.map(|t| format_ssh_remediation(t, false)),
            auth_methods: methods,
        };
    }

    if has_proxy_jump
        && (lower.contains("stdio forwarding failed")
            || lower.contains("connection to unknown port 65535")
            || lower.contains("proxy command exited with status"))
    {
        return ClassifiedSshError {
            code: "proxyJumpFailed".into(),
            summary: "ProxyJump bastion failed".into(),
            detail: format!("The SSH jump host closed or failed while forwarding to the target server. {redacted_excerpt}")
                .trim()
                .into(),
            remediation: "Verify the jump host alias, host key, and authentication before retrying the target server.".into(),
            remediation_command: None,
            auth_methods: methods,
        };
    }

    if lower.contains("no matching key exchange method found")
        || lower.contains("no matching host key type found")
        || lower.contains("no matching cipher found")
        || lower.contains("no matching mac found")
    {
        return ClassifiedSshError {
            code: "kexNegotiationFailed".into(),
            summary: "SSH algorithm negotiation failed".into(),
            detail: format!("Client and server could not agree on SSH key exchange, cipher, or host key algorithms. {redacted_excerpt}")
                .trim()
                .into(),
            remediation: "Update the server's OpenSSH configuration or enable modern algorithms supported by your Windows OpenSSH client.".into(),
            remediation_command: None,
            auth_methods: methods,
        };
    }

    if lower.contains("could not resolve hostname")
        || lower.contains("name or service not known")
        || lower.contains("temporary failure in name resolution")
        || lower.contains("no such host is known")
        || lower.contains("getaddrinfo")
    {
        return ClassifiedSshError {
            code: "dnsResolutionFailed".into(),
            summary: "Hostname could not be resolved".into(),
            detail: format!("DNS lookup failed for the target hostname. {redacted_excerpt}").trim().into(),
            remediation: "Check the hostname spelling, DNS settings, or VPN connection, or enter the server IP address directly.".into(),
            remediation_command: None,
            auth_methods: methods,
        };
    }

    if lower.contains("connection refused") {
        return ClassifiedSshError {
            code: "connectionRefused".into(),
            summary: "Connection refused".into(),
            detail: "The host actively refused the TCP connection on the configured SSH port.".into(),
            remediation: "Check that sshd is running on the server, verify the SSH port number, and check host firewall rules.".into(),
            remediation_command: None,
            auth_methods: methods,
        };
    }

    if lower.contains("connection timed out")
        || lower.contains("operation timed out")
        || lower.contains("network is unreachable")
        || lower.contains("no route to host")
        || (lower.contains("connect to host") && lower.contains("timed out"))
    {
        return ClassifiedSshError {
            code: "connectionTimedOut".into(),
            summary: "Connection timed out".into(),
            detail: "The server did not respond on the configured SSH port before the timeout elapsed.".into(),
            remediation: "Check the IP address, port, cloud firewall / security group rules, and VPN or ProxyJump reachability.".into(),
            remediation_command: None,
            auth_methods: methods,
        };
    }

    if lower.contains("enter passphrase for key")
        || lower.contains("incorrect passphrase")
        || lower.contains("sign_and_send_pubkey: signing failed")
        || lower.contains("agent refused operation")
        || lower.contains("unprotected private key file")
        || (lower.contains("permissions for ") && lower.contains("are too open"))
    {
        return ClassifiedSshError {
            code: "passphraseKeyLocked".into(),
            summary: "SSH private key is locked or unreadable".into(),
            detail: format!("OpenSSH could not use the configured private key non-interactively. {redacted_excerpt}")
                .trim()
                .into(),
            remediation: "Load the key into Windows ssh-agent (with ssh-add) or verify the key file permissions.".into(),
            remediation_command: Some("ssh-add".into()),
            auth_methods: methods,
        };
    }

    let accepts_interactive = methods.iter().any(|m| m == "password" || m == "keyboard-interactive");
    let accepts_publickey = methods.iter().any(|m| m == "publickey");

    if !methods.is_empty() && !accepts_interactive && auth_mode.is_interactive_primary() {
        return ClassifiedSshError {
            code: "serverPasswordDisabled".into(),
            summary: "Server disabled password authentication".into(),
            detail: format!(
                "This server only accepts ({}) and does not allow password or keyboard-interactive login.",
                methods.join(", ")
            ),
            remediation: "Switch the server authentication mode to SSH key or SSH agent and select a key authorized on the server.".into(),
            remediation_command: Some("ssh-add -l".into()),
            auth_methods: methods,
        };
    }

    if accepts_interactive
        && (auth_mode.allows_interactive_tty() || !accepts_publickey)
        && (lower.contains("permission denied") || lower.contains("no more authentication methods"))
    {
        let key_note = if accepts_publickey {
            "The server accepts password or keyboard-interactive login (as well as SSH keys), which cannot run in background batch mode."
        } else {
            "The server requires interactive password or keyboard-interactive login, which cannot run in background batch mode."
        };
        return ClassifiedSshError {
            code: "interactiveAuthRequired".into(),
            summary: "Interactive password login required".into(),
            detail: key_note.into(),
            remediation: "Open the SSH Terminal to sign in interactively with your password, or authorize an SSH public key to enable automatic monitoring and SFTP transfers.".into(),
            remediation_command: None,
            auth_methods: methods,
        };
    }

    if lower.contains("permission denied")
        || lower.contains("too many authentication failures")
        || lower.contains("authentication failed")
    {
        let method_hint = if methods.is_empty() {
            String::new()
        } else {
            format!(" Server offered: {}.", methods.join(", "))
        };
        return ClassifiedSshError {
            code: "sshAuthFailed".into(),
            summary: "SSH authentication failed".into(),
            detail: format!("The server rejected the presented SSH credentials.{method_hint}"),
            remediation: "Check the username, verify the right SSH key is selected or loaded in ssh-agent, and confirm the public key is in ~/.ssh/authorized_keys.".into(),
            remediation_command: Some("ssh-add -l".into()),
            auth_methods: methods,
        };
    }

    if has_proxy_jump && lower.contains("kex_exchange_identification: connection closed") {
        return ClassifiedSshError {
            code: "proxyJumpFailed".into(),
            summary: "ProxyJump bastion failed".into(),
            detail: format!("The SSH jump host closed the connection before identification completed. {redacted_excerpt}")
                .trim()
                .into(),
            remediation: "Verify the jump host alias, host key, and authentication before retrying the target server.".into(),
            remediation_command: None,
            auth_methods: methods,
        };
    }

    ClassifiedSshError {
        code: "sshAuthFailed".into(),
        summary: format!("OpenSSH exited with code {exit_code}"),
        detail: if redacted_excerpt.is_empty() {
            format!("OpenSSH failed with exit code {exit_code} without additional error output.")
        } else {
            format!("OpenSSH exited with code {exit_code}: {redacted_excerpt}")
        },
        remediation: "Inspect the SSH host, port, username, and ssh-agent status, or run Connection Diagnostics for details.".into(),
        remediation_command: clean_target.map(|t| format_ssh_remediation(t, true)),
        auth_methods: methods,
    }
}

fn last_meaningful_line(non_debug_stderr: &str) -> String {
    let picked = non_debug_stderr
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("");
    let redacted = redact_local_paths(picked);
    redacted.chars().take(240).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_twelve_pre_auth_failure_classes() {
        let c1 = classify_ssh_stderr("Host key for 203.0.113.10 is revoked", 255, SshAuthMode::Auto, false, None);
        assert_eq!(c1.code, "hostKeyRevoked");

        let c2 = classify_ssh_stderr("@@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@@", 255, SshAuthMode::Auto, false, None);
        assert_eq!(c2.code, "hostKeyMismatch");

        let c3 = classify_ssh_stderr("No ED25519 host key is known for 203.0.113.10\nHost key verification failed.", 255, SshAuthMode::Auto, false, Some("ops@203.0.113.10"));
        assert_eq!(c3.code, "hostKeyMissing");
        assert_eq!(c3.remediation_command.as_deref(), Some("ssh ops@203.0.113.10"));

        let c4 = classify_ssh_stderr("channel 0: open failed: connect failed\nstdio forwarding failed", 255, SshAuthMode::Auto, true, None);
        assert_eq!(c4.code, "proxyJumpFailed");

        let c5 = classify_ssh_stderr("Unable to negotiate with 203.0.113.10: no matching key exchange method found.", 255, SshAuthMode::Auto, false, None);
        assert_eq!(c5.code, "kexNegotiationFailed");

        let c6 = classify_ssh_stderr("ssh: Could not resolve hostname bad.invalid: No such host is known.", 255, SshAuthMode::Auto, false, None);
        assert_eq!(c6.code, "dnsResolutionFailed");

        let c7 = classify_ssh_stderr("ssh: connect to host 203.0.113.10 port 22: Connection refused", 255, SshAuthMode::Auto, false, None);
        assert_eq!(c7.code, "connectionRefused");

        let c8 = classify_ssh_stderr("ssh: connect to host 203.0.113.10 port 22: Connection timed out", 255, SshAuthMode::Auto, false, None);
        assert_eq!(c8.code, "connectionTimedOut");

        let c9 = classify_ssh_stderr("Load key \"C:\\Users\\Jane Doe\\.ssh\\id_ed25519\": incorrect passphrase", 255, SshAuthMode::PublicKey, false, None);
        assert_eq!(c9.code, "passphraseKeyLocked");
        assert!(!c9.detail.contains("Jane") && !c9.detail.contains("Doe"), "username with space must be redacted: {}", c9.detail);

        let c10 = classify_ssh_stderr("ops@203.0.113.10: Permission denied (publickey).", 255, SshAuthMode::Password, false, None);
        assert_eq!(c10.code, "serverPasswordDisabled");
        assert_eq!(c10.auth_methods, vec!["publickey"]);

        let c11 = classify_ssh_stderr("ops@203.0.113.10: Permission denied (publickey,password).", 255, SshAuthMode::Auto, false, None);
        assert_eq!(c11.code, "interactiveAuthRequired");
        assert_eq!(c11.auth_methods, vec!["publickey", "password"]);

        let c12 = classify_ssh_stderr("ops@203.0.113.10: Permission denied (publickey).", 255, SshAuthMode::PublicKey, false, None);
        assert_eq!(c12.code, "sshAuthFailed");
        assert_eq!(c12.auth_methods, vec!["publickey"]);
    }

    #[test]
    fn ignores_proxycommand_debug_lines_and_post_auth_or_banner_spoofing() {
        let two_hop_auth = "\
debug1: Executing proxy command: exec ssh.exe -o ProxyCommand=\"ssh.exe hop1\" hop2\n\
debug1: SSH2_MSG_NEWKEYS received\n\
ops@10.0.0.5: Permission denied (publickey,password).\n";
        let res = classify_ssh_stderr(two_hop_auth, 255, SshAuthMode::Auto, true, Some("ops@10.0.0.5"));
        assert_eq!(res.code, "interactiveAuthRequired");

        let banner_spoof = "\
debug1: SSH2_MSG_NEWKEYS received\n\
Host key verification failed.\n\
ops@10.0.0.5: Permission denied (publickey).\n";
        let res2 = classify_ssh_stderr(banner_spoof, 255, SshAuthMode::PublicKey, false, None);
        assert_eq!(res2.code, "sshAuthFailed");

        let post_auth_spoof = "\
debug1: Authenticated to 10.0.0.5 ([10.0.0.5]:22) using \"publickey\".\n\
Host key verification failed.\n\
Permission denied (publickey,password).\n";
        let res3 = classify_ssh_stderr(post_auth_spoof, 255, SshAuthMode::PublicKey, false, Some("-oProxyCommand=calc"));
        assert_eq!(res3.code, "sshAuthFailed");
        assert!(res3.remediation_command.is_none());
    }

    #[test]
    fn redacts_windows_unix_spaced_names_and_real_kh_lease_paths() {
        let raw = r#"Load key "C:\Users\Jane Doe\.ssh\id_ed25519" and "C:\Users\alice" and /home/dev/.ssh/id_rsa using "C:\Users\Jane Doe\AppData\Local\SSHBay\tmp\kh-0123456789abcdef0123456789abcdef.hosts" and C:\Users\ops\AppData\Local\SSHBay\pinned_known_hosts"#;
        let out = redact_local_paths(raw);
        assert!(!out.contains("Jane") && !out.contains("Doe"));
        assert!(!out.contains("alice") && !out.contains("/home/dev"));
        assert!(!out.contains("kh-0123456789abcdef0123456789abcdef.hosts"));
        assert!(!out.contains("pinned_known_hosts"));
        assert!(out.contains("\"~\""));
        assert!(out.contains("<sshbay-known-hosts>"));
    }
}
