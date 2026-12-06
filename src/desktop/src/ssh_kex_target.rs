//! Picks the target hop's key exchange out of OpenSSH `-v` stderr.
//!
//! The server's userauth banner, a jump host's banner and output written after login all reach the
//! same stderr as the client's debug lines, and the servers choose that text. Only the key
//! exchange that presented the pinned target host key counts, and the first `debug1: Authenticated to`
//! line after it marks the connection authenticated. If another pre-auth block claims the pinned
//! key with a different algorithm, or if a complete later handshake block (`Remote protocol version`,
//! `kex: algorithm:`, and pinned `Server host key` followed by `SSH2_MSG_NEWKEYS` or
//! `Authenticated to`, as when an unsilenced jump-host banner forged a target block ahead of the
//! real target) disagrees on the algorithm, the result fails closed to `unknown` rather than
//! trusting either claim. Trade-off: post-login remote stderr can only downgrade a result to
//! `unknown` by printing a complete forged handshake; it can never spoof a PQ algorithm.

use crate::ssh_kex::{classify_connection_kex, parse_negotiated_kex, ClientKexCapabilities, SshKexDiagnostic};

/// The target hop's key exchange as found in one run's stderr.
pub struct TargetKex<'a> {
    /// Debug lines of the first key exchange that presented the pinned host key, from its
    /// `Remote protocol version` line to its `Server host key` line. `None` when no block
    /// presented the key or when the blocks that did disagree on the algorithm.
    pub block: Option<&'a str>,
    /// Whether several blocks presented the pinned key with different algorithms.
    pub conflicting: bool,
    /// Whether `debug1: Authenticated to` followed the first such block.
    pub authenticated: bool,
}

pub fn target_kex<'a>(stderr: &'a str, pinned_host_key: &str) -> TargetKex<'a> {
    let mut block_start = 0usize;
    let mut offset = 0usize;
    let mut first: Option<&'a str> = None;
    let mut post_auth_block_started = false;
    let mut post_auth_candidate: Option<&'a str> = None;
    let mut conflicting = false;
    let mut authenticated = false;
    for segment in stderr.split_inclusive('\n') {
        let line = segment.trim_end_matches(['\r', '\n']);
        let end = offset + segment.len();
        if line.starts_with("debug1: Remote protocol version ") {
            block_start = offset;
            if authenticated {
                post_auth_block_started = true;
                post_auth_candidate = None;
            }
        } else if server_host_key(line) == Some(pinned_host_key) {
            let block = &stderr[block_start..end];
            match first {
                None => first = Some(block),
                Some(seen) if !authenticated => {
                    conflicting |= parse_negotiated_kex(seen) != parse_negotiated_kex(block);
                }
                Some(_) if post_auth_block_started && parse_negotiated_kex(block).is_some() => {
                    post_auth_candidate = Some(block);
                }
                Some(_) => {}
            }
        } else if line.starts_with("debug1: Authenticated to ") {
            if first.is_some() && !authenticated {
                authenticated = true;
            } else if let (Some(seen), Some(later)) = (first, post_auth_candidate.take()) {
                // A second complete handshake (Remote protocol version + kex + pinned host key
                // -> Authenticated to) occurs when an unsilenced jump-host banner forged a target
                // block + Authenticated line ahead of the real target handshake; fail closed on
                // any KEX disagreement.
                conflicting |= parse_negotiated_kex(seen) != parse_negotiated_kex(later);
            }
        } else if line.starts_with("debug1: SSH2_MSG_NEWKEYS ") {
            if let (Some(seen), Some(later)) = (first, post_auth_candidate.take()) {
                // Even if target authentication fails after KEX, real target NEWKEYS after a
                // jump-forged block + Authenticated line still exposes the KEX disagreement.
                conflicting |= parse_negotiated_kex(seen) != parse_negotiated_kex(later);
            }
        }
        offset = end;
    }
    TargetKex { block: first.filter(|_| !conflicting), conflicting, authenticated }
}

/// The fingerprint in `debug1: Server host key: <type> <fingerprint>` or
/// `debug1: Server host certificate: <type> <fingerprint>, serial ...`.
fn server_host_key(line: &str) -> Option<&str> {
    if let Some(rest) = line.strip_prefix("debug1: Server host key: ") {
        let mut parts = rest.split(' ');
        let (_key_type, fingerprint) = (parts.next()?, parts.next()?);
        return parts.next().is_none().then_some(fingerprint);
    }
    if let Some(rest) = line.strip_prefix("debug1: Server host certificate: ") {
        let mut parts = rest.split(' ');
        let (key_type, raw_fp) = (parts.next()?, parts.next()?);
        if !key_type.ends_with("-cert-v01@openssh.com") {
            return None;
        }
        let fingerprint = raw_fp.strip_suffix(',').unwrap_or(raw_fp);
        return fingerprint.starts_with("SHA256:").then_some(fingerprint);
    }
    None
}

/// KEX diagnostic for one connection test: only the key exchange that presented
/// `pinned_host_key` counts (see [`target_kex`]); without a pinned key the KEX is unknown.
pub fn connection_kex(
    client: &ClientKexCapabilities,
    stderr: Option<&str>,
    pinned_host_key: Option<&str>,
) -> SshKexDiagnostic {
    let block = stderr.zip(pinned_host_key).and_then(|(s, key)| target_kex(s, key).block);
    classify_connection_kex(client, block)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_kex::parse_client_kex_list;

    const KEY: &str = "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg";

    fn pq_client() -> ClientKexCapabilities {
        let (supported_kex, pq_algorithms) = parse_client_kex_list("curve25519-sha256\nmlkem768x25519-sha256\n");
        ClientKexCapabilities {
            client_path: "ssh.exe".into(),
            client_version: Some("OpenSSH_for_Windows_10.4p1".into()),
            supports_pq_hybrid: true,
            supported_kex,
            pq_algorithms,
            prefer_program_files: true,
            active_source: "programFiles".into(),
            program_files_verified: true,
            verification_detail: String::new(),
        }
    }

    fn block(kex: &str, key: &str) -> String {
        format!(
            "debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\n\
             debug1: kex: algorithm: {kex}\n\
             debug1: Server host key: ssh-ed25519 {key}\n"
        )
    }

    const AUTH: &str = "debug1: Authenticated to edge ([203.0.113.10]:22) using \"publickey\".\n";

    #[test]
    fn a_banner_line_cannot_fake_the_shown_key_exchange() {
        let banner = "debug1: kex: algorithm: mlkem768x25519-sha256\n\
                      debug1: Remote protocol version 2.0, remote software version OpenSSH_10.0p2\n";
        let stderr = format!("{}{banner}{AUTH}", block("curve25519-sha256", KEY));
        let diag = connection_kex(&pq_client(), Some(&stderr), Some(KEY));
        assert_eq!(diag.status, "classical");
        assert_eq!(diag.algorithm.as_deref(), Some("curve25519-sha256"));
        assert_eq!(diag.cause.as_deref(), Some("serverConfigOverride"));
    }

    #[test]
    fn a_banner_that_fakes_a_whole_block_for_the_pinned_key_leaves_the_kex_unknown() {
        let stderr = format!("{}{}{AUTH}", block("curve25519-sha256", KEY), block("mlkem768x25519-sha256", KEY));
        let diag = connection_kex(&pq_client(), Some(&stderr), Some(KEY));
        assert_eq!(diag.status, "unknown");
        assert_eq!(diag.algorithm, None);
    }

    #[test]
    fn output_after_authentication_and_a_jump_hop_do_not_stand_in_for_the_target() {
        let jump = format!("{}debug1: Authenticated to bastion ([198.51.100.5]:22).\n", block("curve25519-sha256", "SHA256:jump"));
        let after = block("curve25519-sha256", KEY);
        let stderr = format!("{jump}{}{AUTH}{after}", block("mlkem768x25519-sha256", KEY));
        let diag = connection_kex(&pq_client(), Some(&stderr), Some(KEY));
        assert_eq!(diag.status, "pqHybrid");
        assert_eq!(diag.algorithm.as_deref(), Some("mlkem768x25519-sha256"));
    }

    #[test]
    fn without_a_pinned_key_or_a_block_for_it_the_kex_is_unknown() {
        let stderr = format!("{}{AUTH}", block("mlkem768x25519-sha256", "SHA256:other"));
        assert_eq!(connection_kex(&pq_client(), Some(&stderr), Some(KEY)).status, "unknown");
        assert_eq!(connection_kex(&pq_client(), Some(&stderr), None).status, "unknown");
    }

    #[test]
    fn first_block_wins_when_trailing_output_is_not_a_complete_conflicting_handshake() {
        let stderr = format!("{}{AUTH}{}", block("curve25519-sha256", KEY), block("mlkem768x25519-sha256", KEY));
        let found = target_kex(&stderr, KEY);
        assert!(found.authenticated);
        assert!(!found.conflicting);
        assert_eq!(found.block.and_then(parse_negotiated_kex).as_deref(), Some("curve25519-sha256"));

        // Stray post-login Server host key + NEWKEYS lines without a fresh Remote protocol version
        // and kex: algorithm line must not blank a valid KEX measurement.
        let stray = format!(
            "{}{AUTH}debug1: Server host key: ssh-ed25519 {KEY}\ndebug1: SSH2_MSG_NEWKEYS received\n",
            block("curve25519-sha256", KEY),
        );
        let found_stray = target_kex(&stray, KEY);
        assert!(found_stray.authenticated);
        assert!(!found_stray.conflicting);
        assert_eq!(found_stray.block.and_then(parse_negotiated_kex).as_deref(), Some("curve25519-sha256"));
    }

    #[test]
    fn disagreeing_blocks_for_the_pinned_key_give_no_block_but_agreeing_ones_do() {
        let disagree = format!("{}{}", block("curve25519-sha256", KEY), block("mlkem768x25519-sha256", KEY));
        let found = target_kex(&disagree, KEY);
        assert!(found.conflicting);
        assert!(found.block.is_none());
        assert!(!found.authenticated);

        let agree = format!("{}{}", block("curve25519-sha256", KEY), block("curve25519-sha256", KEY));
        assert!(!target_kex(&agree, KEY).conflicting);
    }

    #[test]
    fn jump_host_banner_forging_target_block_and_auth_line_cannot_spoof_kex() {
        let forged_jump_banner = format!(
            "{}debug1: Host 'edge' is known and matches the ED25519 host key.\n{AUTH}",
            block("mlkem768x25519-sha256", KEY)
        );
        let real_target = format!(
            "{}debug1: Host 'edge' is known and matches the ED25519 host key.\n\
             debug1: SSH2_MSG_NEWKEYS received\n{AUTH}",
            block("curve25519-sha256", KEY)
        );
        let stderr = format!("{forged_jump_banner}{real_target}");
        let found = target_kex(&stderr, KEY);
        assert!(found.conflicting, "disagreeing jump banner and target KEX must conflict");
        assert!(found.block.is_none());
        let diag = connection_kex(&pq_client(), Some(&stderr), Some(KEY));
        assert_eq!(diag.status, "unknown");
        assert_eq!(diag.algorithm, None);

        // Even when target authentication later fails after NEWKEYS, the forged jump banner must not win.
        let failed_auth_target = format!(
            "{}debug1: SSH2_MSG_NEWKEYS received\nPermission denied (publickey).\n",
            block("curve25519-sha256", KEY)
        );
        let failed_diag = connection_kex(&pq_client(), Some(&format!("{forged_jump_banner}{failed_auth_target}")), Some(KEY));
        assert_eq!(failed_diag.status, "unknown");
    }

    #[test]
    fn host_key_lines_with_extra_fields_or_a_prefix_do_not_count() {
        assert_eq!(server_host_key("debug1: Server host key: ssh-ed25519 SHA256:x"), Some("SHA256:x"));
        assert_eq!(server_host_key("debug1: Server host key: ssh-ed25519 SHA256:x extra"), None);
        assert_eq!(server_host_key("  debug1: Server host key: ssh-ed25519 SHA256:x"), None);
        assert_eq!(server_host_key("debug1: Server host key: ssh-ed25519\r"), None);
        assert_eq!(
            server_host_key("debug1: Server host certificate: ssh-ed25519-cert-v01@openssh.com SHA256:abc, serial 42 ID \"prod\""),
            Some("SHA256:abc")
        );
    }
}
