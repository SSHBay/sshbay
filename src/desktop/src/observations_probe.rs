//! Platform-safe initial SSH identity & OS probe extracted from `observations_poll.rs` (`WP-B1`).
//! Preserves `WP-1b` `m3` Linux probe error propagation while supporting Python-less minimal Linux
//! hosts (`pythonUnavailable`) and structured pre-auth OpenSSH error classification.

use crate::asset_model::ProbedOsMetadata;
use crate::collectors::probe_host;
use crate::error::{AppError, AppResult};
use crate::ssh::SshAliasBinding;
use crate::ssh_auth::SshAuthMode;
use crate::ssh_error_classify::classify_ssh_stderr;
use crate::ssh_os_probe::probe_ssh_os;
use crate::storage::VerifiedTarget;
use std::path::Path;

fn format_non_linux_machine_id(fam: &str, raw_mid: Option<&str>) -> String {
    match raw_mid.map(str::trim).filter(|s| !s.is_empty()) {
        Some(mid) => format!("non-linux:{fam}:{mid}"),
        None => format!("non-linux:{fam}"),
    }
}

fn format_minimal_linux_machine_id(raw_mid: Option<&str>) -> String {
    if let Some(mid) = raw_mid.map(str::trim).filter(|s| !s.is_empty()) {
        if mid.len() == 32 && mid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return mid.to_string();
        }
        return format!("linux-minimal:{mid}");
    }
    "linux-minimal".into()
}

/// Platform-safe initial SSH identity & OS probe avoiding Linux-only Python on unknown/non-Linux hosts,
/// and falling back cleanly when a Linux target lacks `/usr/bin/python3` (`pythonUnavailable`).
/// Returns `(VerifiedTarget, Option<ProbedOsMetadata>, effective_os_family, linux_python_available)`.
pub(crate) async fn probe_target_for_os(
    binding: &SshAliasBinding,
    pinned_kh: Option<&Path>,
    auth_mode: SshAuthMode,
    current_os: &str,
    needs_os_meta: bool,
) -> AppResult<(VerifiedTarget, Option<ProbedOsMetadata>, String, bool)> {
    probe_target_for_os_with(
        binding,
        auth_mode,
        current_os,
        needs_os_meta,
        || probe_host(binding, pinned_kh),
        || probe_ssh_os(binding, pinned_kh),
    )
    .await
}

pub(crate) async fn probe_target_for_os_with<FP, FutP, FO, FutO>(
    binding: &SshAliasBinding,
    auth_mode: SshAuthMode,
    current_os: &str,
    needs_os_meta: bool,
    mut run_linux_probe: FP,
    mut run_os_probe: FO,
) -> AppResult<(VerifiedTarget, Option<ProbedOsMetadata>, String, bool)>
where
    FP: FnMut() -> FutP,
    FutP: std::future::Future<Output = AppResult<crate::collectors::LinuxIdentity>>,
    FO: FnMut() -> FutO,
    FutO: std::future::Future<Output = AppResult<crate::ssh_os_probe::SshOsProbeResult>>,
{
    if current_os == "linux" {
        return match run_linux_probe().await {
            Ok(id) => {
                let meta = if needs_os_meta {
                    match run_os_probe().await {
                        Ok(os_res) if os_res.authenticated && os_res.os_family == "linux" => {
                            os_res.to_probed_metadata()
                        }
                        _ => ProbedOsMetadata {
                            os_family: "linux".into(),
                            os_distro: None,
                            os_version: None,
                            os_build: None,
                            arch: None,
                            machine_id: None,
                        },
                    }
                } else {
                    ProbedOsMetadata {
                        os_family: "linux".into(),
                        os_distro: None,
                        os_version: None,
                        os_build: None,
                        arch: None,
                        machine_id: None,
                    }
                };
                Ok((
                    VerifiedTarget {
                        host_key: id.host_key,
                        machine_id: id.machine_id,
                        account: id.account,
                        endpoint: binding.endpoint(),
                    },
                    Some(meta),
                    "linux".into(),
                    true,
                ))
            }
            Err(linux_err) => match run_os_probe().await {
                Ok(os_res)
                    if os_res.authenticated
                        && os_res.host_key.is_some()
                        && matches!(os_res.os_family.as_str(), "windows" | "macos" | "other") =>
                {
                    let fam = os_res.os_family.clone();
                    let meta = os_res.to_probed_metadata();
                    let mid = format_non_linux_machine_id(&fam, os_res.machine_id.as_deref());
                    Ok((
                        VerifiedTarget {
                            host_key: os_res.host_key.unwrap_or_default(),
                            machine_id: mid,
                            account: binding.account.clone(),
                            endpoint: binding.endpoint(),
                        },
                        Some(meta),
                        fam,
                        false,
                    ))
                }
                Ok(os_res)
                    if linux_err.code == "pythonUnavailable"
                        && os_res.authenticated
                        && os_res.host_key.is_some()
                        && os_res.os_family == "linux" =>
                {
                    let meta = os_res.to_probed_metadata();
                    let mid = format_minimal_linux_machine_id(os_res.machine_id.as_deref());
                    Ok((
                        VerifiedTarget {
                            host_key: os_res.host_key.unwrap_or_default(),
                            machine_id: mid,
                            account: binding.account.clone(),
                            endpoint: binding.endpoint(),
                        },
                        Some(meta),
                        "linux".into(),
                        false,
                    ))
                }
                Ok(os_res)
                    if !os_res.authenticated
                        && matches!(
                            linux_err.code.as_str(),
                            "hostIdentityUnavailable"
                                | "nativeAuthenticationRequired"
                                | "nativeReadFailed"
                                | "sshAuthFailed"
                                | "interactiveAuthRequired"
                                | "serverPasswordDisabled"
                                | "passphraseKeyLocked"
                                | "dnsResolutionFailed"
                                | "connectionRefused"
                                | "connectionTimedOut"
                                | "proxyJumpFailed"
                                | "kexNegotiationFailed"
                                | "hostKeyMissing"
                                | "hostKeyMismatch"
                                | "hostKeyRevoked"
                        ) =>
                {
                    let classified = classify_ssh_stderr(
                        &os_res.stderr,
                        os_res.exit_code,
                        auth_mode,
                        binding.proxy_jump.is_some(),
                        None,
                    );
                    Err(AppError::unavailable(classified.code, classified.detail))
                }
                _ => Err(linux_err),
            },
        };
    }

    let os_res = match run_os_probe().await? {
        r if r.authenticated && r.host_key.is_some() => r,
        r => {
            let classified = classify_ssh_stderr(
                &r.stderr,
                r.exit_code,
                auth_mode,
                binding.proxy_jump.is_some(),
                None,
            );
            return Err(AppError::unavailable(classified.code, classified.detail));
        }
    };
    let fam = os_res.os_family.clone();
    let meta = os_res.to_probed_metadata();
    if fam == "linux" {
        match run_linux_probe().await {
            Ok(id) => Ok((
                VerifiedTarget {
                    host_key: id.host_key,
                    machine_id: id.machine_id,
                    account: id.account,
                    endpoint: binding.endpoint(),
                },
                Some(meta),
                "linux".into(),
                true,
            )),
            Err(err) if err.code == "pythonUnavailable" => {
                let mid = format_minimal_linux_machine_id(os_res.machine_id.as_deref());
                Ok((
                    VerifiedTarget {
                        host_key: os_res.host_key.unwrap_or_default(),
                        machine_id: mid,
                        account: binding.account.clone(),
                        endpoint: binding.endpoint(),
                    },
                    Some(meta),
                    "linux".into(),
                    false,
                ))
            }
            Err(err) => Err(err),
        }
    } else {
        let mid = format_non_linux_machine_id(&fam, os_res.machine_id.as_deref());
        Ok((
            VerifiedTarget {
                host_key: os_res.host_key.unwrap_or_default(),
                machine_id: mid,
                account: binding.account.clone(),
                endpoint: binding.endpoint(),
            },
            Some(meta),
            fam,
            false,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_os_probe::SshOsProbeResult;

    fn sample_binding() -> SshAliasBinding {
        SshAliasBinding {
            alias: "node-1".into(),
            host: "10.0.0.10".into(),
            account: "ops".into(),
            port: 22,
            known_hosts: vec![],
            direct: None,
            proxy_jump: None,
            jump_hops: vec![],
            identity_override: None,
            user_override: None,
            host_key_alias: None,
        }
    }

    fn os_res(fam: &str, mid: Option<&str>) -> SshOsProbeResult {
        SshOsProbeResult {
            authenticated: true,
            os_family: fam.into(),
            os_distro: Some(fam.into()),
            distro_pretty: None,
            os_version: None,
            os_build: None,
            arch: Some("x86_64".into()),
            machine_id: mid.map(str::to_string),
            host_key: Some("SHA256:hk".into()),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    #[tokio::test]
    async fn m3_stored_linux_probe_error_propagates_unless_confirmed_non_linux() {
        let b = sample_binding();
        let err_lin = probe_target_for_os_with(
            &b,
            SshAuthMode::Auto,
            "linux",
            false,
            || async { Err(AppError::forbidden("clockSkew", "Clock skew")) },
            || async { Ok(os_res("linux", Some("spoofed-mid"))) },
        )
        .await
        .unwrap_err();
        assert_eq!(err_lin.code, "clockSkew");

        let err_unk = probe_target_for_os_with(
            &b,
            SshAuthMode::Auto,
            "linux",
            false,
            || async { Err(AppError::forbidden("clockSkew", "Clock skew")) },
            || async { Ok(os_res("unknown", None)) },
        )
        .await
        .unwrap_err();
        assert_eq!(err_unk.code, "clockSkew");

        let (vt, _, fam, py_ok) = probe_target_for_os_with(
            &b,
            SshAuthMode::Auto,
            "linux",
            false,
            || async { Err(AppError::unavailable("pythonMissing", "no python")) },
            || async { Ok(os_res("windows", Some("11112222-3333-4444-5555-666677778888"))) },
        )
        .await
        .unwrap();
        assert_eq!(fam, "windows");
        assert!(!py_ok);
        assert_eq!(vt.machine_id, "non-linux:windows:11112222-3333-4444-5555-666677778888");
    }

    #[tokio::test]
    async fn minimal_linux_without_python_binds_live_session_and_classifies_auth_errors() {
        let b = sample_binding();
        let (vt, _, fam, py_ok) = probe_target_for_os_with(
            &b,
            SshAuthMode::Auto,
            "unknown",
            true,
            || async { Err(AppError::unavailable("pythonUnavailable", "No python3")) },
            || async { Ok(os_res("linux", Some("0123456789abcdef0123456789abcdef"))) },
        )
        .await
        .unwrap();
        assert_eq!(fam, "linux");
        assert!(!py_ok);
        assert_eq!(vt.machine_id, "0123456789abcdef0123456789abcdef");

        let err = probe_target_for_os_with(
            &b,
            SshAuthMode::Auto,
            "unknown",
            true,
            || async { Err(AppError::unavailable("unused", "")) },
            || async {
                Ok(SshOsProbeResult {
                    authenticated: false,
                    os_family: "unknown".into(),
                    os_distro: None,
                    distro_pretty: None,
                    os_version: None,
                    os_build: None,
                    arch: None,
                    machine_id: None,
                    host_key: None,
                    stderr: "ops@10.0.0.10: Permission denied (publickey,password).\n".into(),
                    exit_code: 255,
                })
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "interactiveAuthRequired");
    }
}
