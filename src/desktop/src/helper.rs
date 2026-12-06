//! Ubuntu production helper inspection & dashboard-driven installer.
//! Streams the LF-normalized helper ZIP over SSH stdin when `sudo -n` is allowed,
//! or returns a single-quoted PowerShell setup command when interactive sudo is required.

use crate::actions::{is_valid_unit, ActionManager, MAX_SERVICES};
use crate::collectors::probe_host;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, resolve_binding, run_ssh};
use crate::storage::Store;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

pub const HELPER_MODULES: &[&str] = &[
    "main",
    "contract",
    "journal",
    "linux_host",
    "apt_backend",
    "ubuntu_policy",
    "ubuntu_backend",
    "service",
    "production_policy",
    "production_host",
    "production_apt",
    "sshd_kex",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductionHelperStatus {
    pub installed: bool,
    pub allowed_services: Vec<String>,
    pub candidate_services: Vec<String>,
    pub apt_refresh: bool,
    pub package_update: bool,
    pub max_packages_per_operation: usize,
    pub policy_hash: Option<String>,
    pub distro_id: Option<String>,
    pub distro_pretty: Option<String>,
    pub ubuntu_supported: bool,
    pub setup_command: Option<String>,
    #[serde(default)]
    pub setup_command_pwsh: Option<String>,
    #[serde(default)]
    pub uninstall_command: Option<String>,
    #[serde(default)]
    pub local_bundle_sha256: Option<String>,
    #[serde(default)]
    pub remote_bundle_sha256: Option<String>,
    #[serde(default)]
    pub drift_state: String,
    #[serde(default)]
    pub prefer_program_files_openssh: bool,
    #[serde(default)]
    pub sshd_pq_kex_drop_in: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductionHelperInstallResult {
    pub installed: bool,
    pub requires_interactive_sudo: bool,
    pub command: Option<String>,
    pub allowed_services: Vec<String>,
    pub detail: String,
}

pub fn find_project_root() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent().map(Path::to_path_buf);
        for _ in 0..6 {
            if let Some(dir) = cur {
                candidates.push(dir.clone());
                candidates.push(dir.join("resources"));
                cur = dir.parent().map(Path::to_path_buf);
            }
        }
    }
    #[cfg(debug_assertions)]
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."));
    for root in candidates {
        if root.join("scripts/Install-UbuntuProductionActions.ps1").is_file()
            && root.join("scripts/Install-UbuntuProductionActions.sh").is_file()
            && root.join("src/remote/actions/production_host.py").is_file()
        {
            return Some(root.canonicalize().unwrap_or(root));
        }
    }
    None
}

pub fn ps_single_quote(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('\'');
    for ch in value.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            escaped.push(ch);
            escaped.push(ch);
        } else {
            escaped.push(ch);
        }
    }
    escaped.push('\'');
    escaped
}

pub fn build_powershell_command(project_root: &Path, alias: &str, services: &[String]) -> String {
    let script = project_root
        .join("scripts")
        .join("Install-UbuntuProductionActions.ps1");
    let script_str = script.to_string_lossy();
    let script_clean = script_str.strip_prefix(r"\\?\").unwrap_or(&script_str);
    let mut cmd = format!(
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -File {} -Alias {}",
        ps_single_quote(script_clean),
        ps_single_quote(alias),
    );
    if !services.is_empty() {
        cmd.push_str(&format!(" -AllowedServices {}", ps_single_quote(&services.join(","))));
    }
    cmd.push_str(" -Apply");
    cmd
}

pub fn build_powershell_command_for_profile(
    project_root: &Path,
    profile: &crate::storage::ServerProfile,
    services: &[String],
) -> String {
    let opts = crate::helper_ops::HelperCommandOptions {
        shell: crate::helper_ops::HelperShellKind::Powershell,
        mode: crate::helper_ops::HelperCommandMode::Apply,
        identity_file_override: profile.direct.as_ref().and_then(|d| d.identity_file.clone()),
        ..Default::default()
    };
    crate::helper_ops::build_helper_command(project_root, profile, services, &opts)
}

pub fn validate_services(requested: &[String]) -> AppResult<Vec<String>> {
    if requested.len() > MAX_SERVICES {
        return Err(AppError::bad_request(
            "invalidAllowedServices",
            "Select up to 64 allowlisted non-protected systemd services.",
        ));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(requested.len());
    for raw in requested {
        let unit = raw.trim();
        if !is_valid_unit(unit) || !seen.insert(unit.to_string()) {
            return Err(AppError::bad_request(
                "invalidAllowedServices",
                "Selection contains an invalid, duplicate, or protected system unit.",
            ));
        }
        out.push(unit.to_string());
    }
    Ok(out)
}

pub fn build_bundle_archive(project_root: &Path) -> AppResult<Vec<u8>> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for name in HELPER_MODULES {
            let src = project_root
                .join("src/remote/actions")
                .join(format!("{name}.py"));
            let text = std::fs::read_to_string(&src)?.replace("\r\n", "\n");
            zip.start_file(format!("{name}.py"), opts)
                .map_err(|e| AppError::internal(format!("ZIP error: {e}")))?;
            zip.write_all(text.as_bytes())?;
        }
        let sh = project_root.join("scripts/Install-UbuntuProductionActions.sh");
        let sh_text = std::fs::read_to_string(&sh)?.replace("\r\n", "\n");
        zip.start_file("Install-UbuntuProductionActions.sh", opts)
            .map_err(|e| AppError::internal(format!("ZIP error: {e}")))?;
        zip.write_all(sh_text.as_bytes())?;
        zip.finish()
            .map_err(|e| AppError::internal(format!("ZIP finish error: {e}")))?;
    }
    Ok(buf.into_inner())
}

pub async fn get_helper_status(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    actions: &ActionManager,
    server_id: &str,
    refresh: bool,
) -> AppResult<ProductionHelperStatus> {
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Production action helper")?;
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is disabled for this server."));
    }
    let snap = observations.snapshot(profile.clone());
    if snap.connection.state != "connected" {
        return Err(AppError::unavailable("serverNotConnected", "Connect this server first."));
    }
    let caps = actions.read_capabilities(server_id, refresh, true).await;
    let (distro_id, distro_pretty) = probe_distro(data_dir, observations, server_id).await;
    let ubuntu_supported = distro_id.as_deref() == Some("ubuntu");

    // Fix #4: include running, failed, and exited non-protected systemd units so crashed units can be recovered.
    let mut candidates: Vec<String> = snap
        .workloads
        .map(|w| {
            w.items
                .into_iter()
                .filter(|item| {
                    item.kind == "systemd"
                        && item.owner == "Systemd"
                        && matches!(item.runtime.as_str(), "running" | "failed" | "exited" | "stopped")
                        && is_valid_unit(&item.id)
                })
                .map(|item| item.id)
                .collect()
        })
        .unwrap_or_default();
    candidates.sort();
    candidates.dedup();

    let hint_services: Vec<String> = if let Some(ref c) = caps {
        c.allowed_services.clone()
    } else if !candidates.is_empty() {
        candidates.iter().take(2).cloned().collect()
    } else {
        vec![]
    };
    let prefer_pf = crate::helper_ops::read_prefer_program_files_openssh(store.db_path());
    let id_override = crate::helper_ops::resolve_profile_identity_file(store.db_path(), &profile);
    let project_root = find_project_root();
    let mk_cmd = |shell, mode, svcs: &[String]| {
        project_root.as_deref().map(|r| {
            crate::helper_ops::build_helper_command(
                r, &profile, svcs,
                &crate::helper_ops::HelperCommandOptions {
                    shell, mode, prefer_program_files_openssh: prefer_pf,
                    identity_file_override: id_override.clone(), allow_sshd_pq_kex: None,
                },
            )
        })
    };
    let setup_command = mk_cmd(crate::helper_ops::HelperShellKind::Powershell, crate::helper_ops::HelperCommandMode::Apply, &hint_services);
    let setup_command_pwsh = mk_cmd(crate::helper_ops::HelperShellKind::Pwsh, crate::helper_ops::HelperCommandMode::Apply, &hint_services);
    let uninstall_command = mk_cmd(crate::helper_ops::HelperShellKind::Powershell, crate::helper_ops::HelperCommandMode::Uninstall, &[]);
    let local_bundle_sha256 = project_root.as_deref().and_then(|r| crate::helper_ops::compute_local_bundle_sha256(r).ok());
    let remote_bundle_sha256 = if caps.is_some() {
        crate::helper_ops::probe_remote_helper_sha256(data_dir, observations, server_id).await
    } else { None };
    let drift_state = crate::helper_ops::classify_helper_drift(
        caps.is_some(), local_bundle_sha256.as_deref(), remote_bundle_sha256.as_deref(),
    );
    let installed = caps.is_some();
    let (allowed_services, apt_refresh, package_update, max_packages_per_operation, policy_hash, sshd_pq_kex_drop_in) = match caps {
        Some(c) => (c.allowed_services, c.apt_refresh, c.package_update, c.max_packages_per_operation, Some(c.policy_hash), c.sshd_pq_kex_drop_in),
        None => (vec![], false, false, 20, None, false),
    };
    Ok(ProductionHelperStatus {
        installed, allowed_services, candidate_services: candidates, apt_refresh, package_update,
        max_packages_per_operation, policy_hash, distro_id, distro_pretty, ubuntu_supported,
        setup_command, setup_command_pwsh, uninstall_command, local_bundle_sha256,
        remote_bundle_sha256, drift_state, prefer_program_files_openssh: prefer_pf, sshd_pq_kex_drop_in,
    })
}

async fn probe_distro(
    data_dir: &Path,
    observations: &ObservationManager,
    server_id: &str,
) -> (Option<String>, Option<String>) {
    let Ok((binding, target)) = crate::commander_types::verified_fresh_binding(observations, server_id).await else {
        return (None, None);
    };
    let Ok(lease) = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key) else {
        return (None, None);
    };
    let cmd = "printf 'ID=%s\\nPRETTY=%s\\n' \"$(grep '^ID=' /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\"')\" \"$(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '\"')\"";
    let Ok(out) = run_ssh(&binding, Some(&lease.path), cmd, None, Duration::from_secs(6), 8192).await else {
        return (None, None);
    };
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return (None, None);
    }
    crate::ssh_diagnostics::parse_os_release_kv(&out.stdout)
}

pub struct HelperInstallParams<'a> {
    pub server_id: &'a str,
    pub generation: i64,
    pub requested_services: &'a [String],
    pub allow_sshd_pq_kex: Option<bool>,
}

pub async fn try_install_helper(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    actions: &ActionManager,
    params: HelperInstallParams<'_>,
) -> AppResult<ProductionHelperInstallResult> {
    let HelperInstallParams {
        server_id,
        generation,
        requested_services,
        allow_sshd_pq_kex,
    } = params;
    let services = validate_services(requested_services)?;
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Production action helper install")?;
    if profile.generation != generation {
        return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
    }
    if !profile.access.guided_actions {
        return Err(AppError::forbidden("guidedAccessDenied", "Enable Guided actions before installing the helper."));
    }
    let (binding, target, _) = observations.verified_binding(server_id)?;
    let project_root = find_project_root().ok_or_else(|| {
        AppError::unavailable(
            "helperSourcesUnavailable",
            "Local production helper sources could not be located.",
        )
    })?;
    let fallback_cmd = crate::helper_ops::build_helper_command(
        &project_root,
        &profile,
        &services,
        &crate::helper_ops::HelperCommandOptions {
            shell: crate::helper_ops::HelperShellKind::Powershell,
            mode: crate::helper_ops::HelperCommandMode::Apply,
            prefer_program_files_openssh: crate::helper_ops::read_prefer_program_files_openssh(store.db_path()),
            identity_file_override: crate::helper_ops::resolve_profile_identity_file(store.db_path(), &profile),
            allow_sshd_pq_kex,
        },
    );

    let fresh_binding = resolve_binding(&binding).await?;
    if fresh_binding.account != target.account || fresh_binding.endpoint() != target.endpoint {
        return Err(AppError::conflict("configurationDrift", "OpenSSH alias configuration changed."));
    }
    let lease = acquire_pinned_known_hosts(data_dir, &fresh_binding, &target.host_key)?;
    let identity = probe_host(&fresh_binding, Some(&lease.path)).await?;
    if identity.machine_id != target.machine_id
        || identity.account != target.account
        || identity.host_key != target.host_key
    {
        return Err(AppError::conflict("remoteIdentityMismatch", "Remote machine identity mismatch."));
    }

    // Verify pinned host fingerprint BEFORE checking sudo -n exit code.
    let sudo_check = run_ssh(
        &fresh_binding,
        Some(&lease.path),
        "/usr/bin/sudo -n true",
        None,
        Duration::from_secs(15),
        16 * 1024,
    )
    .await?;
    match sudo_check.host_key.as_deref() {
        None => return Err(AppError::unavailable("nativeReadFailed", "Could not verify SSH host key.")),
        Some(fp) if fp != target.host_key => {
            return Err(AppError::conflict("remoteIdentityChanged", "SSH host key changed."))
        }
        _ => {}
    }
    if sudo_check.exit_code != 0 {
        return Ok(ProductionHelperInstallResult {
            installed: false,
            requires_interactive_sudo: true,
            command: Some(fallback_cmd),
            allowed_services: services,
            detail: "This server requires an interactive sudo password. Run the command below in a local Windows PowerShell window (OpenSSH prompts for your password safely), then click Refresh helper status.".into(),
        });
    }

    let archive = build_bundle_archive(&project_root)?;
    let mut rnd = [0u8; 16];
    rand::rng().fill_bytes(&mut rnd);
    let remote_stage = format!("/tmp/sshbay-prod-stage-{}", hex::encode(rnd));
    let services_csv = services.join(",");
    let sshd_pq_arg = match allow_sshd_pq_kex {
        Some(true) => "true",
        Some(false) => "false",
        None => "",
    };
    let remote_cmd = format!(
        "umask 077 && mkdir '{remote_stage}' && /usr/bin/python3 -I -c \"import io,sys,zipfile; zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())).extractall('{remote_stage}')\" && /usr/bin/sudo -n /bin/sh '{remote_stage}/Install-UbuntuProductionActions.sh' '{}' '{remote_stage}' '{services_csv}' '' '{sshd_pq_arg}'; rc=$?; rm -rf '{remote_stage}'; exit $rc",
        target.account
    );
    let install = run_ssh(
        &fresh_binding,
        Some(&lease.path),
        &remote_cmd,
        Some(&archive),
        Duration::from_secs(40),
        64 * 1024,
    )
    .await?;
    match install.host_key.as_deref() {
        None => return Err(AppError::unavailable("nativeReadFailed", "Could not verify SSH host key.")),
        Some(fp) if fp != target.host_key => {
            return Err(AppError::conflict("remoteIdentityChanged", "SSH host key changed."))
        }
        _ => {}
    }
    if install.exit_code != 0 || !install.stdout.contains("PRODUCTION_HELPER_INSTALLED") {
        return Ok(ProductionHelperInstallResult {
            installed: false,
            requires_interactive_sudo: true,
            command: Some(fallback_cmd),
            allowed_services: services,
            detail: "Automatic helper installation did not complete. Run the setup command below in a local Windows PowerShell window to inspect output.".into(),
        });
    }

    actions.invalidate_server(server_id);
    Ok(ProductionHelperInstallResult {
        installed: true,
        requires_interactive_sudo: false,
        command: None,
        allowed_services: services,
        detail: "Production action helper installed and verified on this server.".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powershell_quoting_and_bundle_archive_work() {
        let cmd = build_powershell_command(
            Path::new(r"C:\O'Brien\SSHBay"),
            "prod-web-01",
            &["docker.service".into(), "cron.service".into()],
        );
        assert!(cmd.starts_with("powershell.exe -NoProfile -ExecutionPolicy Bypass -File "));
        assert!(cmd.contains("'C:\\O''Brien\\SSHBay\\scripts\\Install-UbuntuProductionActions.ps1'"));
        assert!(cmd.contains("-Alias 'prod-web-01'"));
        assert!(cmd.contains("-AllowedServices 'docker.service,cron.service' -Apply"));
        assert!(validate_services(&[]).unwrap().is_empty());

        let root = find_project_root().expect("project root should be found");
        let zip_bytes = build_bundle_archive(&root).unwrap();
        let archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).unwrap();
        assert_eq!(archive.len(), 13);
    }
}
