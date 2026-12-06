//! Private SSHBay host-key trust store (`%LOCALAPPDATA%\SSHBay\pinned_known_hosts`),
//! authoritative pinning override on rotation, `@revoked` lease enforcement, provenance tracking
//! (`independent` vs `tofu`), and `ADR-008`-fenced host-key rotation (`ADR-009` / `Decision 2A`).

use crate::asset_model::sync_ssh_transport_after_change_on;
use crate::error::{AppError, AppResult};
use crate::ssh::{resolve_profile_with_identity, SshAliasBinding};
use crate::ssh_discovery::DirectSshConfig;
use crate::ssh_hostkey::{
    collect_revoked_fingerprints, collect_revoked_lines, known_host_line_fingerprint,
    write_known_hosts_lease, PinnedKnownHostsLease,
};
use crate::ssh_hostkey_probe::resolve_probe_binding;
pub use crate::ssh_hostkey_probe::{
    parse_single_known_host_key, probe_candidate_host_key, validate_known_host_line_for_binding,
    HostKeyProbeResult,
};
use crate::ssh_proxyjump::find_known_host_lines_for_target;
pub use crate::ssh_trust_store_io::{append_line_atomic, META_HOST_KEY_TRUST};
use crate::ssh_trust_store_io::{
    export_line_to_user_known_hosts, read_trust_meta_entry, record_trust_meta_on,
    replace_endpoint_in_store, replace_endpoint_in_user_known_hosts, restore_private_snapshot,
    snapshot_file_bytes, trust_lookup_key,
};
use crate::storage_schema::{map_server_row, ServerProfile};
use crate::storage_v3::{open_hardened_connection, SERVER_SELECT_COLUMNS};
use chrono::Utc;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub fn pinned_known_hosts_path(data_dir: &Path) -> PathBuf {
    data_dir.join("pinned_known_hosts")
}

pub fn all_known_hosts_for_binding(data_dir: &Path, binding: &SshAliasBinding) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(binding.known_hosts.len() + 1);
    paths.push(pinned_known_hosts_path(data_dir));
    for p in &binding.known_hosts {
        if !paths.contains(p) {
            paths.push(p.clone());
        }
    }
    paths
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointTrustState {
    pub status: String,
    pub lines: Vec<String>,
    pub fingerprints: Vec<String>,
    pub ca_trusted: bool,
    pub verification_method: Option<String>,
    pub verified_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinHostKeyInput {
    pub server_id: Option<String>,
    pub alias: Option<String>,
    pub direct: Option<DirectSshConfig>,
    pub expected_fingerprint: String,
    pub known_host_line: String,
    pub verification_method: String,
    #[serde(default)]
    pub also_export_to_openssh: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PinHostKeyResult {
    pub pinned: bool,
    pub fingerprint: String,
    pub verification_method: String,
    pub exported_to_openssh: bool,
    pub lookup_key: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RotateHostKeyInput {
    pub server_id: String,
    pub generation: i64,
    pub expected_fingerprint: String,
    pub known_host_line: String,
    pub verification_method: String,
    #[serde(default)]
    pub update_openssh_known_hosts: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotateHostKeyResult {
    pub rotated: bool,
    pub server_id: String,
    pub new_generation: i64,
    pub fingerprint: String,
    pub verification_method: String,
    pub updated_openssh_known_hosts: bool,
}

fn validate_verification_method(raw: &str) -> AppResult<&'static str> {
    match raw.trim() {
        "independent" => Ok("independent"),
        "tofu" => Ok("tofu"),
        _ => Err(AppError::bad_request(
            "invalidVerificationMethod",
            "Verification method must be 'independent' or 'tofu'.",
        )),
    }
}

/// Resolves trust lines for a target: `@revoked` across ALL known_hosts files always wins
/// fail-closed, and if SSHBay's private `pinned_known_hosts` contains an entry for the target,
/// it is authoritative over `~/.ssh/known_hosts` so rotated-out keys are never re-trusted.
pub fn inspect_endpoint_trust(
    data_dir: &Path,
    db_path: Option<&Path>,
    binding: &SshAliasBinding,
) -> AppResult<EndpointTrustState> {
    let all_paths = all_known_hosts_for_binding(data_dir, binding);
    let revoked_fps = collect_revoked_fingerprints(&all_paths);
    let (eff_host, eff_port, allow_bare) = binding.effective_host_key_target();
    let private_store = pinned_known_hosts_path(data_dir);

    let private_lines = match find_known_host_lines_for_target(&[private_store], eff_host, eff_port, allow_bare) {
        Ok((lines, _)) => lines,
        Err(e) if e.code == "hostKeyRevoked" => {
            return Ok(revoked_state());
        }
        Err(e) => return Err(e),
    };

    let lines = if !private_lines.is_empty() {
        for line in &private_lines {
            if let Some(fp) = known_host_line_fingerprint(line) {
                if revoked_fps.contains(&fp) {
                    return Ok(revoked_state());
                }
            }
        }
        private_lines
    } else {
        match find_known_host_lines_for_target(&binding.known_hosts, eff_host, eff_port, allow_bare) {
            Ok((user_lines, _)) => {
                for line in &user_lines {
                    if let Some(fp) = known_host_line_fingerprint(line) {
                        if revoked_fps.contains(&fp) {
                            return Ok(revoked_state());
                        }
                    }
                }
                user_lines
            }
            Err(e) if e.code == "hostKeyRevoked" => return Ok(revoked_state()),
            Err(e) => return Err(e),
        }
    };

    let mut fps = Vec::new();
    let mut ca_trusted = false;
    for line in &lines {
        if line
            .split_whitespace()
            .next()
            .is_some_and(|t| t.eq_ignore_ascii_case("@cert-authority"))
        {
            ca_trusted = true;
            continue;
        }
        if let Some(fp) = known_host_line_fingerprint(line) {
            if !fps.contains(&fp) {
                fps.push(fp);
            }
        }
    }
    let key = trust_lookup_key(eff_host, eff_port, allow_bare);
    let (verification_method, verified_at) = db_path
        .and_then(|p| read_trust_meta_entry(p, &key).ok().flatten())
        .unwrap_or((None, None));
    let status = if !fps.is_empty() || ca_trusted { "pinned" } else { "missing" };
    Ok(EndpointTrustState {
        status: status.into(),
        lines,
        fingerprints: fps,
        ca_trusted,
        verification_method,
        verified_at,
    })
}

fn revoked_state() -> EndpointTrustState {
    EndpointTrustState {
        status: "revoked".into(),
        lines: vec![],
        fingerprints: vec![],
        ca_trusted: false,
        verification_method: None,
        verified_at: None,
    }
}

pub fn acquire_known_endpoint_lease(
    data_dir: &Path,
    binding: &SshAliasBinding,
) -> AppResult<(PinnedKnownHostsLease, Vec<String>, bool)> {
    let trust = inspect_endpoint_trust(data_dir, None, binding)?;
    if trust.status == "revoked" {
        return Err(AppError::forbidden(
            "hostKeyRevoked",
            "This server's SSH host key is marked @revoked in known_hosts.",
        ));
    }
    if trust.lines.is_empty() {
        return Err(AppError::forbidden(
            "hostKeyMissing",
            "This server's SSH host key is not pinned yet. Verify and pin the fingerprint before connecting.",
        ));
    }
    let mut all_lines = trust.lines;
    let mut seen: HashSet<String> = all_lines.iter().cloned().collect();
    let mut all_kh_paths = all_known_hosts_for_binding(data_dir, binding);
    let private_store = pinned_known_hosts_path(data_dir);
    for hop in &binding.jump_hops {
        let mut hop_paths = vec![private_store.clone()];
        for p in &hop.known_hosts {
            if !hop_paths.contains(p) {
                hop_paths.push(p.clone());
            }
            if !all_kh_paths.contains(p) {
                all_kh_paths.push(p.clone());
            }
        }
        let (h_host, h_port, h_bare) = hop.effective_host_key_target();
        let hop_revoked = collect_revoked_fingerprints(&hop_paths);
        let private_hop = find_known_host_lines_for_target(std::slice::from_ref(&private_store), h_host, h_port, h_bare)?;
        let hop_lines = if !private_hop.0.is_empty() {
            for l in &private_hop.0 {
                if known_host_line_fingerprint(l).is_some_and(|fp| hop_revoked.contains(&fp)) {
                    return Err(AppError::forbidden(
                        "hostKeyRevoked",
                        format!("ProxyJump hop '{}' host key is marked @revoked in known_hosts.", hop.spec),
                    ));
                }
            }
            private_hop.0
        } else {
            find_known_host_lines_for_target(&hop.known_hosts, h_host, h_port, h_bare)?.0
        };
        if hop_lines.is_empty() {
            return Err(AppError::forbidden(
                "hostKeyMissing",
                format!("ProxyJump hop '{}' is not pinned in known_hosts yet.", hop.spec),
            ));
        }
        for line in hop_lines {
            if seen.insert(line.clone()) {
                all_lines.push(line);
            }
        }
    }
    // Always include every @revoked line across all known_hosts files so OpenSSH enforces
    // revocation even when @cert-authority trusts the signing CA (`C-2`).
    for rev_line in collect_revoked_lines(&all_kh_paths) {
        if seen.insert(rev_line.clone()) {
            all_lines.push(rev_line);
        }
    }
    let lease = write_known_hosts_lease(data_dir, &all_lines)?;
    Ok((lease, trust.fingerprints, trust.ca_trusted))
}

pub async fn pin_ssh_host_key(
    data_dir: &Path,
    db_path: &Path,
    input: PinHostKeyInput,
) -> AppResult<PinHostKeyResult> {
    let method = validate_verification_method(&input.verification_method)?;
    let binding = resolve_probe_binding(
        db_path,
        input.server_id.as_deref(),
        input.alias.as_deref(),
        input.direct.clone(),
    )
    .await?;
    let (canonical_line, key_type, fp) =
        validate_known_host_line_for_binding(&input.known_host_line, &input.expected_fingerprint, &binding)?;
    let all_paths = all_known_hosts_for_binding(data_dir, &binding);
    if collect_revoked_fingerprints(&all_paths).contains(&fp) {
        return Err(AppError::forbidden("hostKeyRevoked", "Cannot pin a host key marked @revoked in known_hosts."));
    }
    let existing = inspect_endpoint_trust(data_dir, Some(db_path), &binding)?;
    if existing.status == "revoked" {
        return Err(AppError::forbidden("hostKeyRevoked", "Target host key is marked @revoked in known_hosts."));
    }
    if !existing.fingerprints.is_empty() && !existing.fingerprints.iter().any(|e| e == &fp) {
        return Err(AppError::conflict(
            "hostKeyMismatch",
            "A different host key is already pinned for this target. Use Host Key Rotation after out-of-band verification.",
        ));
    }

    let (eff_host, eff_port, allow_bare) = binding.effective_host_key_target();
    let lookup_key = trust_lookup_key(eff_host, eff_port, allow_bare);
    let now = Utc::now().to_rfc3339();
    let store_path = pinned_known_hosts_path(data_dir);
    let prev_store = snapshot_file_bytes(&store_path)?;

    let mut conn = open_hardened_connection(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    record_trust_meta_on(&tx, &lookup_key, &fp, &key_type, method, None, &now)?;
    append_line_atomic(&store_path, &canonical_line)?;
    let exported = if input.also_export_to_openssh {
        match export_line_to_user_known_hosts(&canonical_line) {
            Ok(v) => v,
            Err(err) => {
                restore_private_snapshot(&store_path, prev_store.as_deref());
                return Err(err);
            }
        }
    } else {
        false
    };
    if let Err(err) = tx.commit() {
        restore_private_snapshot(&store_path, prev_store.as_deref());
        return Err(err.into());
    }

    Ok(PinHostKeyResult {
        pinned: true,
        fingerprint: fp,
        verification_method: method.into(),
        exported_to_openssh: exported,
        lookup_key,
    })
}

pub async fn rotate_ssh_host_key(
    data_dir: &Path,
    db_path: &Path,
    input: RotateHostKeyInput,
) -> AppResult<(RotateHostKeyResult, Vec<String>)> {
    let method = validate_verification_method(&input.verification_method)?;
    let store = crate::storage::Store::open(db_path)?;
    let profile = store.get_server(&input.server_id)?;
    if profile.generation != input.generation {
        return Err(AppError::conflict("staleGeneration", "The server profile has changed. Reload and try again."));
    }
    let binding = resolve_profile_with_identity(&profile, db_path).await?;
    let (canonical_line, key_type, new_fp) =
        validate_known_host_line_for_binding(&input.known_host_line, &input.expected_fingerprint, &binding)?;
    let all_paths = all_known_hosts_for_binding(data_dir, &binding);
    if collect_revoked_fingerprints(&all_paths).contains(&new_fp) {
        return Err(AppError::forbidden("hostKeyRevoked", "Cannot rotate to a host key marked @revoked."));
    }

    let (eff_host, eff_port, allow_bare) = binding.effective_host_key_target();
    let lookup_key = trust_lookup_key(eff_host, eff_port, allow_bare);
    let now = Utc::now().to_rfc3339();
    let store_path = pinned_known_hosts_path(data_dir);

    // DB-first BEGIN IMMEDIATE + generation check + ADR-008 permission reset BEFORE disk writes (`C-3`, `H-5`).
    let mut conn = open_hardened_connection(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let select_sql = format!("SELECT {SERVER_SELECT_COLUMNS} FROM servers WHERE id = ?1");
    let current: ServerProfile = tx
        .query_row(&select_sql, params![&input.server_id], map_server_row)
        .optional()?
        .ok_or_else(|| AppError::not_found("serverNotFound", "Server profile not found."))?;
    if current.generation != input.generation {
        return Err(AppError::conflict("staleGeneration", "The server profile changed concurrently."));
    }
    let prev_fp = current.target.as_ref().map(|t| t.host_key.clone());
    tx.execute(
        "UPDATE servers
         SET generation = generation + 1,
             policy_revision = policy_revision + 1,
             access_guided = 0,
             access_shell = 0,
             target_host_key = NULL, target_machine_id = NULL, target_account = NULL, target_endpoint = NULL,
             updated_at = ?1
         WHERE id = ?2 AND generation = ?3",
        params![&now, &input.server_id, input.generation],
    )?;
    let updated: ServerProfile = tx
        .query_row(&select_sql, params![&input.server_id], map_server_row)
        .optional()?
        .ok_or_else(|| AppError::not_found("serverNotFound", "Server profile not found."))?;
    let affected_rdp = sync_ssh_transport_after_change_on(&tx, &updated, true, &now)?;
    record_trust_meta_on(&tx, &lookup_key, &new_fp, &key_type, method, prev_fp.as_deref(), &now)?;

    let prev_store = snapshot_file_bytes(&store_path)?;
    replace_endpoint_in_store(&store_path, eff_host, eff_port, allow_bare, &canonical_line)?;
    let updated_openssh = if input.update_openssh_known_hosts {
        match replace_endpoint_in_user_known_hosts(eff_host, eff_port, allow_bare, &canonical_line) {
            Ok(v) => v,
            Err(err) => {
                restore_private_snapshot(&store_path, prev_store.as_deref());
                return Err(err);
            }
        }
    } else {
        false
    };
    if let Err(err) = tx.commit() {
        restore_private_snapshot(&store_path, prev_store.as_deref());
        return Err(err.into());
    }

    Ok((
        RotateHostKeyResult {
            rotated: true,
            server_id: updated.id,
            new_generation: updated.generation,
            fingerprint: new_fp,
            verification_method: method.into(),
            updated_openssh_known_hosts: updated_openssh,
        },
        affected_rdp,
    ))
}
