//! Read-only Unified Asset queries, duplicate suggestions, identity conflict detection,
//! and platform / loopback RDP launch guards (ADR-008).

use crate::asset_model::{
    derive_management_state, extract_endpoint_host, handle_dependent_rdp_on_server_delete,
    is_loopback_target_host, normalize_target_host, sanitize_legacy_display_name,
    AssetDuplicateSuggestion, AssetProfileDeleteMode, AssetTransport, DependentRdpStrategy,
    ManagedAsset,
};
use crate::error::{AppError, AppResult};
use crate::storage_v4::open_hardened_connection_v4;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use uuid::Uuid;

pub fn get_server_os_family(db_path: &Path, server_id: &str) -> AppResult<String> {
    let conn = open_hardened_connection_v4(db_path)?;
    Ok(conn
        .query_row(
            "SELECT a.os_family FROM asset_transports t JOIN managed_assets a ON a.id = t.asset_id
             WHERE t.ssh_server_id = ?1 AND t.transport_kind = 'ssh'",
            params![server_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "unknown".into()))
}

pub fn require_linux_server(db_path: &Path, server_id: &str, feature: &str) -> AppResult<()> {
    let conn = open_hardened_connection_v4(db_path)?;
    let exists: Option<i32> = conn
        .query_row("SELECT 1 FROM servers WHERE id = ?1", params![server_id], |r| r.get(0))
        .optional()?;
    if exists.is_none() {
        return Err(AppError::not_found("serverNotFound", "Server profile not found."));
    }
    let (fam, src): (String, String) = conn
        .query_row(
            "SELECT a.os_family, a.os_source FROM asset_transports t JOIN managed_assets a ON a.id = t.asset_id
             WHERE t.ssh_server_id = ?1 AND t.transport_kind = 'ssh'",
            params![server_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .unwrap_or_else(|| ("unknown".into(), "unverified".into()));
    if fam != "linux" || src == "conflicting" {
        return Err(AppError::forbidden(
            "unsupportedPlatform",
            format!("{feature} requires a non-conflicting Linux SSH asset (current asset OS: {fam}, source: {src})."),
        ));
    }
    Ok(())
}

/// Allows SFTP/SCP file operations on any non-conflicting SSH asset (Linux, minimal Python-less Linux,
/// Windows OpenSSH Server, macOS, or BSD/other), failing closed only when asset identity is conflicting.
pub fn require_ssh_transfer_server(db_path: &Path, server_id: &str, feature: &str) -> AppResult<String> {
    let conn = open_hardened_connection_v4(db_path)?;
    let exists: Option<i32> = conn
        .query_row("SELECT 1 FROM servers WHERE id = ?1", params![server_id], |r| r.get(0))
        .optional()?;
    if exists.is_none() {
        return Err(AppError::not_found("serverNotFound", "Server profile not found."));
    }
    let (fam, src): (String, String) = conn
        .query_row(
            "SELECT a.os_family, a.os_source FROM asset_transports t JOIN managed_assets a ON a.id = t.asset_id
             WHERE t.ssh_server_id = ?1 AND t.transport_kind = 'ssh'",
            params![server_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .unwrap_or_else(|| ("unknown".into(), "unverified".into()));
    if src == "conflicting" {
        return Err(AppError::conflict(
            "assetIdentityConflict",
            format!("{feature} is blocked while this asset has conflicting host or OS identities. Resolve it in Unified Assets first."),
        ));
    }
    Ok(fam)
}

/// Blocks launching a direct loopback RDP profile whose SSH bastion was detached until edited.
pub fn check_rdp_launch_allowed(db_path: &Path, rdp_profile_id: &str) -> AppResult<()> {
    let conn = open_hardened_connection_v4(db_path)?;
    check_rdp_launch_allowed_on(&conn, rdp_profile_id)
}

pub(crate) fn check_rdp_launch_allowed_on(conn: &Connection, rdp_profile_id: &str) -> AppResult<()> {
    let row: Option<(Option<String>, String)> = conn
        .query_row(
            "SELECT bastion_server_id, target_host FROM rdp_profiles WHERE id = ?1",
            params![rdp_profile_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((bastion, host)) = row else {
        return Err(AppError::not_found("rdpProfileNotFound", "RDP profile not found."));
    };
    if bastion.is_none() && is_loopback_target_host(&host) {
        return Err(AppError::conflict(
            "loopbackTargetRequiresEdit",
            "This RDP profile targets a loopback address (127.0.0.1 / ::1 / localhost) without an SSH bastion. Edit its target host or attach a bastion before launching.",
        ));
    }
    Ok(())
}

pub(crate) fn suggest_duplicate_assets_on(conn: &Connection) -> AppResult<Vec<AssetDuplicateSuggestion>> {
    let mut by_host: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut ssh_stmt = conn.prepare(
        "SELECT a.id, a.display_name, s.direct_host, s.target_endpoint
         FROM asset_transports t
         JOIN managed_assets a ON a.id = t.asset_id
         JOIN servers s ON s.id = t.ssh_server_id",
    )?;
    for row in ssh_stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?))
    })? {
        let (aid, name, dhost, ep) = row?;
        let host = dhost.or_else(|| ep.as_deref().and_then(extract_endpoint_host));
        if let Some(h) = host.filter(|s| !s.trim().is_empty()) {
            let norm = normalize_target_host(&h);
            if !is_loopback_target_host(&norm) {
                by_host.entry(norm).or_default().push((aid, name));
            }
        }
    }
    let mut rdp_stmt = conn.prepare(
        "SELECT a.id, a.display_name, r.target_host
         FROM asset_transports t
         JOIN managed_assets a ON a.id = t.asset_id
         JOIN rdp_profiles r ON r.id = t.rdp_profile_id",
    )?;
    for row in rdp_stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))? {
        let (aid, name, host) = row?;
        let norm = normalize_target_host(&host);
        if !is_loopback_target_host(&norm) {
            by_host.entry(norm).or_default().push((aid, name));
        }
    }
    let mut out = Vec::new();
    for (host, pairs) in by_host {
        let mut seen = HashSet::new();
        let mut ids = Vec::new();
        let mut names = Vec::new();
        for (aid, name) in pairs {
            if seen.insert(aid.clone()) {
                ids.push(aid);
                names.push(name);
            }
        }
        if ids.len() >= 2 {
            out.push(AssetDuplicateSuggestion { shared_host: host, asset_ids: ids, display_names: names });
        }
    }
    Ok(out)
}

pub(crate) fn has_internal_ssh_identity_conflict(conn: &Connection, asset: &ManagedAsset) -> AppResult<bool> {
    let mut ids: Vec<(String, String)> = Vec::new();
    for tr in &asset.transports {
        if let Some(ref sid) = tr.ssh_server_id {
            if let Some((Some(hk), Some(mid))) = conn
                .query_row(
                    "SELECT target_host_key, target_machine_id FROM servers WHERE id = ?1",
                    params![sid],
                    |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?)),
                )
                .optional()?
            {
                if ids.iter().any(|(ehk, emid)| ehk != &hk || emid != &mid) {
                    return Ok(true);
                }
                ids.push((hk, mid));
            }
        }
    }
    Ok(false)
}

pub(crate) fn detect_asset_identity_conflict(conn: &Connection, a: &ManagedAsset, b: &ManagedAsset) -> AppResult<bool> {
    if a.os_source == "conflicting" || b.os_source == "conflicting" {
        return Ok(true);
    }
    if a.os_family != "unknown" && b.os_family != "unknown" && a.os_family != b.os_family {
        return Ok(true);
    }
    let collect_ids = |asset: &ManagedAsset| -> AppResult<Vec<(String, String)>> {
        let mut out = Vec::new();
        for tr in &asset.transports {
            if let Some(ref sid) = tr.ssh_server_id {
                if let Some((hk, mid)) = conn
                    .query_row(
                        "SELECT target_host_key, target_machine_id FROM servers WHERE id = ?1",
                        params![sid],
                        |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?)),
                    )
                    .optional()?
                {
                    if let (Some(hk), Some(mid)) = (hk, mid) {
                        out.push((hk, mid));
                    }
                }
            }
        }
        Ok(out)
    };
    let a_ids = collect_ids(a)?;
    let b_ids = collect_ids(b)?;
    for (ahk, amid) in &a_ids {
        for (bhk, bmid) in &b_ids {
            if ahk != bhk || amid != bmid {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(crate) fn list_transports_for_asset_on(conn: &Connection, asset_id: &str) -> AppResult<Vec<AssetTransport>> {
    let mut stmt = conn.prepare(
        "SELECT t.id, t.asset_id, t.transport_kind, t.ssh_server_id, t.rdp_profile_id, t.is_primary,
                t.bound_generation, t.bound_target_hash, t.capabilities_json, t.capabilities_checked_at,
                t.created_at, t.updated_at,
                s.display_name, s.alias, s.direct_host, s.direct_port,
                r.name, r.target_host, r.target_port
         FROM asset_transports t
         LEFT JOIN servers s ON s.id = t.ssh_server_id
         LEFT JOIN rdp_profiles r ON r.id = t.rdp_profile_id
         WHERE t.asset_id = ?1
         ORDER BY t.transport_kind ASC, t.is_primary DESC, t.created_at ASC, t.id ASC",
    )?;
    let rows = stmt.query_map(params![asset_id], |r| {
        let caps_raw: String = r.get(8)?;
        let capabilities = serde_json::from_str(&caps_raw).unwrap_or_else(|_| Value::Object(Default::default()));
        let kind: String = r.get(2)?;
        let (profile_label, profile_endpoint) = if kind == "ssh" {
            let sname: Option<String> = r.get(12)?;
            let salias: Option<String> = r.get(13)?;
            let dhost: Option<String> = r.get(14)?;
            let dport: Option<i64> = r.get(15)?;
            let label = sname.or_else(|| salias.clone()).unwrap_or_else(|| "SSH".into());
            let endpoint = match (dhost, dport, salias) {
                (Some(h), Some(p), _) if !h.trim().is_empty() => Some(format!("{h}:{p}")),
                (Some(h), None, _) if !h.trim().is_empty() => Some(h),
                (_, _, Some(a)) if !a.trim().is_empty() => Some(a),
                _ => None,
            };
            (label, endpoint)
        } else {
            let rname: Option<String> = r.get(16)?;
            let rhost: Option<String> = r.get(17)?;
            let rport: Option<i64> = r.get(18)?;
            let label = rname.or_else(|| rhost.clone()).unwrap_or_else(|| "RDP".into());
            let endpoint = rhost.map(|h| format!("{h}:{}", rport.unwrap_or(3389)));
            (label, endpoint)
        };
        Ok(AssetTransport {
            id: r.get(0)?,
            asset_id: r.get(1)?,
            transport_kind: kind,
            ssh_server_id: r.get(3)?,
            rdp_profile_id: r.get(4)?,
            profile_label,
            profile_endpoint,
            is_primary: r.get::<_, i32>(5)? != 0,
            bound_generation: r.get(6)?,
            bound_target_hash: r.get(7)?,
            capabilities,
            capabilities_checked_at: r.get(9)?,
            created_at: r.get(10)?,
            updated_at: r.get(11)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub(crate) fn fetch_asset_on(conn: &Connection, asset_id: &str) -> AppResult<ManagedAsset> {
    let row = conn
        .query_row(
            "SELECT id, display_name, os_family, os_distro, os_version, os_build, arch,
                    os_source, os_verified_at, identity_epoch, notes, created_at, updated_at
             FROM managed_assets WHERE id = ?1",
            params![asset_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| AppError::not_found("assetNotFound", "Managed asset not found."))?;
    let transports = list_transports_for_asset_on(conn, &row.0)?;
    let state = derive_management_state(&row.2, &row.7, &transports);
    Ok(ManagedAsset {
        id: row.0,
        display_name: row.1,
        os_family: row.2,
        os_distro: row.3,
        os_version: row.4,
        os_build: row.5,
        arch: row.6,
        os_source: row.7,
        os_verified_at: row.8,
        identity_epoch: row.9,
        notes: row.10,
        management_state: state,
        management_state_label: state.label().into(),
        created_at: row.11,
        updated_at: row.12,
        transports,
    })
}

pub(crate) fn list_assets_on(conn: &Connection) -> AppResult<Vec<ManagedAsset>> {
    let mut stmt = conn.prepare("SELECT id FROM managed_assets ORDER BY display_name COLLATE NOCASE ASC, created_at ASC")?;
    let ids: Vec<String> = stmt.query_map([], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(fetch_asset_on(conn, &id)?);
    }
    Ok(out)
}

pub(crate) fn downgrade_source_after_ssh_departure(
    tx: &Connection,
    asset_id: &str,
    ssh_departed: bool,
    now: &str,
) -> AppResult<()> {
    if !ssh_departed {
        tx.execute(
            "UPDATE managed_assets SET identity_epoch = identity_epoch + 1, updated_at = ?1 WHERE id = ?2",
            params![now, asset_id],
        )?;
        return Ok(());
    }
    let remaining_ssh: i64 = tx.query_row(
        "SELECT COUNT(*) FROM asset_transports WHERE asset_id = ?1 AND transport_kind = 'ssh'",
        params![asset_id],
        |r| r.get(0),
    )?;
    let fallback_src = if remaining_ssh == 0 { "unverified" } else { "user_declared" };
    tx.execute(
        "UPDATE managed_assets
         SET os_source = CASE WHEN os_source = 'probe_verified' THEN ?1 ELSE os_source END,
             os_verified_at = CASE WHEN os_source = 'probe_verified' THEN NULL ELSE os_verified_at END,
             identity_epoch = identity_epoch + 1, updated_at = ?2
         WHERE id = ?3",
        params![fallback_src, now, asset_id],
    )?;
    Ok(())
}

pub(crate) fn delete_asset_on(
    tx: &Connection,
    asset_id: &str,
    mode: AssetProfileDeleteMode,
    dependent_rdp: DependentRdpStrategy,
    now: &str,
) -> AppResult<(Vec<String>, Vec<String>)> {
    let asset = fetch_asset_on(tx, asset_id)?;
    let mut torn_ssh = Vec::new();
    let mut torn_rdp = Vec::new();
    match mode {
        AssetProfileDeleteMode::DetachProfiles => {
            for tr in &asset.transports {
                let detached_id = Uuid::new_v4().to_string();
                let label = if let Some(ref sid) = tr.ssh_server_id {
                    torn_ssh.push(sid.clone());
                    tx.query_row("SELECT display_name FROM servers WHERE id = ?1", params![sid], |r| r.get::<_, String>(0))
                        .optional()?
                        .unwrap_or_else(|| asset.display_name.clone())
                } else if let Some(ref rid) = tr.rdp_profile_id {
                    tx.query_row("SELECT name FROM rdp_profiles WHERE id = ?1", params![rid], |r| r.get::<_, String>(0))
                        .optional()?
                        .unwrap_or_else(|| asset.display_name.clone())
                } else {
                    asset.display_name.clone()
                };
                let clean = sanitize_legacy_display_name(&label, "Detached Asset");
                tx.execute(
                    "INSERT INTO managed_assets
                     (id, display_name, os_family, os_source, os_verified_at, identity_epoch, notes, created_at, updated_at)
                     VALUES (?1, ?2, 'unknown', 'unverified', NULL, 1, NULL, ?3, ?3)",
                    params![&detached_id, &clean, now],
                )?;
                tx.execute(
                    "UPDATE asset_transports
                     SET asset_id = ?1, is_primary = 1, capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?2
                     WHERE id = ?3",
                    params![&detached_id, now, &tr.id],
                )?;
            }
            tx.execute("DELETE FROM managed_assets WHERE id = ?1", params![asset_id])?;
        }
        AssetProfileDeleteMode::DeleteProfiles => {
            // Pass 1: Delete this asset's own RDP profiles first so self-contained
            // bastion + RDP assets do not spuriously trigger `bastionHasDependentRdp`.
            for tr in &asset.transports {
                if let Some(ref rid) = tr.rdp_profile_id {
                    tx.execute("DELETE FROM rdp_profiles WHERE id = ?1", params![rid])?;
                    crate::rdp_credman::clear_rdp_loopback_on(tx, rid)?;
                    torn_rdp.push(rid.clone());
                }
            }
            // Pass 2: Handle external dependent RDP profiles and delete SSH profiles.
            for tr in &asset.transports {
                if let Some(ref sid) = tr.ssh_server_id {
                    let dep_ids = handle_dependent_rdp_on_server_delete(tx, sid, dependent_rdp, now)?;
                    torn_rdp.extend(dep_ids);
                    tx.execute("DELETE FROM metric_rollups WHERE server_id = ?1", params![sid])?;
                    tx.execute("DELETE FROM checks_config WHERE server_id = ?1", params![sid])?;
                    tx.execute("DELETE FROM operations WHERE server_id = ?1", params![sid])?;
                    tx.execute("DELETE FROM server_tags WHERE server_id = ?1", params![sid])?;
                    tx.execute("DELETE FROM tunnel_presets WHERE server_id = ?1", params![sid])?;
                    tx.execute("DELETE FROM servers WHERE id = ?1", params![sid])?;
                    crate::ssh_auth::remove_server_ux_prefs_on(tx, sid)?;
                    torn_ssh.push(sid.clone());
                }
            }
            tx.execute("DELETE FROM managed_assets WHERE id = ?1", params![asset_id])?;
        }
    }
    Ok((torn_ssh, torn_rdp))
}

pub use crate::server_atomic::edit_server_atomic;
