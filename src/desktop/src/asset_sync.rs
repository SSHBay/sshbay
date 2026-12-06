//! Transactional SSH/RDP transport synchronization, primary-sibling promotion,
//! bastion-safe delete handling, identity invalidation, and fenced target binding (ADR-008).

use crate::asset_model::{
    compute_rdp_target_hash_on, compute_ssh_target_hash_on, sanitize_legacy_display_name,
    DependentRdpStrategy,
};
pub use crate::asset_target_bind::{
    apply_probed_os_to_asset_on, bind_or_check_target_fenced_on,
    bind_or_check_target_with_fence_on, BindTargetFullResult,
};
use crate::error::{AppError, AppResult};
use crate::storage_schema::{map_server_row, ServerProfile};
use crate::storage_v3::SERVER_SELECT_COLUMNS;
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

/// Promotes `ORDER BY created_at ASC, id ASC LIMIT 1` to `is_primary = 1` when no primary exists.
pub fn ensure_primary_transport_on(
    conn: &Connection,
    asset_id: &str,
    kind: &str,
    now: &str,
) -> AppResult<bool> {
    let has_primary: Option<i32> = conn
        .query_row(
            "SELECT 1 FROM asset_transports WHERE asset_id = ?1 AND transport_kind = ?2 AND is_primary = 1 LIMIT 1",
            params![asset_id, kind],
            |r| r.get(0),
        )
        .optional()?;
    if has_primary.is_some() {
        return Ok(false);
    }
    let next_id: Option<String> = conn
        .query_row(
            "SELECT id FROM asset_transports WHERE asset_id = ?1 AND transport_kind = ?2 ORDER BY created_at ASC, id ASC LIMIT 1",
            params![asset_id, kind],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(tid) = next_id {
        conn.execute(
            "UPDATE asset_transports SET is_primary = 1, updated_at = ?1 WHERE id = ?2",
            params![now, &tid],
        )?;
        return Ok(true);
    }
    Ok(false)
}

pub fn create_asset_for_new_ssh_on(conn: &Connection, srv: &ServerProfile, now: &str) -> AppResult<String> {
    let asset_id = Uuid::new_v4().to_string();
    let tid = Uuid::new_v4().to_string();
    let name = sanitize_legacy_display_name(&srv.display_name, &srv.alias);
    let hash = compute_ssh_target_hash_on(conn, srv)?;
    conn.execute(
        "INSERT INTO managed_assets
         (id, display_name, os_family, os_source, os_verified_at, identity_epoch, notes, created_at, updated_at)
         VALUES (?1, ?2, 'unknown', 'unverified', NULL, 1, ?3, ?4, ?4)",
        params![&asset_id, &name, &srv.notes, now],
    )?;
    conn.execute(
        "INSERT INTO asset_transports
         (id, asset_id, transport_kind, ssh_server_id, rdp_profile_id, is_primary,
          bound_generation, bound_target_hash, capabilities_json, created_at, updated_at)
         VALUES (?1, ?2, 'ssh', ?3, NULL, 1, ?4, ?5, '{}', ?6, ?6)",
        params![&tid, &asset_id, &srv.id, srv.generation.max(1), &hash, now],
    )?;
    Ok(asset_id)
}

/// Synchronizes SSH `asset_transports` row on target/identity/generation change and cascades to
/// bastion-dependent RDP transports (recomputing `bound_target_hash` and bumping `identity_epoch`).
pub fn sync_ssh_transport_after_change_on(
    conn: &Connection,
    srv: &ServerProfile,
    bump_identity_epoch: bool,
    now: &str,
) -> AppResult<Vec<String>> {
    let hash = compute_ssh_target_hash_on(conn, srv)?;
    let existing: Option<(String, String)> = conn
        .query_row(
            "SELECT id, asset_id FROM asset_transports WHERE ssh_server_id = ?1 AND transport_kind = 'ssh'",
            params![&srv.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((tid, aid)) = existing {
        if bump_identity_epoch {
            conn.execute(
                "UPDATE asset_transports
                 SET bound_generation = ?1, bound_target_hash = ?2, capabilities_json = '{}',
                     capabilities_checked_at = NULL, updated_at = ?3
                 WHERE id = ?4",
                params![srv.generation.max(1), &hash, now, &tid],
            )?;
            conn.execute(
                "UPDATE managed_assets
                 SET identity_epoch = identity_epoch + 1,
                     os_source = CASE WHEN os_source = 'probe_verified' THEN 'unverified' ELSE os_source END,
                     os_verified_at = CASE WHEN os_source = 'probe_verified' THEN NULL ELSE os_verified_at END,
                     updated_at = ?1
                 WHERE id = ?2",
                params![now, &aid],
            )?;
        } else {
            conn.execute(
                "UPDATE asset_transports SET bound_generation = ?1, bound_target_hash = ?2, updated_at = ?3 WHERE id = ?4",
                params![srv.generation.max(1), &hash, now, &tid],
            )?;
        }
    } else {
        create_asset_for_new_ssh_on(conn, srv, now)?;
    }

    let mut affected_rdp = Vec::new();
    if bump_identity_epoch {
        let mut stmt = conn.prepare(
            "SELECT r.id, r.target_host, r.target_port, t.id, t.asset_id
             FROM rdp_profiles r
             JOIN asset_transports t ON t.rdp_profile_id = r.id
             WHERE r.bastion_server_id = ?1",
        )?;
        let rows: Vec<(String, String, i64, String, String)> = stmt
            .query_map(params![&srv.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for (rdp_id, host, port, rdp_tid, rdp_aid) in rows {
            let rdp_hash = compute_rdp_target_hash_on(conn, &host, u16::try_from(port).unwrap_or(3389), Some(&srv.id))?;
            conn.execute(
                "UPDATE asset_transports
                 SET bound_target_hash = ?1, capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?2
                 WHERE id = ?3",
                params![&rdp_hash, now, &rdp_tid],
            )?;
            conn.execute(
                "UPDATE managed_assets SET identity_epoch = identity_epoch + 1, updated_at = ?1 WHERE id = ?2",
                params![now, &rdp_aid],
            )?;
            affected_rdp.push(rdp_id);
        }
    }
    Ok(affected_rdp)
}

#[allow(clippy::too_many_arguments)]
pub fn sync_rdp_transport_on(
    conn: &Connection,
    rdp_id: &str,
    name: &str,
    target_host: &str,
    target_port: u16,
    bastion_server_id: Option<&str>,
    notes: Option<&str>,
    now: &str,
) -> AppResult<bool> {
    let new_hash = compute_rdp_target_hash_on(conn, target_host, target_port, bastion_server_id)?;
    let existing: Option<(String, String, String)> = conn
        .query_row(
            "SELECT id, asset_id, bound_target_hash FROM asset_transports WHERE rdp_profile_id = ?1 AND transport_kind = 'rdp'",
            params![rdp_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    if let Some((tid, aid, old_hash)) = existing {
        let changed = old_hash != new_hash;
        if changed {
            conn.execute(
                "UPDATE asset_transports
                 SET bound_target_hash = ?1, capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?2
                 WHERE id = ?3",
                params![&new_hash, now, &tid],
            )?;
            conn.execute(
                "UPDATE managed_assets SET identity_epoch = identity_epoch + 1, updated_at = ?1 WHERE id = ?2",
                params![now, &aid],
            )?;
        }
        return Ok(changed);
    }
    let asset_id = Uuid::new_v4().to_string();
    let tid = Uuid::new_v4().to_string();
    let clean_name = sanitize_legacy_display_name(name, target_host);
    conn.execute(
        "INSERT INTO managed_assets
         (id, display_name, os_family, os_source, os_verified_at, identity_epoch, notes, created_at, updated_at)
         VALUES (?1, ?2, 'unknown', 'unverified', NULL, 1, ?3, ?4, ?4)",
        params![&asset_id, &clean_name, notes, now],
    )?;
    conn.execute(
        "INSERT INTO asset_transports
         (id, asset_id, transport_kind, ssh_server_id, rdp_profile_id, is_primary,
          bound_generation, bound_target_hash, capabilities_json, created_at, updated_at)
         VALUES (?1, ?2, 'rdp', NULL, ?3, 1, NULL, ?4, '{}', ?5, ?5)",
        params![&tid, &asset_id, rdp_id, &new_hash, now],
    )?;
    Ok(false)
}

pub fn handle_dependent_rdp_on_server_delete(
    conn: &Connection,
    server_id: &str,
    strategy: DependentRdpStrategy,
    now: &str,
) -> AppResult<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, target_host, target_port FROM rdp_profiles WHERE bastion_server_id = ?1",
    )?;
    let deps: Vec<(String, String, String, i64)> = stmt
        .query_map(params![server_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    if deps.is_empty() {
        return Ok(Vec::new());
    }
    match strategy {
        DependentRdpStrategy::BlockIfDependent => {
            let names: Vec<String> = deps.iter().map(|d| d.1.clone()).take(5).collect();
            Err(AppError::conflict(
                "bastionHasDependentRdp",
                format!(
                    "This SSH server is configured as a bastion for {} RDP profile(s) ({}). Choose whether to detach or delete those RDP profiles first.",
                    deps.len(),
                    names.join(", ")
                ),
            ))
        }
        DependentRdpStrategy::DetachBastion => {
            let mut ids = Vec::with_capacity(deps.len());
            for (rdp_id, _, host, port) in deps {
                conn.execute(
                    "UPDATE rdp_profiles SET bastion_server_id = NULL, local_port = 0, updated_at = ?1 WHERE id = ?2",
                    params![now, &rdp_id],
                )?;
                crate::rdp_credman::clear_rdp_loopback_on(conn, &rdp_id)?;
                // A loopback target left without its bastion stays blocked by the launch guard.
                let new_hash = compute_rdp_target_hash_on(conn, &host, u16::try_from(port).unwrap_or(3389), None)?;
                if let Some((tid, aid)) = conn
                    .query_row(
                        "SELECT id, asset_id FROM asset_transports WHERE rdp_profile_id = ?1",
                        params![&rdp_id],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                    )
                    .optional()?
                {
                    conn.execute(
                        "UPDATE asset_transports
                         SET bound_target_hash = ?1, capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?2
                         WHERE id = ?3",
                        params![&new_hash, now, &tid],
                    )?;
                    conn.execute(
                        "UPDATE managed_assets SET identity_epoch = identity_epoch + 1, updated_at = ?1 WHERE id = ?2",
                        params![now, &aid],
                    )?;
                }
                ids.push(rdp_id);
            }
            Ok(ids)
        }
        DependentRdpStrategy::DeleteDependentRdp => {
            let mut ids = Vec::with_capacity(deps.len());
            let mut touched_assets = Vec::new();
            for (rdp_id, _, _, _) in deps {
                if let Some(aid) = conn
                    .query_row("SELECT asset_id FROM asset_transports WHERE rdp_profile_id = ?1", params![&rdp_id], |r| r.get::<_, String>(0))
                    .optional()?
                {
                    touched_assets.push(aid);
                }
                conn.execute("DELETE FROM rdp_profiles WHERE id = ?1", params![&rdp_id])?;
                crate::rdp_credman::clear_rdp_loopback_on(conn, &rdp_id)?;
                ids.push(rdp_id);
            }
            for aid in touched_assets {
                let _ = ensure_primary_transport_on(conn, &aid, "rdp", now)?;
            }
            Ok(ids)
        }
    }
}

pub fn invalidate_servers_for_identity_on(
    conn: &Connection,
    identity_id: &str,
    clear_fk: bool,
    now: &str,
) -> AppResult<(Vec<String>, Vec<String>)> {
    let mut stmt = conn.prepare("SELECT id FROM servers WHERE identity_profile_id = ?1")?;
    let server_ids: Vec<String> = stmt.query_map(params![identity_id], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    let mut rdp_stmt = conn.prepare("SELECT id FROM rdp_profiles WHERE identity_profile_id = ?1")?;
    let mut affected_rdp: Vec<String> = rdp_stmt.query_map(params![identity_id], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
    drop(rdp_stmt);

    if clear_fk {
        conn.execute("UPDATE rdp_profiles SET identity_profile_id = NULL, updated_at = ?1 WHERE identity_profile_id = ?2", params![now, identity_id])?;
    }
    let select_sql = format!("SELECT {SERVER_SELECT_COLUMNS} FROM servers WHERE id = ?1");
    for sid in &server_ids {
        let sql = if clear_fk {
            "UPDATE servers SET identity_profile_id = NULL, generation = generation + 1, policy_revision = policy_revision + 1,
             access_guided = 0, access_shell = 0,
             target_host_key = NULL, target_machine_id = NULL, target_account = NULL, target_endpoint = NULL,
             updated_at = ?1 WHERE id = ?2"
        } else {
            "UPDATE servers SET generation = generation + 1, policy_revision = policy_revision + 1,
             access_guided = 0, access_shell = 0,
             target_host_key = NULL, target_machine_id = NULL, target_account = NULL, target_endpoint = NULL,
             updated_at = ?1 WHERE id = ?2"
        };
        conn.execute(sql, params![now, sid])?;
        if let Some(updated) = conn.query_row(&select_sql, params![sid], map_server_row).optional()? {
            affected_rdp.extend(sync_ssh_transport_after_change_on(conn, &updated, true, now)?);
        }
    }
    Ok((server_ids, affected_rdp))
}

/// Rewrites each `bound_target_hash` that no longer matches its profile. Every profile change
/// rewrites the hash in the same transaction, so a hash that differs at rest was computed with an
/// older canonical form (for example a loose IPv4 or IPv4-mapped host). The target did not change,
/// so the identity epoch and the probed capabilities stay as they are.
pub fn refresh_stale_target_hashes_on(conn: &Connection, now: &str) -> AppResult<usize> {
    let mut stmt = conn.prepare(
        "SELECT t.id, t.bound_target_hash, t.ssh_server_id, r.target_host, r.target_port, r.bastion_server_id
         FROM asset_transports t LEFT JOIN rdp_profiles r ON r.id = t.rdp_profile_id",
    )?;
    type TransportRow = (String, String, Option<String>, Option<String>, Option<i64>, Option<String>);
    let rows: Vec<TransportRow> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    let select_sql = format!("SELECT {SERVER_SELECT_COLUMNS} FROM servers WHERE id = ?1");
    let mut rewritten = 0;
    for (tid, stored, ssh_id, rdp_host, rdp_port, bastion) in rows {
        let current = match (ssh_id, rdp_host) {
            (Some(sid), _) => match conn.query_row(&select_sql, params![sid], map_server_row).optional()? {
                Some(srv) => compute_ssh_target_hash_on(conn, &srv)?,
                None => continue,
            },
            (None, Some(host)) => {
                let port = rdp_port.and_then(|p| u16::try_from(p).ok()).unwrap_or(3389);
                compute_rdp_target_hash_on(conn, &host, port, bastion.as_deref())?
            }
            (None, None) => continue,
        };
        if current != stored {
            conn.execute(
                "UPDATE asset_transports SET bound_target_hash = ?1, updated_at = ?2 WHERE id = ?3",
                params![&current, now, &tid],
            )?;
            rewritten += 1;
        }
    }
    Ok(rewritten)
}
