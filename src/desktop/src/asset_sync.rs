//! Transactional SSH/RDP transport synchronization, primary-sibling promotion,
//! bastion-safe delete handling, identity invalidation, and fenced target binding (ADR-008).

use crate::asset_model::{
    compute_rdp_target_hash_on, compute_ssh_target_hash_on, is_loopback_target_host,
    sanitize_legacy_display_name, validate_arch, validate_optional_os_text, validate_os_family,
    DependentRdpStrategy, ProbedOsMetadata,
};
use crate::error::{AppError, AppResult};
use crate::storage_schema::{map_server_row, ServerProfile, VerifiedTarget};
use crate::storage_v3::SERVER_SELECT_COLUMNS;
use chrono::Utc;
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
        } else if !is_loopback_target_host(target_host) || bastion_server_id.is_some() {
            conn.execute(
                "UPDATE asset_transports SET capabilities_json = '{}', updated_at = ?1
                 WHERE id = ?2 AND capabilities_json LIKE '%bastionDetachedLoopbackBlocked%'",
                params![now, &tid],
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
                let new_hash = compute_rdp_target_hash_on(conn, &host, u16::try_from(port).unwrap_or(3389), None)?;
                let caps = if is_loopback_target_host(&host) {
                    r#"{"bastionDetachedLoopbackBlocked":true}"#
                } else {
                    "{}"
                };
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
                         SET bound_target_hash = ?1, capabilities_json = ?2, capabilities_checked_at = NULL, updated_at = ?3
                         WHERE id = ?4",
                        params![&new_hash, caps, now, &tid],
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

pub fn apply_probed_os_to_asset_on(
    conn: &Connection,
    asset_id: &str,
    probed: &ProbedOsMetadata,
    now: &str,
) -> AppResult<()> {
    let fam = validate_os_family(&probed.os_family).unwrap_or_else(|_| "unknown".into());
    let distro = validate_optional_os_text(probed.os_distro.as_deref(), 80).ok().flatten();
    let ver = validate_optional_os_text(probed.os_version.as_deref(), 64).ok().flatten();
    let build = validate_optional_os_text(probed.os_build.as_deref(), 64).ok().flatten();
    let arch = validate_arch(probed.arch.as_deref()).ok().flatten();
    if fam == "unknown" {
        conn.execute("UPDATE managed_assets SET updated_at = ?1 WHERE id = ?2", params![now, asset_id])?;
    } else {
        let cur_fam: Option<String> = conn
            .query_row("SELECT os_family FROM managed_assets WHERE id = ?1", params![asset_id], |r| r.get(0))
            .optional()?;
        if cur_fam.as_deref() == Some(fam.as_str()) {
            conn.execute(
                "UPDATE managed_assets
                 SET os_family = ?1, os_distro = COALESCE(?2, os_distro), os_version = COALESCE(?3, os_version),
                     os_build = COALESCE(?4, os_build), arch = COALESCE(?5, arch),
                     os_source = 'probe_verified', os_verified_at = ?6, updated_at = ?6
                 WHERE id = ?7",
                params![&fam, &distro, &ver, &build, &arch, now, asset_id],
            )?;
        } else {
            conn.execute(
                "UPDATE managed_assets
                 SET os_family = ?1, os_distro = ?2, os_version = ?3, os_build = ?4, arch = ?5,
                     os_source = 'probe_verified', os_verified_at = ?6, updated_at = ?6
                 WHERE id = ?7",
                params![&fam, &distro, &ver, &build, &arch, now, asset_id],
            )?;
        }
    }
    Ok(())
}

pub type BindTargetFullResult = (ServerProfile, bool, bool, Vec<String>, crate::collector_fence::CollectorFence);

/// CollectorFence Site 1 transactional implementation (full composite fence).
pub fn bind_or_check_target_with_fence_on(
    tx: &Connection,
    id: &str,
    expected_fence: Option<&crate::collector_fence::CollectorFence>,
    expected_generation: Option<i64>,
    expected_hash: Option<&str>,
    target: &VerifiedTarget,
    probed_os: Option<&ProbedOsMetadata>,
) -> AppResult<BindTargetFullResult> {
    let select_sql = format!("SELECT {SERVER_SELECT_COLUMNS} FROM servers WHERE id = ?1");
    let current = tx
        .query_row(&select_sql, params![id], map_server_row)
        .optional()?
        .ok_or_else(|| AppError::not_found("serverNotFound", "Server profile not found."))?;
    type BindingRow = (String, i64, String, Option<i64>, String, String);
    let binding: Option<BindingRow> = tx
        .query_row(
            "SELECT a.id, a.identity_epoch, t.id, t.bound_generation, t.bound_target_hash, a.os_family
             FROM asset_transports t JOIN managed_assets a ON a.id = t.asset_id
             WHERE t.ssh_server_id = ?1 AND t.transport_kind = 'ssh'",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    if let Some(ef) = expected_fence {
        let valid = binding.as_ref().is_some_and(|b| {
            b.0 == ef.asset_id
                && b.1 == ef.identity_epoch
                && b.2 == ef.transport_id
                && b.3 == ef.profile_generation
                && Some(current.generation) == ef.profile_generation
                && b.4 == ef.bound_target_hash
        });
        if !valid {
            crate::collector_fence::log_fence_discard(
                "connect", id, &ef.asset_id, ef.identity_epoch, ef.profile_generation, ef.session_revision,
            );
            return Err(AppError::conflict("staleCollectorFence", "Server asset binding changed while connecting."));
        }
    } else if expected_generation.is_some() || expected_hash.is_some() {
        let Some(ref b) = binding else {
            crate::collector_fence::log_fence_discard("connect", id, "", 0, expected_generation, 0);
            return Err(AppError::conflict("staleCollectorFence", "Server asset binding disappeared while connecting."));
        };
        if let Some(eg) = expected_generation {
            if current.generation != eg || b.3 != Some(eg) {
                crate::collector_fence::log_fence_discard("connect", id, &b.0, b.1, Some(eg), 0);
                return Err(AppError::conflict("staleCollectorFence", "Server profile changed while connecting."));
            }
        }
        if let Some(eh) = expected_hash {
            if b.4 != eh {
                crate::collector_fence::log_fence_discard("connect", id, &b.0, b.1, b.3, 0);
                return Err(AppError::conflict("staleCollectorFence", "Server target routing changed while connecting."));
            }
        }
    }
    let now = Utc::now().to_rfc3339();
    let asset_id = match binding.as_ref() {
        Some(b) => b.0.clone(),
        None => create_asset_for_new_ssh_on(tx, &current, &now)?,
    };
    let cur_os_family = binding.as_ref().map(|b| b.5.as_str()).unwrap_or("unknown");
    let clone_collision = if !target.machine_id.is_empty() && !target.machine_id.starts_with("non-linux:") {
        tx.query_row(
            "SELECT 1 FROM asset_transports t JOIN servers s ON s.id = t.ssh_server_id
             WHERE t.asset_id != ?1 AND s.target_machine_id = ?2 LIMIT 1",
            params![&asset_id, &target.machine_id],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false)
    } else {
        false
    };
    let os_contradiction = probed_os.is_some_and(|p| cur_os_family != "unknown" && p.os_family != "unknown" && p.os_family != cur_os_family);
    let identity_changed = current.target.as_ref().is_some_and(|e| e != target) || os_contradiction;
    let session_rev = expected_fence.map(|f| f.session_revision).unwrap_or(0);
    if identity_changed {
        tx.execute(
            "UPDATE servers SET generation=generation+1, policy_revision=policy_revision+1,
             access_guided=0, access_shell=0,
             target_host_key=?1, target_machine_id=?2, target_account=?3, target_endpoint=?4,
             updated_at=?5 WHERE id=?6 AND generation=?7",
            params![&target.host_key, &target.machine_id, &target.account, &target.endpoint, &now, id, current.generation],
        )?;
        let updated = tx.query_row(&select_sql, params![id], map_server_row)?;
        let affected_rdp = sync_ssh_transport_after_change_on(tx, &updated, true, &now)?;
        if os_contradiction {
            tx.execute(
                "UPDATE managed_assets
                 SET os_source = 'conflicting', os_verified_at = NULL,
                     os_distro = NULL, os_version = NULL, os_build = NULL, arch = NULL, updated_at = ?1
                 WHERE id = ?2",
                params![&now, &asset_id],
            )?;
        }
        let post_fence = crate::collector_fence::capture_ssh_collector_fence_on(tx, id, session_rev)?;
        return Ok((updated, true, clone_collision, affected_rdp, post_fence));
    }
    if current.target.is_none() {
        tx.execute(
            "UPDATE servers SET target_host_key=?1, target_machine_id=?2, target_account=?3, target_endpoint=?4,
             updated_at=?5 WHERE id=?6 AND target_host_key IS NULL",
            params![&target.host_key, &target.machine_id, &target.account, &target.endpoint, &now, id],
        )?;
    }
    if let Some(p) = probed_os {
        apply_probed_os_to_asset_on(tx, &asset_id, p, &now)?;
    }
    let updated = tx.query_row(&select_sql, params![id], map_server_row)?;
    let post_fence = crate::collector_fence::capture_ssh_collector_fence_on(tx, id, session_rev)?;
    Ok((updated, false, clone_collision, Vec::new(), post_fence))
}

pub fn bind_or_check_target_fenced_on(
    tx: &Connection,
    id: &str,
    expected_generation: Option<i64>,
    expected_hash: Option<&str>,
    target: &VerifiedTarget,
    probed_os: Option<&ProbedOsMetadata>,
) -> AppResult<(ServerProfile, bool, bool)> {
    let (updated, changed, clone_collision, _, _) =
        bind_or_check_target_with_fence_on(tx, id, None, expected_generation, expected_hash, target, probed_os)?;
    Ok((updated, changed, clone_collision))
}
