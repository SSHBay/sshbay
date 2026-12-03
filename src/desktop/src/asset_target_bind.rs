//! Fenced SSH target binding and probed OS metadata persistence (ADR-008).

use crate::asset_model::{
    validate_arch, validate_optional_os_text, validate_os_family, ProbedOsMetadata,
};
use crate::asset_sync::{create_asset_for_new_ssh_on, sync_ssh_transport_after_change_on};
use crate::error::{AppError, AppResult};
use crate::storage_schema::{map_server_row, ServerProfile, VerifiedTarget};
use crate::storage_v3::SERVER_SELECT_COLUMNS;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};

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
