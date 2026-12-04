//! Composite `CollectorFence` capture, verification, and transactional fenced writers
//! governing async SSH collector, capability, metric, and check persistence (ADR-008).

use crate::error::{AppError, AppResult};
use crate::storage_v4::open_hardened_connection_v4;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectorFence {
    pub asset_id: String,
    pub identity_epoch: i64,
    pub transport_id: String,
    pub profile_generation: Option<i64>,
    pub bound_target_hash: String,
    pub session_revision: u64,
}

pub fn capture_ssh_collector_fence_on(
    conn: &Connection,
    server_id: &str,
    session_revision: u64,
) -> AppResult<CollectorFence> {
    conn.query_row(
        "SELECT a.id, a.identity_epoch, t.id, s.generation, t.bound_target_hash
         FROM asset_transports t
         JOIN managed_assets a ON a.id = t.asset_id
         JOIN servers s ON s.id = t.ssh_server_id
         WHERE t.ssh_server_id = ?1 AND t.transport_kind = 'ssh'",
        params![server_id],
        |r| {
            Ok(CollectorFence {
                asset_id: r.get(0)?,
                identity_epoch: r.get(1)?,
                transport_id: r.get(2)?,
                profile_generation: Some(r.get(3)?),
                bound_target_hash: r.get(4)?,
                session_revision,
            })
        },
    )
    .optional()?
    .ok_or_else(|| AppError::not_found("assetTransportNotFound", "SSH transport binding not found for server."))
}

pub fn capture_ssh_collector_fence(
    db_path: &Path,
    server_id: &str,
    session_revision: u64,
) -> AppResult<CollectorFence> {
    let conn = open_hardened_connection_v4(db_path)?;
    capture_ssh_collector_fence_on(&conn, server_id, session_revision)
}

type FenceRow = (String, i64, String, Option<i64>, Option<i64>, String);

pub fn verify_collector_fence_on(conn: &Connection, fence: &CollectorFence) -> AppResult<bool> {
    let row: Option<FenceRow> = conn
        .query_row(
            "SELECT a.id, a.identity_epoch, t.transport_kind, t.bound_generation, s.generation, t.bound_target_hash
             FROM asset_transports t
             JOIN managed_assets a ON a.id = t.asset_id
             LEFT JOIN servers s ON s.id = t.ssh_server_id
             WHERE t.id = ?1",
            params![&fence.transport_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((aid, epoch, kind, bound_gen, srv_gen, hash)) = row else {
        return Ok(false);
    };
    if aid != fence.asset_id || epoch != fence.identity_epoch || hash != fence.bound_target_hash {
        return Ok(false);
    }
    if kind == "ssh" {
        Ok(bound_gen == fence.profile_generation && srv_gen == fence.profile_generation)
    } else {
        Ok(bound_gen.is_none() && fence.profile_generation.is_none())
    }
}

pub fn verify_collector_fence(db_path: &Path, fence: &CollectorFence) -> AppResult<bool> {
    let conn = open_hardened_connection_v4(db_path)?;
    verify_collector_fence_on(&conn, fence)
}

/// The fence still holds and its SSH transport is still bound to `server_id`.
fn fence_holds_for_server_on(conn: &Connection, fence: &CollectorFence, server_id: &str) -> AppResult<bool> {
    let bound_sid: Option<String> = conn
        .query_row(
            "SELECT ssh_server_id FROM asset_transports WHERE id = ?1 AND transport_kind = 'ssh'",
            params![&fence.transport_id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(bound_sid.as_deref() == Some(server_id) && verify_collector_fence_on(conn, fence)?)
}

/// Records a guided-change operation in one write transaction. With a fence the record needs the
/// asset, transport and generation the change ran against, so a helper result is never stored for a
/// changed target. Without one it only needs the server row, so a stop reason can still be written
/// but a record removed with its server is never recreated.
#[allow(clippy::too_many_arguments)]
pub fn save_operation_fenced(
    db_path: &Path,
    fence: Option<&CollectorFence>,
    server_id: &str,
    operation_id: &str,
    plan_id: &str,
    status: &str,
    payload: &str,
) -> AppResult<bool> {
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = match fence {
        Some(f) => fence_holds_for_server_on(&tx, f, server_id)?,
        None => tx
            .query_row("SELECT 1 FROM servers WHERE id = ?1", params![server_id], |r| r.get::<_, i64>(0))
            .optional()?
            .is_some(),
    };
    if !current {
        if let Some(f) = fence {
            log_fence_discard("operation", server_id, &f.asset_id, f.identity_epoch, f.profile_generation, f.session_revision);
        }
        return Ok(false);
    }
    crate::storage::save_operation_on(&tx, operation_id, plan_id, server_id, status, payload)?;
    tx.commit()?;
    Ok(true)
}

pub fn log_fence_discard(
    site: &str,
    server_id: &str,
    asset_id: &str,
    identity_epoch: i64,
    profile_generation: Option<i64>,
    session_revision: u64,
) {
    eprintln!(
        "[CollectorFence] discarded stale write site={site} server_id={server_id} asset_id={asset_id} identity_epoch={identity_epoch} generation={profile_generation:?} session_rev={session_revision}"
    );
}

#[allow(clippy::too_many_arguments)]
pub fn record_metric_minute_fenced(
    db_path: &Path,
    fence: &CollectorFence,
    server_id: &str,
    boot_id: &str,
    bucket_at: &str,
    cpu: Option<f64>,
    memory: Option<f64>,
    disk: Option<f64>,
    uptime: Option<f64>,
) -> AppResult<bool> {
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !fence_holds_for_server_on(&tx, fence, server_id)? {
        log_fence_discard(
            "metrics_rollup",
            server_id,
            &fence.asset_id,
            fence.identity_epoch,
            fence.profile_generation,
            fence.session_revision,
        );
        return Ok(false);
    }
    let generation = fence.profile_generation.unwrap_or(1);
    tx.execute(
        "INSERT INTO metric_rollups
         (server_id, generation, boot_id, bucket_at, samples, cpu, cpu_samples, memory, memory_samples, disk, disk_samples, uptime, uptime_samples)
         VALUES (?1, ?2, ?3, ?4, 1, ?5, CASE WHEN ?5 IS NULL THEN 0 ELSE 1 END,
                 ?6, CASE WHEN ?6 IS NULL THEN 0 ELSE 1 END,
                 ?7, CASE WHEN ?7 IS NULL THEN 0 ELSE 1 END,
                 ?8, CASE WHEN ?8 IS NULL THEN 0 ELSE 1 END)
         ON CONFLICT(server_id, generation, boot_id, bucket_at) DO UPDATE SET
            samples = samples + 1,
            cpu = CASE WHEN excluded.cpu IS NULL THEN cpu WHEN cpu IS NULL THEN excluded.cpu ELSE ((cpu * cpu_samples) + excluded.cpu) / (cpu_samples + 1) END,
            cpu_samples = cpu_samples + CASE WHEN excluded.cpu IS NULL THEN 0 ELSE 1 END,
            memory = CASE WHEN excluded.memory IS NULL THEN memory WHEN memory IS NULL THEN excluded.memory ELSE ((memory * memory_samples) + excluded.memory) / (memory_samples + 1) END,
            memory_samples = memory_samples + CASE WHEN excluded.memory IS NULL THEN 0 ELSE 1 END,
            disk = CASE WHEN excluded.disk IS NULL THEN disk WHEN disk IS NULL THEN excluded.disk ELSE ((disk * disk_samples) + excluded.disk) / (disk_samples + 1) END,
            disk_samples = disk_samples + CASE WHEN excluded.disk IS NULL THEN 0 ELSE 1 END,
            uptime = COALESCE(excluded.uptime, uptime),
            uptime_samples = uptime_samples + CASE WHEN excluded.uptime IS NULL THEN 0 ELSE 1 END",
        params![server_id, generation, boot_id, bucket_at, cpu, memory, disk, uptime],
    )?;
    tx.commit()?;
    Ok(true)
}

pub fn update_transport_capabilities_fenced(
    db_path: &Path,
    fence: &CollectorFence,
    server_id: &str,
    capabilities_json: &str,
) -> AppResult<bool> {
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !verify_collector_fence_on(&tx, fence)? {
        log_fence_discard(
            "capabilities",
            server_id,
            &fence.asset_id,
            fence.identity_epoch,
            fence.profile_generation,
            fence.session_revision,
        );
        return Ok(false);
    }
    let now = Utc::now().to_rfc3339();
    tx.execute(
        "UPDATE asset_transports SET capabilities_json = ?1, capabilities_checked_at = ?2, updated_at = ?2 WHERE id = ?3",
        params![capabilities_json, &now, &fence.transport_id],
    )?;
    tx.commit()?;
    Ok(true)
}

pub fn save_checks_json_fenced(
    db_path: &Path,
    server_id: &str,
    expected_asset_id: &str,
    expected_epoch: i64,
    expected_generation: i64,
    expected_checks_revision: Option<i64>,
    payload: &str,
) -> AppResult<bool> {
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let live: Option<(String, i64, i64)> = tx
        .query_row(
            "SELECT a.id, a.identity_epoch, s.generation
             FROM asset_transports t
             JOIN managed_assets a ON a.id = t.asset_id
             JOIN servers s ON s.id = t.ssh_server_id
             WHERE t.ssh_server_id = ?1 AND t.transport_kind = 'ssh'",
            params![server_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((aid, epoch, gen)) = live else {
        log_fence_discard("checks", server_id, expected_asset_id, expected_epoch, Some(expected_generation), 0);
        return Ok(false);
    };
    if aid != expected_asset_id || epoch != expected_epoch || gen != expected_generation {
        log_fence_discard("checks", server_id, expected_asset_id, expected_epoch, Some(expected_generation), 0);
        return Ok(false);
    }
    if let Some(exp_rev) = expected_checks_revision {
        let cur_rev: Option<i64> = tx
            .query_row("SELECT payload FROM checks_config WHERE server_id = ?1", params![server_id], |r| r.get::<_, String>(0))
            .optional()?
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|v| v.get("revision").and_then(serde_json::Value::as_i64));
        if cur_rev.unwrap_or(0) != exp_rev {
            log_fence_discard("checks_revision", server_id, expected_asset_id, expected_epoch, Some(expected_generation), 0);
            return Ok(false);
        }
    }
    let now = Utc::now().to_rfc3339();
    tx.execute(
        "INSERT INTO checks_config (server_id, payload, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(server_id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at",
        params![server_id, payload, &now],
    )?;
    tx.commit()?;
    Ok(true)
}
