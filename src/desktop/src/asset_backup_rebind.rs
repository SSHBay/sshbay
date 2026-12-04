//! Backup v2 asset import helpers: matching backup transports to local profiles, choosing the
//! target asset, and re-binding transports without stealing them from curated assets.

use crate::asset_model::ensure_primary_transport_on;
use crate::error::AppResult;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Whether `server_id` has a verified SSH identity that differs from a verified identity on `asset_id`.
pub(crate) fn ssh_identity_conflicts_with_asset_on(conn: &Connection, server_id: &str, asset_id: &str) -> AppResult<bool> {
    let incoming: Option<(Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT target_host_key, target_machine_id FROM servers WHERE id = ?1",
            params![server_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((Some(host_key), Some(machine_id))) = incoming else { return Ok(false) };
    Ok(conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM asset_transports t JOIN servers s ON s.id = t.ssh_server_id
            WHERE t.asset_id = ?1 AND t.transport_kind = 'ssh' AND s.id != ?2
              AND s.target_host_key IS NOT NULL AND s.target_machine_id IS NOT NULL
              AND (s.target_host_key != ?3 OR s.target_machine_id != ?4))",
        params![asset_id, server_id, &host_key, &machine_id],
        |r| r.get(0),
    )?)
}

/// Marks an imported group whose SSH transports report different verified identities as
/// `conflicting`: no verified status, no OS details, and no cached capabilities.
pub(crate) fn mark_import_conflicting_on(conn: &Connection, asset_id: &str, now: &str) -> AppResult<()> {
    conn.execute(
        "UPDATE managed_assets
         SET os_source = 'conflicting', os_verified_at = NULL, os_distro = NULL, os_version = NULL,
             os_build = NULL, arch = NULL, updated_at = ?1
         WHERE id = ?2",
        params![now, asset_id],
    )?;
    conn.execute(
        "UPDATE asset_transports SET capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?1 WHERE asset_id = ?2",
        params![now, asset_id],
    )?;
    Ok(())
}

pub(crate) fn is_fresh_single_placeholder_on(conn: &Connection, asset_id: &str) -> AppResult<bool> {
    let siblings: i64 = conn.query_row(
        "SELECT COUNT(*) FROM asset_transports WHERE asset_id = ?1",
        params![asset_id],
        |r| r.get(0),
    )?;
    if siblings > 1 {
        return Ok(false);
    }
    Ok(conn
        .query_row(
            "SELECT os_family = 'unknown' AND os_source = 'unverified'
                    AND os_distro IS NULL AND os_version IS NULL AND os_build IS NULL
                    AND arch IS NULL AND notes IS NULL
             FROM managed_assets WHERE id = ?1",
            params![asset_id],
            |r| r.get::<_, i32>(0).map(|v| v != 0),
        )
        .optional()?
        .unwrap_or(false))
}

pub(crate) fn collect_matched_transports(
    field: Option<&Value>,
    key_name: &str,
    lookup: &HashMap<String, String>,
) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let Some(arr) = field.and_then(Value::as_array) else { return out };
    let mut seen = HashSet::new();
    for item in arr.iter().take(64) {
        let Some(k) = item.get(key_name).and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()) else {
            continue;
        };
        let want_primary = item.get("isPrimary").and_then(Value::as_bool).unwrap_or(false);
        if let Some(pid) = lookup.get(&k) {
            if seen.insert(pid.clone()) {
                out.push((pid.clone(), want_primary));
            }
        }
    }
    out
}

pub(crate) enum TargetAssetResolution {
    CreateNew,
    ReuseExisting(String),
    SkipExisting,
}

pub(crate) fn resolve_target_asset(
    conn: &Connection,
    display_name: &str,
    matched_ssh: &[(String, bool)],
    matched_rdp: &[(String, bool)],
    update_existing: bool,
) -> AppResult<TargetAssetResolution> {
    let mut existing_grouped = Vec::new();
    let mut existing_single = Vec::new();
    let check_owner = |kind: &str, pid: &str, grouped: &mut Vec<String>, single: &mut Vec<String>| -> AppResult<()> {
        let sql = if kind == "ssh" {
            "SELECT asset_id FROM asset_transports WHERE ssh_server_id = ?1"
        } else {
            "SELECT asset_id FROM asset_transports WHERE rdp_profile_id = ?1"
        };
        if let Some(aid) = conn.query_row(sql, params![pid], |r| r.get::<_, String>(0)).optional()? {
            let cnt: i64 = conn.query_row("SELECT COUNT(*) FROM asset_transports WHERE asset_id = ?1", params![&aid], |r| r.get(0))?;
            if cnt > 1 {
                grouped.push(aid);
            } else {
                single.push(aid);
            }
        }
        Ok(())
    };
    for (sid, _) in matched_ssh {
        check_owner("ssh", sid, &mut existing_grouped, &mut existing_single)?;
    }
    for (rid, _) in matched_rdp {
        check_owner("rdp", rid, &mut existing_grouped, &mut existing_single)?;
    }

    if let Some(first_grouped) = existing_grouped.first() {
        let all_on_same = existing_grouped.iter().all(|a| a == first_grouped) && existing_single.is_empty();
        if all_on_same && !update_existing {
            return Ok(TargetAssetResolution::SkipExisting);
        }
        return Ok(TargetAssetResolution::ReuseExisting(first_grouped.clone()));
    }

    let total_matched = matched_ssh.len() + matched_rdp.len();
    if total_matched == 0 {
        // A standalone entry matches only a standalone asset, and only when the name is unambiguous.
        let by_name = conn
            .prepare(
                "SELECT id FROM managed_assets m WHERE lower(display_name) = lower(?1)
                   AND NOT EXISTS (SELECT 1 FROM asset_transports t WHERE t.asset_id = m.id) LIMIT 2",
            )?
            .query_map(params![display_name], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        return match by_name.as_slice() {
            [] => Ok(TargetAssetResolution::CreateNew),
            [aid] if update_existing => Ok(TargetAssetResolution::ReuseExisting(aid.clone())),
            _ => Ok(TargetAssetResolution::SkipExisting),
        };
    }

    if update_existing {
        // A single matched transport on a 1:1 asset updates that asset in place.
        return Ok(match (total_matched, existing_single.first()) {
            (1, Some(aid)) => TargetAssetResolution::ReuseExisting(aid.clone()),
            _ => TargetAssetResolution::CreateNew,
        });
    }
    // "skip" mode only takes transports from fresh 1:1 placeholders. A lone eligible placeholder
    // is reused in place, so repeated imports keep its id; with none there is nothing to group.
    let mut eligible = Vec::new();
    for aid in &existing_single {
        if is_fresh_single_placeholder_on(conn, aid)? {
            eligible.push(aid.clone());
        }
    }
    Ok(match eligible.as_slice() {
        [] => TargetAssetResolution::SkipExisting,
        [aid] => TargetAssetResolution::ReuseExisting(aid.clone()),
        _ => TargetAssetResolution::CreateNew,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn rebind_transport_if_allowed(
    conn: &Connection,
    kind: &str,
    profile_id: &str,
    target_asset_id: &str,
    target_created_now: bool,
    want_primary: bool,
    update_existing: bool,
    now: &str,
    placeholder_candidates: &mut HashSet<String>,
) -> AppResult<bool> {
    let sql = if kind == "ssh" {
        "SELECT id, asset_id FROM asset_transports WHERE ssh_server_id = ?1"
    } else {
        "SELECT id, asset_id FROM asset_transports WHERE rdp_profile_id = ?1"
    };
    let Some((tid, cur_aid)) = conn
        .query_row(sql, params![profile_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .optional()?
    else {
        return Ok(false);
    };
    if cur_aid == target_asset_id {
        if update_existing {
            conn.execute(
                "UPDATE asset_transports SET capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?1 WHERE id = ?2",
                params![now, &tid],
            )?;
        }
        return Ok(false);
    }
    let cur_siblings: i64 = conn.query_row(
        "SELECT COUNT(*) FROM asset_transports WHERE asset_id = ?1",
        params![&cur_aid],
        |r| r.get(0),
    )?;
    // In "skip" mode, never steal a transport from another multi-transport asset or a non-placeholder 1:1 asset.
    if !update_existing && (cur_siblings > 1 || !is_fresh_single_placeholder_on(conn, &cur_aid)?) {
        return Ok(false);
    }
    // In "skip" mode, never fold a different verified machine into an asset that already exists.
    if !update_existing && !target_created_now && kind == "ssh" && ssh_identity_conflicts_with_asset_on(conn, profile_id, target_asset_id)? {
        return Ok(false);
    }
    if cur_siblings == 1 {
        placeholder_candidates.insert(cur_aid.clone());
    }
    if want_primary {
        conn.execute(
            "UPDATE asset_transports SET is_primary = 0, updated_at = ?1 WHERE asset_id = ?2 AND transport_kind = ?3 AND is_primary = 1",
            params![now, target_asset_id, kind],
        )?;
    }
    let has_primary: bool = conn
        .query_row(
            "SELECT 1 FROM asset_transports WHERE asset_id = ?1 AND transport_kind = ?2 AND is_primary = 1",
            params![target_asset_id, kind],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    let next_primary = if want_primary || !has_primary { 1 } else { 0 };
    conn.execute(
        "UPDATE asset_transports
         SET asset_id = ?1, is_primary = ?2, capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?3
         WHERE id = ?4",
        params![target_asset_id, next_primary, now, &tid],
    )?;
    if cur_siblings > 1 {
        ensure_primary_transport_on(conn, &cur_aid, kind, now)?;
        conn.execute(
            "UPDATE managed_assets SET identity_epoch = identity_epoch + 1, updated_at = ?1 WHERE id = ?2",
            params![now, &cur_aid],
        )?;
    }
    Ok(true)
}
