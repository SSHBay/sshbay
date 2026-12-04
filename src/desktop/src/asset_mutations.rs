//! Transactional Unified Asset Merge, Split, and Link mutations (ADR-008).

use crate::asset_model::{
    ensure_primary_transport_on, validate_asset_display_name, validate_asset_notes_opt, ManagedAsset,
};
use crate::asset_query::{
    detect_asset_identity_conflict, downgrade_source_after_ssh_departure, fetch_asset_on,
};
use crate::error::{AppError, AppResult};
use crate::storage_v4::open_hardened_connection_v4;
use chrono::Utc;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use std::path::Path;
use uuid::Uuid;

/// Refuses a change the caller prepared against an older identity of the asset, so a merge,
/// split, link, or delete never applies to an asset that changed since the caller loaded it.
pub(crate) fn ensure_identity_epoch(asset: &ManagedAsset, expected: Option<i64>) -> AppResult<()> {
    match expected {
        Some(epoch) if epoch != asset.identity_epoch => Err(AppError::conflict(
            "staleGeneration",
            "The asset changed since it was loaded. Reload the asset list.",
        )),
        _ => Ok(()),
    }
}

/// The identity epoch after `current`, failing instead of overflowing.
pub(crate) fn next_identity_epoch(current: i64) -> AppResult<i64> {
    current
        .checked_add(1)
        .ok_or_else(|| AppError::internal("The asset identity epoch cannot advance any further."))
}

/// Keeps the notes of both merged assets; identical notes are kept once.
fn merged_notes(target: Option<&str>, source: Option<&str>) -> AppResult<Option<String>> {
    let joined = match (target, source) {
        (Some(t), Some(s)) if t != s => format!("{t}\n\n{s}"),
        (Some(n), _) | (None, Some(n)) => n.to_string(),
        (None, None) => return Ok(None),
    };
    let limit = crate::storage_v3::MAX_SERVER_NOTES_CHARS;
    if joined.chars().count() > limit {
        return Err(AppError::bad_request(
            "mergedNotesTooLong",
            format!("The notes of both assets together exceed {limit} characters. Shorten one of them, then merge again."),
        ));
    }
    validate_asset_notes_opt(Some(&joined))
}

pub(crate) fn link_transport_to_asset_with_options_on(
    db_path: &Path,
    target_asset_id: &str,
    transport_id: &str,
    force_on_conflict: bool,
    expected_identity_epoch: i64,
    expected_source_identity_epoch: Option<i64>,
) -> AppResult<(ManagedAsset, Vec<String>)> {
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = fetch_asset_on(&tx, target_asset_id)?;
    ensure_identity_epoch(&target, Some(expected_identity_epoch))?;
    let (old_aid, kind, was_primary, moved_sid): (String, String, i32, Option<String>) = tx
        .query_row(
            "SELECT asset_id, transport_kind, is_primary, ssh_server_id FROM asset_transports WHERE id = ?1",
            params![transport_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::not_found("transportNotFound", "Asset transport not found."))?;
    if old_aid == target_asset_id {
        return Ok((target, Vec::new()));
    }
    let mut old_asset = fetch_asset_on(&tx, &old_aid)?;
    ensure_identity_epoch(&old_asset, expected_source_identity_epoch)?;
    // The source asset's identity epoch advances below, so its SSH sessions are torn down too.
    let source_ssh: Vec<String> = old_asset.transports.iter().filter_map(|t| t.ssh_server_id.clone()).collect();
    old_asset.transports.retain(|t| t.id == transport_id);
    let conflict = detect_asset_identity_conflict(&tx, &target, &old_asset)?;
    if conflict && !force_on_conflict {
        return Err(AppError::conflict(
            "assetIdentityConflict",
            "Linking this transport conflicts with the target asset's OS family or verified host identity. Pass force=true to link as conflicting (unverified).",
        ));
    }
    let now = Utc::now().to_rfc3339();
    let has_primary: bool = tx
        .query_row(
            "SELECT 1 FROM asset_transports WHERE asset_id = ?1 AND transport_kind = ?2 AND is_primary = 1",
            params![target_asset_id, &kind],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    tx.execute(
        "UPDATE asset_transports SET asset_id = ?1, is_primary = ?2, updated_at = ?3 WHERE id = ?4",
        params![target_asset_id, i32::from(!has_primary), &now, transport_id],
    )?;
    tx.execute(
        "UPDATE asset_transports SET capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?1 WHERE asset_id IN (?2, ?3)",
        params![&now, target_asset_id, &old_aid],
    )?;
    if conflict {
        tx.execute(
            "UPDATE managed_assets
             SET os_source = 'conflicting', os_verified_at = NULL,
                 os_distro = NULL, os_version = NULL, os_build = NULL, arch = NULL,
                 identity_epoch = identity_epoch + 1, updated_at = ?1
             WHERE id = ?2",
            params![&now, target_asset_id],
        )?;
    } else {
        tx.execute(
            "UPDATE managed_assets
             SET os_source = CASE WHEN os_source = 'probe_verified' THEN 'user_declared' ELSE os_source END,
                 os_verified_at = NULL, identity_epoch = identity_epoch + 1, updated_at = ?1
             WHERE id = ?2",
            params![&now, target_asset_id],
        )?;
    }
    downgrade_source_after_ssh_departure(&tx, &old_aid, kind == "ssh", &now)?;
    if was_primary != 0 {
        ensure_primary_transport_on(&tx, &old_aid, &kind, &now)?;
    }
    let mut affected_ssh: Vec<String> = target.transports.iter().filter_map(|t| t.ssh_server_id.clone()).collect();
    for sid in moved_sid.into_iter().chain(source_ssh) {
        if !affected_ssh.contains(&sid) {
            affected_ssh.push(sid);
        }
    }
    let updated = fetch_asset_on(&tx, target_asset_id)?;
    tx.commit()?;
    Ok((updated, affected_ssh))
}

pub(crate) fn merge_assets_with_affected_on(
    db_path: &Path,
    target_asset_id: &str,
    source_asset_id: &str,
    force_on_conflict: bool,
    expected_identity_epoch: i64,
    expected_source_identity_epoch: Option<i64>,
) -> AppResult<(ManagedAsset, Vec<String>)> {
    if target_asset_id == source_asset_id {
        return Err(AppError::bad_request("invalidMerge", "Choose two distinct assets to merge."));
    }
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let target = fetch_asset_on(&tx, target_asset_id)?;
    let source = fetch_asset_on(&tx, source_asset_id)?;
    ensure_identity_epoch(&target, Some(expected_identity_epoch))?;
    ensure_identity_epoch(&source, expected_source_identity_epoch)?;
    let conflict = detect_asset_identity_conflict(&tx, &target, &source)?;
    if conflict && !force_on_conflict {
        return Err(AppError::conflict(
            "assetIdentityConflict",
            "The two assets report conflicting OS families or verified host identities. Pass force=true to merge as conflicting (unverified).",
        ));
    }
    let now = Utc::now().to_rfc3339();
    let next_epoch = next_identity_epoch(target.identity_epoch.max(source.identity_epoch))?;
    let next_notes = merged_notes(target.notes.as_deref(), source.notes.as_deref())?;
    let (next_fam, next_src, next_distro, next_ver, next_build, next_arch) = if conflict {
        (target.os_family.clone(), "conflicting".to_string(), None, None, None, None)
    } else {
        let fam = if target.os_family == "unknown" && source.os_family != "unknown" {
            source.os_family.clone()
        } else {
            target.os_family.clone()
        };
        let base_src = if target.os_family == "unknown" && source.os_family != "unknown" {
            source.os_source.as_str()
        } else {
            target.os_source.as_str()
        };
        let src = if base_src == "probe_verified" { "user_declared" } else { base_src };
        (
            fam,
            src.to_string(),
            target.os_distro.clone().or_else(|| source.os_distro.clone()),
            target.os_version.clone().or_else(|| source.os_version.clone()),
            target.os_build.clone().or_else(|| source.os_build.clone()),
            target.arch.clone().or_else(|| source.arch.clone()),
        )
    };
    for tr in &source.transports {
        let target_has_primary: bool = tx
            .query_row(
                "SELECT 1 FROM asset_transports WHERE asset_id = ?1 AND transport_kind = ?2 AND is_primary = 1",
                params![target_asset_id, &tr.transport_kind],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        let next_primary = if target_has_primary { 0 } else { i32::from(tr.is_primary) };
        tx.execute(
            "UPDATE asset_transports
             SET asset_id = ?1, is_primary = ?2, capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?3
             WHERE id = ?4",
            params![target_asset_id, next_primary, &now, &tr.id],
        )?;
    }
    tx.execute(
        "UPDATE asset_transports SET capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?1 WHERE asset_id = ?2",
        params![&now, target_asset_id],
    )?;
    tx.execute(
        "UPDATE managed_assets
         SET os_family=?1, os_distro=?2, os_version=?3, os_build=?4, arch=?5,
             os_source=?6, os_verified_at=NULL, identity_epoch=?7, notes=?8, updated_at=?9
         WHERE id=?10",
        params![&next_fam, &next_distro, &next_ver, &next_build, &next_arch, &next_src, next_epoch, &next_notes, &now, target_asset_id],
    )?;
    tx.execute("DELETE FROM managed_assets WHERE id = ?1", params![source_asset_id])?;
    ensure_primary_transport_on(&tx, target_asset_id, "ssh", &now)?;
    ensure_primary_transport_on(&tx, target_asset_id, "rdp", &now)?;
    let merged = fetch_asset_on(&tx, target_asset_id)?;
    let affected_ssh = merged.transports.iter().filter_map(|t| t.ssh_server_id.clone()).collect();
    tx.commit()?;
    Ok((merged, affected_ssh))
}

pub(crate) fn split_asset_transport_with_affected_on(
    db_path: &Path,
    transport_id: &str,
    new_display_name: Option<&str>,
    expected_identity_epoch: i64,
) -> AppResult<(ManagedAsset, ManagedAsset, Vec<String>)> {
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (old_asset_id, kind, was_primary): (String, String, i32) = tx
        .query_row(
            "SELECT asset_id, transport_kind, is_primary FROM asset_transports WHERE id = ?1",
            params![transport_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::not_found("transportNotFound", "Asset transport not found."))?;
    let old_asset = fetch_asset_on(&tx, &old_asset_id)?;
    ensure_identity_epoch(&old_asset, Some(expected_identity_epoch))?;
    if old_asset.transports.len() <= 1 {
        return Err(AppError::bad_request(
            "cannotSplitSingleTransport",
            "Cannot split an asset that only has one attached transport.",
        ));
    }
    let name = match new_display_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => validate_asset_display_name(v)?,
        None => validate_asset_display_name(&format!("{} (split)", old_asset.display_name))
            .unwrap_or_else(|_| "Split Asset".into()),
    };
    let new_asset_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    tx.execute(
        "INSERT INTO managed_assets
         (id, display_name, os_family, os_source, os_verified_at, identity_epoch, notes, created_at, updated_at)
         VALUES (?1, ?2, 'unknown', 'unverified', NULL, 1, NULL, ?3, ?3)",
        params![&new_asset_id, &name, &now],
    )?;
    tx.execute(
        "UPDATE asset_transports
         SET asset_id = ?1, is_primary = 1, capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?2
         WHERE id = ?3",
        params![&new_asset_id, &now, transport_id],
    )?;
    if kind == "ssh" {
        tx.execute(
            "UPDATE asset_transports SET capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?1 WHERE asset_id = ?2",
            params![&now, &old_asset_id],
        )?;
    }
    downgrade_source_after_ssh_departure(&tx, &old_asset_id, kind == "ssh", &now)?;
    if was_primary != 0 {
        ensure_primary_transport_on(&tx, &old_asset_id, &kind, &now)?;
    }
    let affected_ssh = old_asset.transports.iter().filter_map(|t| t.ssh_server_id.clone()).collect();
    let updated_old = fetch_asset_on(&tx, &old_asset_id)?;
    let created_new = fetch_asset_on(&tx, &new_asset_id)?;
    tx.commit()?;
    Ok((updated_old, created_new, affected_ssh))
}
