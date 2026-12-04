//! Workspace Backup v2 `assets` section export and transactional idempotent re-binding import.
//! Preserves Unified Asset groupings across `Skip`, `Update`, and `e2ee_sync` (`servers: false, assets: true`)
//! while downgrading untrusted `probe_verified` claims to `user_declared` and resetting `capabilities_json`.

use crate::asset_model::{
    ensure_primary_transport_on, validate_arch, validate_asset_display_name,
    validate_asset_notes_opt, validate_optional_os_text, validate_os_family,
};
use crate::asset_backup_rebind::{
    collect_matched_transports, is_fresh_single_placeholder_on, mark_import_conflicting_on,
    rebind_transport_if_allowed, resolve_target_asset, TargetAssetResolution,
};
use crate::asset_query::{fetch_asset_on, has_internal_ssh_identity_conflict};
use crate::asset_store::AssetStore;
use crate::error::AppResult;
use crate::storage_v4::open_hardened_connection_v4;
use chrono::Utc;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use uuid::Uuid;

pub const MAX_BACKUP_ASSETS: usize = 1024;

pub fn export_assets_section(
    db_path: &Path,
    server_id_to_alias: &HashMap<&str, &str>,
    rdp_id_to_name: &HashMap<&str, &str>,
) -> AppResult<Vec<Value>> {
    let assets = AssetStore::open(db_path)?.list_assets()?;
    let mut out = Vec::new();
    for asset in assets.into_iter().take(MAX_BACKUP_ASSETS) {
        let mut ssh_aliases = Vec::new();
        let mut rdp_names = Vec::new();
        for tr in &asset.transports {
            if let Some(ref sid) = tr.ssh_server_id {
                if let Some(al) = server_id_to_alias.get(sid.as_str()) {
                    ssh_aliases.push(json!({ "alias": al, "isPrimary": tr.is_primary }));
                }
            }
            if let Some(ref rid) = tr.rdp_profile_id {
                if let Some(nm) = rdp_id_to_name.get(rid.as_str()) {
                    rdp_names.push(json!({ "name": nm, "isPrimary": tr.is_primary }));
                }
            }
        }
        out.push(json!({
            "displayName": asset.display_name,
            "osFamily": asset.os_family,
            "osDistro": asset.os_distro,
            "osVersion": asset.os_version,
            "osBuild": asset.os_build,
            "arch": asset.arch,
            "osSource": asset.os_source,
            "notes": asset.notes,
            "sshTransports": ssh_aliases,
            "rdpTransports": rdp_names,
        }));
    }
    Ok(out)
}

/// Imports and transactionally re-binds `assets` from Backup v2 JSON.
/// Handles `e2ee_sync` (`servers: false, assets: true, "skip"`): re-binds transports currently on
/// 1:1 placeholder assets into the imported grouped asset, prunes empty 1:1 placeholders, stays
/// idempotent on repeated `"skip"` runs, downgrades `probe_verified` -> `user_declared`, and resets
/// `capabilities_json` to `'{}'`. Returns `(imported, updated, transports_moved)`.
pub fn import_assets_section(
    db_path: &Path,
    arr: &[Value],
    update_existing: bool,
) -> AppResult<(usize, usize, usize)> {
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let alias_to_srv: HashMap<String, String> = {
        let mut stmt = tx.prepare("SELECT id, alias FROM servers")?;
        let mut map = HashMap::new();
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (id, al) = row?;
            map.insert(al.trim().to_ascii_lowercase(), id);
        }
        map
    };
    let name_to_rdp: HashMap<String, String> = {
        let mut stmt = tx.prepare("SELECT id, name FROM rdp_profiles")?;
        let mut map = HashMap::new();
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (id, nm) = row?;
            map.insert(nm.trim().to_ascii_lowercase(), id);
        }
        map
    };

    let now = Utc::now().to_rfc3339();
    let (mut imported, mut updated, mut moved) = (0usize, 0usize, 0usize);

    for entry in arr.iter().take(MAX_BACKUP_ASSETS) {
        let Some(obj) = entry.as_object() else { continue };
        let Ok(name) = validate_asset_display_name(
            obj.get("displayName").and_then(Value::as_str).unwrap_or(""),
        ) else {
            continue;
        };
        let fam = obj
            .get("osFamily")
            .and_then(Value::as_str)
            .and_then(|s| validate_os_family(s).ok())
            .unwrap_or_else(|| "unknown".into());
        let raw_source = obj.get("osSource").and_then(Value::as_str).unwrap_or("unverified");
        // Untrusted JSON imports must NEVER create `probe_verified` rows or non-unverified unknown OS.
        let os_source = if fam == "unknown" {
            "unverified"
        } else {
            match raw_source {
                "probe_verified" | "user_declared" => "user_declared",
                "manual_import" => "manual_import",
                "conflicting" => "conflicting",
                _ => "user_declared",
            }
        };
        let distro = validate_optional_os_text(obj.get("osDistro").and_then(Value::as_str), 80).ok().flatten();
        let ver = validate_optional_os_text(obj.get("osVersion").and_then(Value::as_str), 64).ok().flatten();
        let build = validate_optional_os_text(obj.get("osBuild").and_then(Value::as_str), 64).ok().flatten();
        let arch = validate_arch(obj.get("arch").and_then(Value::as_str)).ok().flatten();
        let notes = validate_asset_notes_opt(obj.get("notes").and_then(Value::as_str)).ok().flatten();

        let raw_ssh_empty = obj.get("sshTransports").and_then(Value::as_array).is_none_or(Vec::is_empty);
        let raw_rdp_empty = obj.get("rdpTransports").and_then(Value::as_array).is_none_or(Vec::is_empty);
        let matched_ssh = collect_matched_transports(obj.get("sshTransports"), "alias", &alias_to_srv);
        let matched_rdp = collect_matched_transports(obj.get("rdpTransports"), "name", &name_to_rdp);
        if matched_ssh.is_empty() && matched_rdp.is_empty() && (!raw_ssh_empty || !raw_rdp_empty) {
            continue;
        }

        let target_asset_id = resolve_target_asset(
            &tx,
            &name,
            &matched_ssh,
            &matched_rdp,
            update_existing,
        )?;

        let mut did_update = false;
        let (asset_id, created_new) = match target_asset_id {
            TargetAssetResolution::SkipExisting => continue,
            TargetAssetResolution::ReuseExisting(aid) => {
                type CurAssetMeta = (String, String, Option<String>, Option<String>, Option<String>, Option<String>, String, Option<String>);
                let cur: Option<CurAssetMeta> = tx
                    .query_row(
                        "SELECT display_name, os_family, os_distro, os_version, os_build, arch, os_source, notes
                         FROM managed_assets WHERE id = ?1",
                        params![&aid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
                    )
                    .optional()?;
                let is_fresh_placeholder = is_fresh_single_placeholder_on(&tx, &aid)?;
                let meta_differs = cur.as_ref().is_some_and(|c| {
                    c.0 != name || c.1 != fam || c.2 != distro || c.3 != ver || c.4 != build
                        || c.5 != arch || c.6 != os_source || c.7 != notes
                });
                let os_changed = cur.as_ref().is_some_and(|c| c.1 != fam);
                if (update_existing && meta_differs) || (is_fresh_placeholder && meta_differs) {
                    let epoch_inc = i64::from(os_changed || update_existing);
                    tx.execute(
                        "UPDATE managed_assets
                         SET display_name=?1, os_family=?2, os_distro=?3, os_version=?4, os_build=?5,
                             arch=?6, os_source=?7, os_verified_at=NULL,
                             identity_epoch=identity_epoch+?8, notes=?9, updated_at=?10
                         WHERE id=?11",
                        params![&name, &fam, &distro, &ver, &build, &arch, os_source, epoch_inc, &notes, &now, &aid],
                    )?;
                    tx.execute(
                        "UPDATE asset_transports SET capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?1 WHERE asset_id = ?2",
                        params![&now, &aid],
                    )?;
                    did_update = true;
                }
                (aid, false)
            }
            TargetAssetResolution::CreateNew => {
                let new_id = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO managed_assets
                     (id, display_name, os_family, os_distro, os_version, os_build, arch,
                      os_source, os_verified_at, identity_epoch, notes, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, 1, ?9, ?10, ?10)",
                    params![&new_id, &name, &fam, &distro, &ver, &build, &arch, os_source, &notes, &now],
                )?;
                imported += 1;
                (new_id, true)
            }
        };

        let mut placeholder_candidates = HashSet::new();
        let mut rebind_count = 0usize;
        for (sid, want_primary) in &matched_ssh {
            if rebind_transport_if_allowed(&tx, "ssh", sid, &asset_id, created_new, *want_primary, update_existing, &now, &mut placeholder_candidates)? {
                rebind_count += 1;
            }
        }
        for (rid, want_primary) in &matched_rdp {
            if rebind_transport_if_allowed(&tx, "rdp", rid, &asset_id, created_new, *want_primary, update_existing, &now, &mut placeholder_candidates)? {
                rebind_count += 1;
            }
        }
        // Backup groupings are untrusted: SSH transports with different verified identities never
        // share a verified record.
        if has_internal_ssh_identity_conflict(&tx, &fetch_asset_on(&tx, &asset_id)?)? {
            mark_import_conflicting_on(&tx, &asset_id, &now)?;
        }
        moved += rebind_count;
        if rebind_count > 0 && !created_new {
            tx.execute(
                "UPDATE managed_assets SET identity_epoch = identity_epoch + 1, updated_at = ?1 WHERE id = ?2",
                params![&now, &asset_id],
            )?;
            did_update = true;
        }
        if did_update && !created_new {
            updated += 1;
        }
        ensure_primary_transport_on(&tx, &asset_id, "ssh", &now)?;
        ensure_primary_transport_on(&tx, &asset_id, "rdp", &now)?;

        // Prune emptied 1:1 placeholder assets (never deleting the target asset).
        for old_aid in placeholder_candidates {
            if old_aid == asset_id {
                continue;
            }
            let remaining: i64 = tx.query_row(
                "SELECT COUNT(*) FROM asset_transports WHERE asset_id = ?1",
                params![&old_aid],
                |r| r.get(0),
            )?;
            if remaining == 0 {
                tx.execute("DELETE FROM managed_assets WHERE id = ?1", params![&old_aid])?;
            }
        }
    }

    tx.commit()?;
    Ok((imported, updated, moved))
}
