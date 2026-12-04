//! Workspace Backup v2 `assets` section export and transactional idempotent re-binding import.
//! Preserves Unified Asset groupings across `Skip`, `Update`, and extension sync imports (`servers: false, assets: true`)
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
use crate::error::{AppError, AppResult};
use crate::storage_v4::open_hardened_connection_v4;
use chrono::Utc;
use rusqlite::{params, Connection, TransactionBehavior};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use uuid::Uuid;

pub const MAX_BACKUP_ASSETS: usize = 4096;

/// Refuses an `assets` array longer than an export writes, instead of importing only part of it.
pub fn check_backup_asset_count(arr: &[Value]) -> AppResult<()> {
    if arr.len() > MAX_BACKUP_ASSETS {
        return Err(AppError::bad_request(
            "backupAssetLimitExceeded",
            format!("This backup lists more than {MAX_BACKUP_ASSETS} assets, more than one backup can hold. Leave the assets section out of this import."),
        ));
    }
    Ok(())
}

pub fn export_assets_section(
    db_path: &Path,
    server_id_to_alias: &HashMap<&str, &str>,
    rdp_id_to_name: &HashMap<&str, &str>,
) -> AppResult<Vec<Value>> {
    let assets = AssetStore::open(db_path)?.list_assets()?;
    if assets.len() > MAX_BACKUP_ASSETS {
        return Err(AppError::conflict(
            "backupAssetLimitExceeded",
            format!("This workspace has more than {MAX_BACKUP_ASSETS} assets, more than one backup can hold. Leave the assets section out of this backup."),
        ));
    }
    let mut out = Vec::new();
    for asset in assets {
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

/// Maps each case-folded name from `sql` (`SELECT id, name`) to its id. A name shared by several
/// rows maps to nothing, so an ambiguous backup name binds no profile.
fn unique_name_map(conn: &Connection, sql: &str) -> AppResult<HashMap<String, String>> {
    let mut stmt = conn.prepare(sql)?;
    let mut map: HashMap<String, Option<String>> = HashMap::new();
    for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (id, name) = row?;
        map.entry(name.trim().to_ascii_lowercase()).and_modify(|slot| *slot = None).or_insert(Some(id));
    }
    Ok(map.into_iter().filter_map(|(name, id)| id.map(|id| (name, id))).collect())
}

#[derive(PartialEq)]
struct AssetMeta {
    display_name: String,
    os_family: String,
    os_distro: Option<String>,
    os_version: Option<String>,
    os_build: Option<String>,
    arch: Option<String>,
    os_source: String,
    notes: Option<String>,
}

/// The metadata fields of one untrusted entry. `None` keeps the current value (field absent or
/// invalid); `Some(None)` clears it (explicit null or empty).
struct EntryMeta {
    os_family: Option<String>,
    os_distro: Option<Option<String>>,
    os_version: Option<Option<String>>,
    os_build: Option<Option<String>>,
    arch: Option<Option<String>>,
    notes: Option<Option<String>>,
    raw_source: String,
}

fn entry_field(obj: &Map<String, Value>, key: &str, validate: impl Fn(&str) -> AppResult<Option<String>>) -> Option<Option<String>> {
    match obj.get(key)? {
        Value::Null => Some(None),
        Value::String(s) => validate(s).ok(),
        _ => None,
    }
}

impl EntryMeta {
    fn parse(obj: &Map<String, Value>) -> Self {
        Self {
            os_family: obj.get("osFamily").and_then(Value::as_str).and_then(|s| validate_os_family(s).ok()),
            os_distro: entry_field(obj, "osDistro", |s| validate_optional_os_text(Some(s), 80)),
            os_version: entry_field(obj, "osVersion", |s| validate_optional_os_text(Some(s), 64)),
            os_build: entry_field(obj, "osBuild", |s| validate_optional_os_text(Some(s), 64)),
            arch: entry_field(obj, "arch", |s| validate_arch(Some(s))),
            notes: entry_field(obj, "notes", |s| validate_asset_notes_opt(Some(s))),
            raw_source: obj.get("osSource").and_then(Value::as_str).unwrap_or("unverified").to_string(),
        }
    }

    /// The metadata this entry gives an asset whose current metadata is `cur` (`None` for a new one).
    fn apply(&self, display_name: &str, cur: Option<&AssetMeta>) -> AssetMeta {
        let pick = |new: &Option<Option<String>>, old: Option<&Option<String>>| new.clone().unwrap_or_else(|| old.cloned().flatten());
        let os_family = self.os_family.clone().or_else(|| cur.map(|c| c.os_family.clone())).unwrap_or_else(|| "unknown".into());
        // Untrusted JSON imports must NEVER create `probe_verified` rows or non-unverified unknown OS.
        let os_source = match (os_family.as_str(), self.raw_source.as_str()) {
            ("unknown", _) => "unverified",
            (_, "manual_import") => "manual_import",
            (_, "conflicting") => "conflicting",
            _ => "user_declared",
        };
        AssetMeta {
            display_name: display_name.to_string(),
            os_source: os_source.to_string(),
            os_family,
            os_distro: pick(&self.os_distro, cur.map(|c| &c.os_distro)),
            os_version: pick(&self.os_version, cur.map(|c| &c.os_version)),
            os_build: pick(&self.os_build, cur.map(|c| &c.os_build)),
            arch: pick(&self.arch, cur.map(|c| &c.arch)),
            notes: pick(&self.notes, cur.map(|c| &c.notes)),
        }
    }
}

/// Imports and transactionally re-binds `assets` from Backup v2 JSON.
/// Handles extension sync imports (`servers: false, assets: true, "skip"`): re-binds transports currently on
/// 1:1 placeholder assets into the imported grouped asset, prunes empty 1:1 placeholders, stays
/// idempotent on repeated `"skip"` runs, downgrades `probe_verified` -> `user_declared`, and resets
/// `capabilities_json` to `'{}'`. Returns `(imported, updated, transports_moved)`.
pub fn import_assets_section(
    db_path: &Path,
    arr: &[Value],
    update_existing: bool,
) -> AppResult<(usize, usize, usize)> {
    check_backup_asset_count(arr)?;
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let alias_to_srv = unique_name_map(&tx, "SELECT id, alias FROM servers")?;
    let name_to_rdp = unique_name_map(&tx, "SELECT id, name FROM rdp_profiles")?;

    let now = Utc::now().to_rfc3339();
    let (mut imported, mut updated, mut moved) = (0usize, 0usize, 0usize);

    for entry in arr {
        let Some(obj) = entry.as_object() else { continue };
        let Ok(name) = validate_asset_display_name(
            obj.get("displayName").and_then(Value::as_str).unwrap_or(""),
        ) else {
            continue;
        };
        let entry_meta = EntryMeta::parse(obj);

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
                let cur = tx.query_row(
                    "SELECT display_name, os_family, os_distro, os_version, os_build, arch, os_source, notes
                     FROM managed_assets WHERE id = ?1",
                    params![&aid],
                    |r| {
                        Ok(AssetMeta {
                            display_name: r.get(0)?,
                            os_family: r.get(1)?,
                            os_distro: r.get(2)?,
                            os_version: r.get(3)?,
                            os_build: r.get(4)?,
                            arch: r.get(5)?,
                            os_source: r.get(6)?,
                            notes: r.get(7)?,
                        })
                    },
                )?;
                let m = entry_meta.apply(&name, Some(&cur));
                let is_fresh_placeholder = is_fresh_single_placeholder_on(&tx, &aid)?;
                if m != cur && (update_existing || is_fresh_placeholder) {
                    let epoch_inc = i64::from(m.os_family != cur.os_family || update_existing);
                    tx.execute(
                        "UPDATE managed_assets
                         SET display_name=?1, os_family=?2, os_distro=?3, os_version=?4, os_build=?5,
                             arch=?6, os_source=?7, os_verified_at=NULL,
                             identity_epoch=identity_epoch+?8, notes=?9, updated_at=?10
                         WHERE id=?11",
                        params![&m.display_name, &m.os_family, &m.os_distro, &m.os_version, &m.os_build, &m.arch, &m.os_source, epoch_inc, &m.notes, &now, &aid],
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
                let m = entry_meta.apply(&name, None);
                tx.execute(
                    "INSERT INTO managed_assets
                     (id, display_name, os_family, os_distro, os_version, os_build, arch,
                      os_source, os_verified_at, identity_epoch, notes, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, 1, ?9, ?10, ?10)",
                    params![&new_id, &m.display_name, &m.os_family, &m.os_distro, &m.os_version, &m.os_build, &m.arch, &m.os_source, &m.notes, &now],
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

        // Prune emptied fresh 1:1 placeholders (never the target asset, never an asset with
        // curated metadata or notes).
        for old_aid in placeholder_candidates {
            if old_aid == asset_id {
                continue;
            }
            let remaining: i64 = tx.query_row(
                "SELECT COUNT(*) FROM asset_transports WHERE asset_id = ?1",
                params![&old_aid],
                |r| r.get(0),
            )?;
            if remaining == 0 && is_fresh_single_placeholder_on(&tx, &old_aid)? {
                tx.execute("DELETE FROM managed_assets WHERE id = ?1", params![&old_aid])?;
            }
        }
    }

    tx.commit()?;
    Ok((imported, updated, moved))
}
