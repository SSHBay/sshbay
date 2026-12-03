//! Unified Asset CRUD and transactional Merge, Split, Link, and Delete operations (ADR-008).

pub use crate::asset_model::{
    AssetDuplicateSuggestion, AssetProfileDeleteMode, AssetTransport, DependentRdpStrategy,
    ManagedAsset, ManagementState, ProbedOsMetadata,
};
pub use crate::asset_query::{
    check_rdp_launch_allowed, get_server_os_family, require_linux_server,
};
use crate::asset_model::{
    ensure_primary_transport_on, validate_arch, validate_asset_display_name,
    validate_asset_notes_opt, validate_optional_os_text, validate_os_family,
};
use crate::asset_query::{
    delete_asset_on, detect_asset_identity_conflict, downgrade_source_after_ssh_departure,
    fetch_asset_on, list_assets_on, suggest_duplicate_assets_on,
};
use crate::error::{AppError, AppResult};
use crate::storage_v4::{ensure_v4_initialized, open_hardened_connection_v4};
use chrono::Utc;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub struct AssetStore {
    db_path: PathBuf,
}

impl AssetStore {
    pub fn open(db_path: impl AsRef<Path>) -> AppResult<Self> {
        let p = db_path.as_ref().to_path_buf();
        ensure_v4_initialized(&p)?;
        Ok(Self { db_path: p })
    }

    pub fn list_assets(&self) -> AppResult<Vec<ManagedAsset>> {
        let conn = open_hardened_connection_v4(&self.db_path)?;
        list_assets_on(&conn)
    }

    pub fn get_asset(&self, asset_id: &str) -> AppResult<ManagedAsset> {
        let conn = open_hardened_connection_v4(&self.db_path)?;
        fetch_asset_on(&conn, asset_id)
    }

    pub fn get_asset_for_server(&self, server_id: &str) -> AppResult<ManagedAsset> {
        let conn = open_hardened_connection_v4(&self.db_path)?;
        let aid: String = conn
            .query_row(
                "SELECT asset_id FROM asset_transports WHERE ssh_server_id = ?1 AND transport_kind = 'ssh'",
                params![server_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| AppError::not_found("assetNotFound", "Managed asset not found for server."))?;
        fetch_asset_on(&conn, &aid)
    }

    pub fn suggest_duplicate_assets(&self) -> AppResult<Vec<AssetDuplicateSuggestion>> {
        let conn = open_hardened_connection_v4(&self.db_path)?;
        suggest_duplicate_assets_on(&conn)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_standalone_asset(
        &self,
        display_name: &str,
        os_family: Option<&str>,
        os_distro: Option<&str>,
        os_version: Option<&str>,
        os_build: Option<&str>,
        arch: Option<&str>,
        notes: Option<&str>,
    ) -> AppResult<ManagedAsset> {
        let name = validate_asset_display_name(display_name)?;
        let fam = match os_family.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => validate_os_family(v)?,
            None => "unknown".into(),
        };
        let os_source = if fam == "unknown" { "unverified" } else { "user_declared" };
        let distro = validate_optional_os_text(os_distro, 80)?;
        let ver = validate_optional_os_text(os_version, 64)?;
        let build = validate_optional_os_text(os_build, 64)?;
        let arch = validate_arch(arch)?;
        let notes = validate_asset_notes_opt(notes)?;
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let conn = open_hardened_connection_v4(&self.db_path)?;
        conn.execute(
            "INSERT INTO managed_assets
             (id, display_name, os_family, os_distro, os_version, os_build, arch,
              os_source, os_verified_at, identity_epoch, notes, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, 1, ?9, ?10, ?10)",
            params![&id, &name, &fam, &distro, &ver, &build, &arch, os_source, &notes, &now],
        )?;
        fetch_asset_on(&conn, &id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_asset_metadata(
        &self,
        asset_id: &str,
        display_name: Option<&str>,
        os_family: Option<&str>,
        os_distro: Option<&str>,
        os_version: Option<&str>,
        os_build: Option<&str>,
        arch: Option<&str>,
        notes: Option<&str>,
    ) -> AppResult<ManagedAsset> {
        Ok(self.update_asset_metadata_with_affected(
            asset_id, display_name, os_family, os_distro, os_version, os_build, arch, notes,
        )?.0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_asset_metadata_with_affected(
        &self,
        asset_id: &str,
        display_name: Option<&str>,
        os_family: Option<&str>,
        os_distro: Option<&str>,
        os_version: Option<&str>,
        os_build: Option<&str>,
        arch: Option<&str>,
        notes: Option<&str>,
    ) -> AppResult<(ManagedAsset, Vec<String>)> {
        let mut conn = open_hardened_connection_v4(&self.db_path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cur = fetch_asset_on(&tx, asset_id)?;
        let name = match display_name {
            Some(v) => validate_asset_display_name(v)?,
            None => cur.display_name.clone(),
        };
        let (fam, source, verified_at, bump_epoch) = match os_family.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => {
                let next_fam = validate_os_family(v)?;
                let changed = next_fam != cur.os_family;
                let next_src = if next_fam == "unknown" {
                    "unverified".to_string()
                } else if changed || cur.os_source == "unverified" {
                    "user_declared".to_string()
                } else {
                    cur.os_source.clone()
                };
                let next_ver_at = if next_src == "probe_verified" { cur.os_verified_at.clone() } else { None };
                (next_fam, next_src, next_ver_at, changed)
            }
            None => (cur.os_family.clone(), cur.os_source.clone(), cur.os_verified_at.clone(), false),
        };
        let distro = match os_distro {
            Some(v) => validate_optional_os_text(Some(v), 80)?,
            None => cur.os_distro.clone(),
        };
        let ver = match os_version {
            Some(v) => validate_optional_os_text(Some(v), 64)?,
            None => cur.os_version.clone(),
        };
        let build = match os_build {
            Some(v) => validate_optional_os_text(Some(v), 64)?,
            None => cur.os_build.clone(),
        };
        let arch = match arch {
            Some(v) => validate_arch(Some(v))?,
            None => cur.arch.clone(),
        };
        let notes = match notes {
            Some(v) => validate_asset_notes_opt(Some(v))?,
            None => cur.notes.clone(),
        };
        let now = Utc::now().to_rfc3339();
        let next_epoch = if bump_epoch { cur.identity_epoch + 1 } else { cur.identity_epoch };
        tx.execute(
            "UPDATE managed_assets
             SET display_name=?1, os_family=?2, os_distro=?3, os_version=?4, os_build=?5, arch=?6,
                 os_source=?7, os_verified_at=?8, identity_epoch=?9, notes=?10, updated_at=?11
             WHERE id=?12",
            params![&name, &fam, &distro, &ver, &build, &arch, &source, &verified_at, next_epoch, &notes, &now, asset_id],
        )?;
        let affected_ssh = if bump_epoch {
            tx.execute(
                "UPDATE asset_transports SET capabilities_json = '{}', capabilities_checked_at = NULL, updated_at = ?1 WHERE asset_id = ?2",
                params![&now, asset_id],
            )?;
            cur.transports.iter().filter_map(|t| t.ssh_server_id.clone()).collect()
        } else {
            Vec::new()
        };
        let updated = fetch_asset_on(&tx, asset_id)?;
        tx.commit()?;
        Ok((updated, affected_ssh))
    }

    pub fn set_primary_transport(&self, asset_id: &str, transport_id: &str) -> AppResult<ManagedAsset> {
        let mut conn = open_hardened_connection_v4(&self.db_path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let kind: String = tx
            .query_row(
                "SELECT transport_kind FROM asset_transports WHERE id = ?1 AND asset_id = ?2",
                params![transport_id, asset_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| AppError::not_found("transportNotFound", "Asset transport not found."))?;
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "UPDATE asset_transports SET is_primary = 0, updated_at = ?1 WHERE asset_id = ?2 AND transport_kind = ?3 AND is_primary = 1",
            params![&now, asset_id, &kind],
        )?;
        tx.execute(
            "UPDATE asset_transports SET is_primary = 1, updated_at = ?1 WHERE id = ?2",
            params![&now, transport_id],
        )?;
        let updated = fetch_asset_on(&tx, asset_id)?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn link_transport_to_asset(&self, target_asset_id: &str, transport_id: &str) -> AppResult<ManagedAsset> {
        Ok(self.link_transport_to_asset_with_options(target_asset_id, transport_id, false)?.0)
    }

    pub fn link_transport_to_asset_with_options(
        &self,
        target_asset_id: &str,
        transport_id: &str,
        force_on_conflict: bool,
    ) -> AppResult<(ManagedAsset, Vec<String>)> {
        let mut conn = open_hardened_connection_v4(&self.db_path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let target = fetch_asset_on(&tx, target_asset_id)?;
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
        if let Some(sid) = moved_sid {
            affected_ssh.push(sid);
        }
        let updated = fetch_asset_on(&tx, target_asset_id)?;
        tx.commit()?;
        Ok((updated, affected_ssh))
    }

    pub fn merge_assets(
        &self,
        target_asset_id: &str,
        source_asset_id: &str,
        force_on_conflict: bool,
    ) -> AppResult<ManagedAsset> {
        Ok(self.merge_assets_with_affected(target_asset_id, source_asset_id, force_on_conflict)?.0)
    }

    pub fn merge_assets_with_affected(
        &self,
        target_asset_id: &str,
        source_asset_id: &str,
        force_on_conflict: bool,
    ) -> AppResult<(ManagedAsset, Vec<String>)> {
        if target_asset_id == source_asset_id {
            return Err(AppError::bad_request("invalidMerge", "Choose two distinct assets to merge."));
        }
        let mut conn = open_hardened_connection_v4(&self.db_path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let target = fetch_asset_on(&tx, target_asset_id)?;
        let source = fetch_asset_on(&tx, source_asset_id)?;
        let conflict = detect_asset_identity_conflict(&tx, &target, &source)?;
        if conflict && !force_on_conflict {
            return Err(AppError::conflict(
                "assetIdentityConflict",
                "The two assets report conflicting OS families or verified host identities. Pass force=true to merge as conflicting (unverified).",
            ));
        }
        let now = Utc::now().to_rfc3339();
        let next_epoch = target.identity_epoch.max(source.identity_epoch) + 1;
        let (next_fam, next_src, next_distro, next_ver, next_build, next_arch, next_notes) = if conflict {
            (target.os_family.clone(), "conflicting".to_string(), None, None, None, None, target.notes.clone())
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
                target.notes.clone().or_else(|| source.notes.clone()),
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

    pub fn split_asset_transport(
        &self,
        transport_id: &str,
        new_display_name: Option<&str>,
    ) -> AppResult<(ManagedAsset, ManagedAsset)> {
        let (a, b, _) = self.split_asset_transport_with_affected(transport_id, new_display_name)?;
        Ok((a, b))
    }

    pub fn split_asset_transport_with_affected(
        &self,
        transport_id: &str,
        new_display_name: Option<&str>,
    ) -> AppResult<(ManagedAsset, ManagedAsset, Vec<String>)> {
        let mut conn = open_hardened_connection_v4(&self.db_path)?;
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

    pub fn delete_asset(
        &self,
        asset_id: &str,
        mode: AssetProfileDeleteMode,
        dependent_rdp: DependentRdpStrategy,
    ) -> AppResult<(Vec<String>, Vec<String>)> {
        let mut conn = open_hardened_connection_v4(&self.db_path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now().to_rfc3339();
        let res = delete_asset_on(&tx, asset_id, mode, dependent_rdp, &now)?;
        tx.commit()?;
        Ok(res)
    }
}
