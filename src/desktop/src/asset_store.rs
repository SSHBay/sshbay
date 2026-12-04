//! Unified Asset CRUD and transactional Merge, Split, Link, and Delete operations (ADR-008).

pub use crate::asset_model::{
    AssetDuplicateSuggestion, AssetProfileDeleteMode, AssetTransport, DependentRdpStrategy,
    ManagedAsset, ManagementState, ProbedOsMetadata,
};
pub use crate::asset_query::{
    check_rdp_launch_allowed, get_server_os_family, require_linux_server,
};
use crate::asset_model::{
    validate_arch, validate_asset_display_name, validate_asset_notes_opt,
    validate_optional_os_text, validate_os_family,
};
use crate::asset_mutations::{
    ensure_identity_epoch, link_transport_to_asset_with_options_on, merge_assets_with_affected_on,
    next_identity_epoch, split_asset_transport_with_affected_on,
};
use crate::asset_query::{
    delete_asset_on, fetch_asset_on, has_internal_ssh_identity_conflict, list_assets_on,
    suggest_duplicate_assets_on,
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
            asset_id, display_name, os_family, os_distro, os_version, os_build, arch, notes, None,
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
        expected_identity_epoch: Option<i64>,
    ) -> AppResult<(ManagedAsset, Vec<String>)> {
        let mut conn = open_hardened_connection_v4(&self.db_path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cur = fetch_asset_on(&tx, asset_id)?;
        ensure_identity_epoch(&cur, expected_identity_epoch)?;
        let name = match display_name {
            Some(v) => validate_asset_display_name(v)?,
            None => cur.display_name.clone(),
        };
        let (fam, mut source, mut verified_at, bump_epoch) = match os_family.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => {
                let next_fam = validate_os_family(v)?;
                let changed = next_fam != cur.os_family;
                let resolving_conflict = cur.os_source == "conflicting";
                if resolving_conflict && has_internal_ssh_identity_conflict(&tx, &cur)? {
                    return Err(AppError::conflict(
                        "assetIdentityConflict",
                        "Attached SSH transports still report different verified host identities. Split conflicting transports before resolving the asset OS.",
                    ));
                }
                let next_src = if next_fam == "unknown" {
                    "unverified".to_string()
                } else if changed || resolving_conflict || cur.os_source == "unverified" {
                    "user_declared".to_string()
                } else {
                    cur.os_source.clone()
                };
                let next_ver_at = if next_src == "probe_verified" { cur.os_verified_at.clone() } else { None };
                (next_fam, next_src, next_ver_at, changed || resolving_conflict)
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
        // A probe verified only the values it wrote; hand-edited OS details are a user declaration.
        let details_changed = distro != cur.os_distro || ver != cur.os_version || build != cur.os_build || arch != cur.arch;
        if source == "probe_verified" && details_changed {
            source = "user_declared".to_string();
            verified_at = None;
        }
        let notes = match notes {
            Some(v) => validate_asset_notes_opt(Some(v))?,
            None => cur.notes.clone(),
        };
        let now = Utc::now().to_rfc3339();
        let next_epoch = if bump_epoch { next_identity_epoch(cur.identity_epoch)? } else { cur.identity_epoch };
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

    pub fn set_primary_transport(
        &self,
        asset_id: &str,
        transport_id: &str,
        expected_identity_epoch: Option<i64>,
    ) -> AppResult<ManagedAsset> {
        let mut conn = open_hardened_connection_v4(&self.db_path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if expected_identity_epoch.is_some() {
            ensure_identity_epoch(&fetch_asset_on(&tx, asset_id)?, expected_identity_epoch)?;
        }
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

    pub fn link_transport_to_asset(
        &self,
        target_asset_id: &str,
        transport_id: &str,
        expected_identity_epoch: i64,
    ) -> AppResult<ManagedAsset> {
        Ok(self.link_transport_to_asset_with_options(target_asset_id, transport_id, false, expected_identity_epoch, None)?.0)
    }

    pub fn link_transport_to_asset_with_options(
        &self,
        target_asset_id: &str,
        transport_id: &str,
        force_on_conflict: bool,
        expected_identity_epoch: i64,
        expected_source_identity_epoch: Option<i64>,
    ) -> AppResult<(ManagedAsset, Vec<String>)> {
        link_transport_to_asset_with_options_on(
            &self.db_path,
            target_asset_id,
            transport_id,
            force_on_conflict,
            expected_identity_epoch,
            expected_source_identity_epoch,
        )
    }

    pub fn merge_assets(
        &self,
        target_asset_id: &str,
        source_asset_id: &str,
        force_on_conflict: bool,
        expected_identity_epoch: i64,
        expected_source_identity_epoch: Option<i64>,
    ) -> AppResult<ManagedAsset> {
        Ok(self
            .merge_assets_with_affected(
                target_asset_id,
                source_asset_id,
                force_on_conflict,
                expected_identity_epoch,
                expected_source_identity_epoch,
            )?
            .0)
    }

    pub fn merge_assets_with_affected(
        &self,
        target_asset_id: &str,
        source_asset_id: &str,
        force_on_conflict: bool,
        expected_identity_epoch: i64,
        expected_source_identity_epoch: Option<i64>,
    ) -> AppResult<(ManagedAsset, Vec<String>)> {
        merge_assets_with_affected_on(
            &self.db_path,
            target_asset_id,
            source_asset_id,
            force_on_conflict,
            expected_identity_epoch,
            expected_source_identity_epoch,
        )
    }

    pub fn split_asset_transport(
        &self,
        transport_id: &str,
        new_display_name: Option<&str>,
        expected_identity_epoch: i64,
    ) -> AppResult<(ManagedAsset, ManagedAsset)> {
        let (a, b, _) = self.split_asset_transport_with_affected(transport_id, new_display_name, expected_identity_epoch)?;
        Ok((a, b))
    }

    pub fn split_asset_transport_with_affected(
        &self,
        transport_id: &str,
        new_display_name: Option<&str>,
        expected_identity_epoch: i64,
    ) -> AppResult<(ManagedAsset, ManagedAsset, Vec<String>)> {
        split_asset_transport_with_affected_on(&self.db_path, transport_id, new_display_name, expected_identity_epoch)
    }

    pub fn delete_asset(
        &self,
        asset_id: &str,
        mode: AssetProfileDeleteMode,
        dependent_rdp: DependentRdpStrategy,
        expected_identity_epoch: i64,
    ) -> AppResult<(Vec<String>, Vec<String>)> {
        let mut conn = open_hardened_connection_v4(&self.db_path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_identity_epoch(&fetch_asset_on(&tx, asset_id)?, Some(expected_identity_epoch))?;
        let now = Utc::now().to_rfc3339();
        let res = delete_asset_on(&tx, asset_id, mode, dependent_rdp, &now)?;
        tx.commit()?;
        Ok(res)
    }
}
