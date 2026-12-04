//! Atomic transactional server profile creation and editing synchronized with Unified Assets.

use crate::error::{AppError, AppResult};
use crate::storage_v4::open_hardened_connection_v4;
use rusqlite::{params, OptionalExtension};
use std::path::Path;

/// Atomically updates server routing/display name, optional notes, and optional SSH options in one
/// `BEGIN IMMEDIATE` transaction so `generation`/`identity_epoch` bump at most once.
#[allow(clippy::too_many_arguments)]
pub fn edit_server_atomic(
    db_path: &Path,
    server_id: &str,
    generation: i64,
    display_name: &str,
    alias: &str,
    direct: Option<crate::ssh_discovery::DirectSshConfig>,
    notes: Option<&str>,
    ssh_options: Option<&crate::storage_v3::ServerSshOptions>,
) -> AppResult<(crate::storage_schema::ServerProfile, bool, Vec<String>)> {
    let (name, alias) = crate::storage_schema::validate_profile_input(display_name, alias)?;
    let direct = crate::storage_schema::validate_direct_opt(direct)?;
    let clean_notes = notes.map(crate::storage_v3::validate_server_notes).transpose()?;
    let clean_opts = ssh_options.map(crate::storage_v3::validate_server_ssh_options).transpose()?;
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let select_sql = format!("SELECT {} FROM servers WHERE id = ?1", crate::storage_v3::SERVER_SELECT_COLUMNS);
    let current = tx
        .query_row(&select_sql, params![server_id], crate::storage_schema::map_server_row)
        .optional()?
        .ok_or_else(|| AppError::not_found("serverNotFound", "Server profile not found."))?;
    if current.generation != generation {
        return Err(AppError::conflict("staleGeneration", "The server profile has changed. Reload the server list."));
    }
    let dup: Option<String> = tx
        .query_row("SELECT id FROM servers WHERE lower(alias) = lower(?1) AND id != ?2", params![&alias, server_id], |r| r.get(0))
        .optional()?;
    if dup.is_some() {
        return Err(AppError::conflict("duplicateAlias", "This OpenSSH alias is already registered."));
    }
    if let Some(ref opts) = clean_opts {
        if let Some(ref id_ref) = opts.identity_profile_id {
            let kind: Option<String> = tx
                .query_row("SELECT kind FROM identity_profiles WHERE id = ?1", params![id_ref], |r| r.get(0))
                .optional()?;
            if kind.as_deref() != Some("ssh") {
                return Err(AppError::bad_request("invalidIdentityProfile", "Selected identity profile does not exist or is not an SSH identity."));
            }
        }
    }
    // OpenSSH matches Host aliases case-insensitively, so a case-only rename keeps the same target.
    let target_changed = !current.alias.eq_ignore_ascii_case(&alias)
        || current.direct != direct
        || clean_opts.as_ref().is_some_and(|o| o.identity_profile_id != current.ssh_options.identity_profile_id);
    let eff_notes: Option<String> = match clean_notes {
        Some(n) => if n.is_empty() { None } else { Some(n) },
        None => current.notes.clone(),
    };
    let eff_opts = clean_opts.unwrap_or(current.ssh_options.clone());
    let now = chrono::Utc::now().to_rfc3339();
    let rows = if target_changed {
        tx.execute(
            "UPDATE servers SET display_name=?1, alias=?2, generation=generation+1, policy_revision=policy_revision+1,
             access_guided=0, access_shell=0,
             target_host_key=NULL, target_machine_id=NULL, target_account=NULL, target_endpoint=NULL,
             direct_host=?3, direct_user=?4, direct_port=?5, direct_identity_file=?6, direct_proxy_jump=?7,
             notes=?8, close_on_exit=?9, keepalive_interval=?10, default_remote_dir=?11, mac_address=?12,
             identity_profile_id=?13, updated_at=?14 WHERE id=?15 AND generation=?16",
            params![
                &name, &alias, direct.as_ref().map(|d| d.host.as_str()), direct.as_ref().map(|d| d.user.as_str()),
                direct.as_ref().map(|d| i64::from(d.port)), direct.as_ref().and_then(|d| d.identity_file.as_deref()),
                direct.as_ref().and_then(|d| d.proxy_jump.as_deref()), eff_notes, eff_opts.close_on_exit,
                i64::from(eff_opts.keepalive_interval), eff_opts.default_remote_dir, eff_opts.mac_address,
                eff_opts.identity_profile_id, &now, server_id, generation
            ],
        )?
    } else {
        tx.execute(
            "UPDATE servers SET display_name=?1, notes=?2, close_on_exit=?3, keepalive_interval=?4,
             default_remote_dir=?5, mac_address=?6, identity_profile_id=?7, updated_at=?8, alias=?11
             WHERE id=?9 AND generation=?10",
            params![
                &name, eff_notes, eff_opts.close_on_exit, i64::from(eff_opts.keepalive_interval),
                eff_opts.default_remote_dir, eff_opts.mac_address, eff_opts.identity_profile_id, &now, server_id, generation,
                &alias
            ],
        )?
    };
    if rows != 1 {
        return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
    }
    let updated = tx
        .query_row(&select_sql, params![server_id], crate::storage_schema::map_server_row)
        .optional()?
        .ok_or_else(|| AppError::not_found("serverNotFound", "Server profile not found."))?;
    let affected_rdp = crate::asset_model::sync_ssh_transport_after_change_on(&tx, &updated, target_changed, &now)?;
    tx.commit()?;
    Ok((updated, target_changed, affected_rdp))
}
