//! Atomic transactional server profile creation and editing synchronized with Unified Assets.

use crate::error::{AppError, AppResult};
use crate::storage_schema::{map_server_row, ServerProfile, MAX_SERVERS};
use crate::storage_v3::{validate_server_notes, validate_server_ssh_options, ServerSshOptions, SERVER_SELECT_COLUMNS};
use crate::storage_v4::open_hardened_connection_v4;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

fn require_ssh_identity_on(conn: &Connection, identity_id: &str) -> AppResult<()> {
    let kind: Option<String> = conn
        .query_row("SELECT kind FROM identity_profiles WHERE id = ?1", params![identity_id], |r| r.get(0))
        .optional()?;
    if kind.as_deref() != Some("ssh") {
        return Err(AppError::bad_request("invalidIdentityProfile", "Selected identity profile does not exist or is not an SSH identity."));
    }
    Ok(())
}

/// Creates a server profile with its optional notes and SSH options in one `BEGIN IMMEDIATE`
/// transaction: a rejected field leaves no server or asset behind, and the profile and its asset
/// start at `generation = 1` and `identity_epoch = 1` with the asset carrying the notes.
pub fn add_server_atomic(
    db_path: &Path,
    display_name: &str,
    alias: &str,
    direct: Option<crate::ssh_discovery::DirectSshConfig>,
    notes: Option<&str>,
    ssh_options: Option<&ServerSshOptions>,
) -> AppResult<ServerProfile> {
    let (name, alias) = crate::storage_schema::validate_profile_input(display_name, alias)?;
    let direct = crate::storage_schema::validate_direct_opt(direct)?;
    let notes = notes.map(validate_server_notes).transpose()?.filter(|n| !n.is_empty());
    let opts = ssh_options.map(validate_server_ssh_options).transpose()?.unwrap_or_default();
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let count: i64 = tx.query_row("SELECT COUNT(*) FROM servers", [], |r| r.get(0))?;
    if count as usize >= MAX_SERVERS {
        return Err(AppError::conflict("profileLimit", "The maximum number of registered servers (128) has been reached."));
    }
    let dup: Option<String> = tx
        .query_row("SELECT id FROM servers WHERE lower(alias) = lower(?1)", params![&alias], |r| r.get(0))
        .optional()?;
    if dup.is_some() {
        return Err(AppError::conflict("duplicateAlias", "This OpenSSH alias is already registered."));
    }
    if let Some(ref identity_id) = opts.identity_profile_id {
        require_ssh_identity_on(&tx, identity_id)?;
    }
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    tx.execute(
        "INSERT INTO servers (id, display_name, alias, generation, policy_revision,
          access_view, access_guided, access_shell,
          direct_host, direct_user, direct_port, direct_identity_file, direct_proxy_jump,
          notes, close_on_exit, keepalive_interval, default_remote_dir, mac_address, identity_profile_id,
          created_at, updated_at)
         VALUES (?1, ?2, ?3, 1, 1, 1, 0, 0, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)",
        params![
            &id, &name, &alias, direct.as_ref().map(|d| d.host.as_str()), direct.as_ref().map(|d| d.user.as_str()),
            direct.as_ref().map(|d| i64::from(d.port)), direct.as_ref().and_then(|d| d.identity_file.as_deref()),
            direct.as_ref().and_then(|d| d.proxy_jump.as_deref()), notes, opts.close_on_exit,
            i64::from(opts.keepalive_interval), opts.default_remote_dir, opts.mac_address, opts.identity_profile_id, &now
        ],
    )?;
    tx.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES ('seeded_default', '1')", [])?;
    let select_sql = format!("SELECT {SERVER_SELECT_COLUMNS} FROM servers WHERE id = ?1");
    let created = tx.query_row(&select_sql, params![&id], map_server_row)?;
    crate::asset_model::create_asset_for_new_ssh_on(&tx, &created, &now)?;
    tx.commit()?;
    Ok(created)
}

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
    let clean_notes = notes.map(validate_server_notes).transpose()?;
    let clean_opts = ssh_options.map(validate_server_ssh_options).transpose()?;
    let mut conn = open_hardened_connection_v4(db_path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let select_sql = format!("SELECT {SERVER_SELECT_COLUMNS} FROM servers WHERE id = ?1");
    let current = tx
        .query_row(&select_sql, params![server_id], map_server_row)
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
    if let Some(identity_id) = clean_opts.as_ref().and_then(|o| o.identity_profile_id.as_deref()) {
        require_ssh_identity_on(&tx, identity_id)?;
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
