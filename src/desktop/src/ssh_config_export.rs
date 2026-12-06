//! Opt-in managed OpenSSH drop-in configuration integration (`ADR-009` / `Decision 1A` / `WP-B9`).
//! Writes ONLY `~/.ssh/config.d/sshbay.conf` plus an explicit user-approved one-time top-of-file
//! `Include config.d/sshbay.conf` in `~/.ssh/config`, validated with `ssh -G` + automatic rollback.

use crate::acl::{
    check_regular_file, ensure_private_dir, is_reparse_point_meta, write_atomic_preserving_parent_acl,
};
use crate::error::{AppError, AppResult};
pub use crate::ssh_config_export_parse::ExportedHostSpec;
use crate::ssh_config_export_parse::{
    build_config_diff, build_export_specs, find_alias_conflicts, has_sshbay_include,
    insert_top_include, remove_sshbay_include, render_drop_in_config, scan_user_host_aliases,
    OpenSshAliasConflict,
};
pub use crate::ssh_config_export_verify::verify_effective_with_ssh_g;
use crate::storage::Store;
use crate::storage_v3::{get_meta_string, set_meta_string};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const META_SYNC_SHA_KEY: &str = "openssh_sync_sha256";
const WSL_ENV_NOTE: &str = "Applies only to Windows %USERPROFILE%\\.ssh (native Win32-OpenSSH). WSL distributions keep a separate ~/.ssh inside WSL.";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSshSyncStatus {
    pub ssh_dir_path: String,
    pub config_path: String,
    pub drop_in_path: String,
    pub include_present: bool,
    pub drop_in_exists: bool,
    pub synced_aliases: Vec<String>,
    pub direct_server_count: usize,
    pub external_modified: bool,
    pub last_synced_sha256: Option<String>,
    pub wsl_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSshSyncPreview {
    pub config_path: String,
    pub drop_in_path: String,
    pub needs_include_approval: bool,
    pub external_modified: bool,
    pub conflicts: Vec<OpenSshAliasConflict>,
    pub exported_aliases: Vec<String>,
    pub config_diff: String,
    pub drop_in_content: String,
    pub wsl_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSshSyncApplyResult {
    pub applied: bool,
    pub exported_aliases: Vec<String>,
    pub include_added: bool,
    pub backup_paths: Vec<String>,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSshSyncRemoveResult {
    pub removed_drop_in: bool,
    pub removed_include: bool,
    pub backup_path: Option<String>,
}

pub fn default_user_ssh_dir() -> AppResult<PathBuf> {
    let home = dirs::home_dir()
        .ok_or_else(|| AppError::unavailable("sshDirUnavailable", "Could not resolve user home directory."))?;
    Ok(home.join(".ssh"))
}

pub fn get_sync_status(store: &Store) -> AppResult<OpenSshSyncStatus> {
    let ssh_dir = default_user_ssh_dir()?;
    get_sync_status_in(&ssh_dir, store)
}

pub fn preview_sync(store: &Store) -> AppResult<OpenSshSyncPreview> {
    let ssh_dir = default_user_ssh_dir()?;
    preview_sync_in(&ssh_dir, store)
}

pub fn apply_sync(store: &Store, approve_include: bool, overwrite_external: bool) -> AppResult<OpenSshSyncApplyResult> {
    let ssh_dir = default_user_ssh_dir()?;
    apply_sync_in(&ssh_dir, store, approve_include, overwrite_external, verify_effective_with_ssh_g)
}

pub fn remove_sync(store: &Store, force_external: bool) -> AppResult<OpenSshSyncRemoveResult> {
    let ssh_dir = default_user_ssh_dir()?;
    remove_sync_in(&ssh_dir, store, force_external)
}

pub fn get_sync_status_in(ssh_dir: &Path, store: &Store) -> AppResult<OpenSshSyncStatus> {
    validate_ssh_paths_safe(ssh_dir)?;
    let config_path = ssh_dir.join("config");
    let drop_in_path = ssh_dir.join("config.d").join("sshbay.conf");
    let config_text = read_optional_file(&config_path)?;
    let drop_in_text = read_optional_file(&drop_in_path)?;
    let last_sha = get_meta_string(store.db_path(), META_SYNC_SHA_KEY)?
        .filter(|s| !s.trim().is_empty());
    let external_modified = is_externally_modified(drop_in_text.as_deref(), last_sha.as_deref());
    let synced_aliases = drop_in_text
        .as_deref()
        .map(extract_drop_in_aliases)
        .unwrap_or_default();
    let direct_server_count = store
        .list_servers()?
        .into_iter()
        .filter(|s| s.direct.is_some())
        .count();
    Ok(OpenSshSyncStatus {
        ssh_dir_path: ssh_dir.to_string_lossy().into_owned(),
        config_path: config_path.to_string_lossy().into_owned(),
        drop_in_path: drop_in_path.to_string_lossy().into_owned(),
        include_present: config_text.as_deref().is_some_and(has_sshbay_include),
        drop_in_exists: drop_in_text.is_some(),
        synced_aliases,
        direct_server_count,
        external_modified,
        last_synced_sha256: last_sha,
        wsl_note: WSL_ENV_NOTE.into(),
    })
}

pub fn preview_sync_in(ssh_dir: &Path, store: &Store) -> AppResult<OpenSshSyncPreview> {
    validate_ssh_paths_safe(ssh_dir)?;
    let config_path = ssh_dir.join("config");
    let drop_in_path = ssh_dir.join("config.d").join("sshbay.conf");
    let config_before = read_optional_file(&config_path)?.unwrap_or_default();
    let drop_in_before = read_optional_file(&drop_in_path)?;
    let last_sha = get_meta_string(store.db_path(), META_SYNC_SHA_KEY)?
        .filter(|s| !s.trim().is_empty());
    let external_modified = is_externally_modified(drop_in_before.as_deref(), last_sha.as_deref());

    let profiles = store.list_servers()?;
    let specs = build_export_specs(store.db_path(), &profiles)?;
    let user_scan = scan_user_host_aliases(ssh_dir)?;
    let conflicts = find_alias_conflicts(&specs, &user_scan);
    let needs_include_approval = !has_sshbay_include(&config_before);
    let config_after = insert_top_include(&config_before);
    let drop_in_content = render_drop_in_config(&specs);

    Ok(OpenSshSyncPreview {
        config_path: config_path.to_string_lossy().into_owned(),
        drop_in_path: drop_in_path.to_string_lossy().into_owned(),
        needs_include_approval,
        external_modified,
        conflicts,
        exported_aliases: specs.into_iter().map(|s| s.alias).collect(),
        config_diff: build_config_diff(&config_before, &config_after),
        drop_in_content,
        wsl_note: WSL_ENV_NOTE.into(),
    })
}

pub fn apply_sync_in<F>(
    ssh_dir: &Path,
    store: &Store,
    approve_include: bool,
    overwrite_external: bool,
    verify_fn: F,
) -> AppResult<OpenSshSyncApplyResult>
where
    F: Fn(&Path, &[ExportedHostSpec]) -> AppResult<()>,
{
    validate_ssh_paths_safe(ssh_dir)?;
    let config_path = ssh_dir.join("config");
    let drop_in_dir = ssh_dir.join("config.d");
    let drop_in_path = drop_in_dir.join("sshbay.conf");
    let config_before = read_optional_file(&config_path)?;
    let drop_in_before = read_optional_file(&drop_in_path)?;
    let last_sha = get_meta_string(store.db_path(), META_SYNC_SHA_KEY)?
        .filter(|s| !s.trim().is_empty());

    if is_externally_modified(drop_in_before.as_deref(), last_sha.as_deref()) && !overwrite_external {
        return Err(AppError::conflict(
            "externalConfigModified",
            "config.d/sshbay.conf was modified outside SSHBay. Confirm overwrite before applying.",
        ));
    }

    let profiles = store.list_servers()?;
    let specs = build_export_specs(store.db_path(), &profiles)?;
    let user_scan = scan_user_host_aliases(ssh_dir)?;
    let conflicts: Vec<String> = find_alias_conflicts(&specs, &user_scan)
        .into_iter()
        .map(|c| format!("{} (in {})", c.alias, c.source_file))
        .collect();
    if !conflicts.is_empty() {
        return Err(AppError::conflict(
            "aliasConflictInSshConfig",
            format!(
                "Refusing to shadow existing user OpenSSH host alias(es): {}. Rename the SSHBay profile handle first.",
                conflicts.join(", ")
            ),
        ));
    }

    let config_before_text = config_before.as_deref().unwrap_or("");
    let needs_include = !has_sshbay_include(config_before_text);
    if needs_include && !approve_include {
        return Err(AppError::bad_request(
            "includeApprovalRequired",
            "Explicit one-time approval is required before adding 'Include config.d/sshbay.conf' to ~/.ssh/config.",
        ));
    }

    let created_drop_in_dir = !drop_in_dir.exists();
    if !ssh_dir.exists() {
        ensure_private_dir(ssh_dir)?;
    }
    if created_drop_in_dir {
        ensure_private_dir(&drop_in_dir)?;
    }

    let mut backup_paths = Vec::new();
    if let Some(ref prev_drop_in) = drop_in_before {
        let bak = drop_in_dir.join("sshbay.conf.bak");
        write_atomic_preserving_parent_acl(&bak, prev_drop_in.as_bytes())?;
        backup_paths.push(bak.to_string_lossy().into_owned());
    }
    if needs_include {
        if let Some(ref prev_cfg) = config_before {
            let bak = ssh_dir.join("config.sshbay.bak");
            write_atomic_preserving_parent_acl(&bak, prev_cfg.as_bytes())?;
            backup_paths.push(bak.to_string_lossy().into_owned());
        }
    }

    let drop_in_content = render_drop_in_config(&specs);
    let new_sha = sha256_hex(drop_in_content.as_bytes());
    write_atomic_preserving_parent_acl(&drop_in_path, drop_in_content.as_bytes())?;
    if needs_include {
        let next_cfg = insert_top_include(config_before_text);
        if let Err(err) = write_atomic_preserving_parent_acl(&config_path, next_cfg.as_bytes()) {
            rollback_files(&drop_in_path, drop_in_before.as_deref(), &config_path, config_before.as_deref(), false, created_drop_in_dir);
            return Err(err);
        }
    }

    if let Err(err) = verify_fn(&config_path, &specs) {
        rollback_files(
            &drop_in_path,
            drop_in_before.as_deref(),
            &config_path,
            config_before.as_deref(),
            needs_include,
            created_drop_in_dir,
        );
        return Err(err);
    }

    if let Err(err) = set_meta_string(store.db_path(), META_SYNC_SHA_KEY, &new_sha) {
        rollback_files(
            &drop_in_path,
            drop_in_before.as_deref(),
            &config_path,
            config_before.as_deref(),
            needs_include,
            created_drop_in_dir,
        );
        return Err(err);
    }
    Ok(OpenSshSyncApplyResult {
        applied: true,
        exported_aliases: specs.into_iter().map(|s| s.alias).collect(),
        include_added: needs_include,
        backup_paths,
        sha256: new_sha,
    })
}

pub fn remove_sync_in(ssh_dir: &Path, store: &Store, force_external: bool) -> AppResult<OpenSshSyncRemoveResult> {
    validate_ssh_paths_safe(ssh_dir)?;
    let config_path = ssh_dir.join("config");
    let drop_in_dir = ssh_dir.join("config.d");
    let drop_in_path = drop_in_dir.join("sshbay.conf");
    let drop_in_before = read_optional_file(&drop_in_path)?;
    let last_sha = get_meta_string(store.db_path(), META_SYNC_SHA_KEY)?
        .filter(|s| !s.trim().is_empty());
    let ext_modified = is_externally_modified(drop_in_before.as_deref(), last_sha.as_deref());
    if ext_modified && !force_external {
        return Err(AppError::conflict(
            "externalConfigModified",
            "config.d/sshbay.conf was modified outside SSHBay. Confirm removal before deleting it.",
        ));
    }

    let mut removed_include = false;
    let mut backup_path = None;
    if let Some(cfg_before) = read_optional_file(&config_path)? {
        let (cfg_after, changed) = remove_sshbay_include(&cfg_before);
        if changed {
            let bak = ssh_dir.join("config.sshbay.bak");
            write_atomic_preserving_parent_acl(&bak, cfg_before.as_bytes())?;
            backup_path = Some(bak.to_string_lossy().into_owned());
            write_atomic_preserving_parent_acl(&config_path, cfg_after.as_bytes())?;
            removed_include = true;
        }
    }
    let removed_drop_in = if drop_in_path.exists() {
        check_regular_file(&drop_in_path)?;
        if ext_modified {
            if let Some(ref prev_drop_in) = drop_in_before {
                let drop_bak = drop_in_dir.join("sshbay.conf.bak");
                write_atomic_preserving_parent_acl(&drop_bak, prev_drop_in.as_bytes())?;
                if backup_path.is_none() {
                    backup_path = Some(drop_bak.to_string_lossy().into_owned());
                }
            }
        }
        fs::remove_file(&drop_in_path)?;
        true
    } else {
        false
    };
    set_meta_string(store.db_path(), META_SYNC_SHA_KEY, "")?;
    Ok(OpenSshSyncRemoveResult {
        removed_drop_in,
        removed_include,
        backup_path,
    })
}

fn rollback_files(
    drop_in_path: &Path,
    drop_in_before: Option<&str>,
    config_path: &Path,
    config_before: Option<&str>,
    config_was_written: bool,
    created_drop_in_dir: bool,
) {
    match drop_in_before {
        Some(prev) => { let _ = write_atomic_preserving_parent_acl(drop_in_path, prev.as_bytes()); }
        None => {
            let _ = fs::remove_file(drop_in_path);
            if created_drop_in_dir {
                if let Some(dir) = drop_in_path.parent() {
                    let _ = fs::remove_dir(dir);
                }
            }
        }
    }
    if config_was_written {
        match config_before {
            Some(prev) => { let _ = write_atomic_preserving_parent_acl(config_path, prev.as_bytes()); }
            None => { let _ = fs::remove_file(config_path); }
        }
    }
}

fn validate_ssh_paths_safe(ssh_dir: &Path) -> AppResult<()> {
    for dir in [ssh_dir, &ssh_dir.join("config.d")] {
        match fs::symlink_metadata(dir) {
            Ok(meta) if !meta.is_dir() || is_reparse_point_meta(&meta) => {
                return Err(AppError::forbidden(
                    "unsafeSshConfigPath",
                    format!("Refusing symlink/junction or non-directory at {}.", dir.display()),
                ));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    for file in [
        ssh_dir.join("config"),
        ssh_dir.join("config.sshbay.bak"),
        ssh_dir.join("config.d").join("sshbay.conf"),
        ssh_dir.join("config.d").join("sshbay.conf.bak"),
    ] {
        check_regular_file(&file).map_err(|_| {
            AppError::forbidden(
                "unsafeSshConfigPath",
                format!("Refusing symlink/junction or special file at {}.", file.display()),
            )
        })?;
    }
    Ok(())
}

fn read_optional_file(path: &Path) -> AppResult<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() || is_reparse_point_meta(&meta) {
                return Err(AppError::forbidden("unsafeSshConfigPath", "Unsafe OpenSSH config file."));
            }
            if meta.len() > 1_048_576 {
                return Err(AppError::bad_request("sshConfigTooLarge", "OpenSSH config file exceeds 1 MiB safety limit."));
            }
            Ok(Some(fs::read_to_string(path)?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn is_externally_modified(drop_in_text: Option<&str>, last_sha: Option<&str>) -> bool {
    let Some(text) = drop_in_text else { return false };
    let current = sha256_hex(text.as_bytes());
    match last_sha {
        Some(prev) => !prev.eq_ignore_ascii_case(&current),
        None => true,
    }
}

fn extract_drop_in_aliases(drop_in_text: &str) -> Vec<String> {
    drop_in_text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("Host ").map(|a| a.trim().to_string()))
        .filter(|a| !a.is_empty())
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}
