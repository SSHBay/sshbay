//! Signed, strictly opt-in Tauri 2 application updater using GitHub Releases `latest.json`.
//! Automatic startup checks are OFF by default so zero background network calls happen without explicit opt-in.

use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::storage_v3::{get_meta_string, set_meta_string};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use tauri_plugin_updater::UpdaterExt;

pub const UPDATER_ENDPOINT: &str = "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateSettings {
    pub auto_check_updates: bool,
    pub current_version: String,
    pub last_checked_at: Option<String>,
    pub endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateCheckResult {
    pub status: String,
    pub available: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub published_at: Option<String>,
    pub notes: Option<String>,
    pub detail: String,
}

pub fn get_settings(db_path: &Path) -> AppResult<AppUpdateSettings> {
    let auto_raw = get_meta_string(db_path, "auto_check_updates")?;
    let last_checked_at = get_meta_string(db_path, "last_update_check_at")?;
    Ok(AppUpdateSettings {
        auto_check_updates: matches!(auto_raw.as_deref(), Some("true" | "1")),
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        last_checked_at,
        endpoint: UPDATER_ENDPOINT.to_string(),
    })
}

pub fn set_auto_check(db_path: &Path, enabled: bool) -> AppResult<AppUpdateSettings> {
    set_meta_string(db_path, "auto_check_updates", if enabled { "true" } else { "false" })?;
    get_settings(db_path)
}

pub async fn check_for_update(state: &AppState) -> AppResult<AppUpdateCheckResult> {
    let db_path = state.data_dir.join("control.sqlite3");
    let current = env!("CARGO_PKG_VERSION").to_string();
    let Some(handle) = state.app_handle.get() else {
        return Ok(AppUpdateCheckResult {
            status: "unavailable".into(),
            available: false,
            current_version: current,
            latest_version: None,
            published_at: None,
            notes: None,
            detail: "In-app updater requires the packaged Tauri desktop shell.".into(),
        });
    };

    let updater = handle
        .updater()
        .map_err(|e| AppError::unavailable("updaterInitFailed", format!("Could not initialize updater: {e}")))?;

    let checked_at = Utc::now().to_rfc3339();
    match updater.check().await {
        Ok(Some(update)) => {
            let _ = set_meta_string(&db_path, "last_update_check_at", &checked_at);
            Ok(AppUpdateCheckResult {
                status: "available".into(),
                available: true,
                current_version: current,
                latest_version: Some(update.version.clone()),
                published_at: update.date.map(|d| d.to_string()),
                notes: update.body.clone(),
                detail: format!("Signed release v{} is ready to download and verify.", update.version),
            })
        }
        Ok(None) => {
            let _ = set_meta_string(&db_path, "last_update_check_at", &checked_at);
            Ok(AppUpdateCheckResult {
                status: "up-to-date".into(),
                available: false,
                current_version: current.clone(),
                latest_version: Some(current.clone()),
                published_at: None,
                notes: None,
                detail: format!("You are running the latest SSHBay release (v{current})."),
            })
        }
        Err(err) => Ok(AppUpdateCheckResult {
            status: "unavailable".into(),
            available: false,
            current_version: current,
            latest_version: None,
            published_at: None,
            notes: None,
            detail: format!("Could not check GitHub Releases right now ({err})."),
        }),
    }
}

pub async fn install_update(state: &AppState) -> AppResult<Value> {
    let Some(handle) = state.app_handle.get().cloned() else {
        return Err(AppError::unavailable(
            "updaterUnavailable",
            "In-app update installation is only available inside the desktop app.",
        ));
    };
    let updater = handle
        .updater()
        .map_err(|e| AppError::unavailable("updaterInitFailed", format!("Could not initialize updater: {e}")))?;
    let Some(update) = updater
        .check()
        .await
        .map_err(|e| AppError::unavailable("updateCheckFailed", format!("Update check failed: {e}")))?
    else {
        return Ok(json!({ "installed": false, "detail": "SSHBay is already up to date." }));
    };

    let events = state.events_tx.clone();
    update
        .download_and_install(
            move |chunk, total| {
                let _ = events.send((
                    "app-update-progress".into(),
                    json!({ "chunkLength": chunk, "contentLength": total }),
                ));
            },
            || {},
        )
        .await
        .map_err(|e| AppError::unavailable("updateInstallFailed", format!("Signed update verification/install failed: {e}")))?;

    state.terminals.close_all();
    state.tunnels.stop_all();
    state.observations.disconnect_all();
    state.actions.cancel_all_reconcilers();
    let restart_handle = handle.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        restart_handle.restart();
    });

    Ok(json!({ "installed": true, "restarting": true }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Store;

    #[test]
    fn updater_defaults_to_opt_in_off_and_persists_toggle() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let _store = Store::open(&db).unwrap();

        let initial = get_settings(&db).unwrap();
        assert!(!initial.auto_check_updates);
        assert_eq!(initial.endpoint, UPDATER_ENDPOINT);

        let enabled = set_auto_check(&db, true).unwrap();
        assert!(enabled.auto_check_updates);

        let disabled = set_auto_check(&db, false).unwrap();
        assert!(!disabled.auto_check_updates);
    }
}
