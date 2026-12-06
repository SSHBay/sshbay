//! Per-server SSH authentication mode and file-transfer protocol preferences (`ADR-010`).
//! Persisted in SQLite `app_meta` maps (`ssh_auth_modes_v1`, `transfer_protocols_v1`) so
//! `PRAGMA user_version = 4` core DDL and OSS <-> Pro round-trips remain unchanged.

use crate::error::{AppError, AppResult};
use crate::ssh::REQUIRED_OPTIONS;
use crate::storage_v3::open_hardened_connection;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

pub const META_SSH_AUTH_MODES: &str = "ssh_auth_modes_v1";
pub const META_TRANSFER_PROTOCOLS: &str = "transfer_protocols_v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SshAuthMode {
    #[default]
    Auto,
    PublicKey,
    Agent,
    Password,
    KeyboardInteractive,
}

impl SshAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::PublicKey => "publicKey",
            Self::Agent => "agent",
            Self::Password => "password",
            Self::KeyboardInteractive => "keyboardInteractive",
        }
    }

    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim() {
            "auto" => Ok(Self::Auto),
            "publicKey" => Ok(Self::PublicKey),
            "agent" => Ok(Self::Agent),
            "password" => Ok(Self::Password),
            "keyboardInteractive" => Ok(Self::KeyboardInteractive),
            _ => Err(AppError::bad_request(
                "invalidAuthMode",
                "SSH authentication mode must be auto, publicKey, agent, password, or keyboardInteractive.",
            )),
        }
    }

    pub fn is_interactive_primary(self) -> bool {
        matches!(self, Self::Password | Self::KeyboardInteractive)
    }

    pub fn allows_interactive_tty(self) -> bool {
        matches!(self, Self::Auto | Self::Password | Self::KeyboardInteractive)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransferProtocolPref {
    #[default]
    AutoSftp,
    SftpOnly,
    LegacyScp,
}

impl TransferProtocolPref {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoSftp => "autoSftp",
            Self::SftpOnly => "sftpOnly",
            Self::LegacyScp => "legacyScp",
        }
    }

    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim() {
            "autoSftp" => Ok(Self::AutoSftp),
            "sftpOnly" => Ok(Self::SftpOnly),
            "legacyScp" => Ok(Self::LegacyScp),
            _ => Err(AppError::bad_request(
                "invalidTransferProtocol",
                "Transfer protocol must be autoSftp, sftpOnly, or legacyScp.",
            )),
        }
    }
}

/// Builds hardened OpenSSH `-o` options for an interactive ConPTY terminal session.
/// Preserves strict host-key verification, zero agent/X11 forwarding, no ControlMaster,
/// and no local commands while differentiating `Agent` (agent-only, `IdentityFile=none`),
/// `PublicKey`, `Password`, `KeyboardInteractive`, and `Auto`.
pub fn build_interactive_pty_ssh_options(mode: SshAuthMode) -> Vec<&'static str> {
    let mut opts = Vec::with_capacity(REQUIRED_OPTIONS.len() + 3);
    for &opt in REQUIRED_OPTIONS {
        let mapped = match opt {
            "RequestTTY=no" => "RequestTTY=force",
            "StdinNull=yes" => "StdinNull=no",
            "BatchMode=yes" if mode.allows_interactive_tty() => "BatchMode=no",
            "PasswordAuthentication=no" if mode.allows_interactive_tty() => "PasswordAuthentication=yes",
            "KbdInteractiveAuthentication=no" if mode.allows_interactive_tty() => "KbdInteractiveAuthentication=yes",
            "PreferredAuthentications=publickey" => match mode {
                SshAuthMode::PublicKey | SshAuthMode::Agent => "PreferredAuthentications=publickey",
                SshAuthMode::Password => "PreferredAuthentications=password,keyboard-interactive,publickey",
                SshAuthMode::KeyboardInteractive => "PreferredAuthentications=keyboard-interactive,password,publickey",
                SshAuthMode::Auto => "PreferredAuthentications=publickey,keyboard-interactive,password",
            },
            other => other,
        };
        opts.push(mapped);
    }
    if mode == SshAuthMode::Agent {
        opts.push("IdentityFile=none");
        opts.push("IdentitiesOnly=no");
    }
    if mode.allows_interactive_tty() {
        opts.push("NumberOfPasswordPrompts=3");
    }
    opts
}

pub fn load_server_auth_modes(db_path: &Path) -> AppResult<BTreeMap<String, SshAuthMode>> {
    load_meta_map(db_path, META_SSH_AUTH_MODES)
}

pub fn get_server_auth_mode(db_path: &Path, server_id: &str) -> AppResult<SshAuthMode> {
    let map = load_server_auth_modes(db_path)?;
    Ok(map.get(server_id).copied().unwrap_or_default())
}

pub fn set_server_auth_mode(db_path: &Path, server_id: &str, mode: SshAuthMode) -> AppResult<SshAuthMode> {
    update_server_meta_map(db_path, META_SSH_AUTH_MODES, server_id, mode)?;
    Ok(mode)
}

pub fn load_server_transfer_protocols(db_path: &Path) -> AppResult<BTreeMap<String, TransferProtocolPref>> {
    load_meta_map(db_path, META_TRANSFER_PROTOCOLS)
}

pub fn get_server_transfer_protocol(db_path: &Path, server_id: &str) -> AppResult<TransferProtocolPref> {
    let map = load_server_transfer_protocols(db_path)?;
    Ok(map.get(server_id).copied().unwrap_or_default())
}

pub fn set_server_transfer_protocol(
    db_path: &Path,
    server_id: &str,
    pref: TransferProtocolPref,
) -> AppResult<TransferProtocolPref> {
    update_server_meta_map(db_path, META_TRANSFER_PROTOCOLS, server_id, pref)?;
    Ok(pref)
}

pub fn remove_server_ux_prefs_on(conn: &Connection, server_id: &str) -> AppResult<()> {
    remove_from_meta_map(conn, META_SSH_AUTH_MODES, server_id)?;
    remove_from_meta_map(conn, META_TRANSFER_PROTOCOLS, server_id)?;
    Ok(())
}

pub fn remove_server_ux_prefs(db_path: &Path, server_id: &str) -> AppResult<()> {
    let mut conn = open_hardened_connection(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    remove_server_ux_prefs_on(&tx, server_id)?;
    tx.commit()?;
    Ok(())
}

fn load_meta_map<V>(db_path: &Path, meta_key: &str) -> AppResult<BTreeMap<String, V>>
where
    V: for<'de> Deserialize<'de>,
{
    let conn = open_hardened_connection(db_path)?;
    let raw: Option<String> = conn
        .query_row("SELECT value FROM app_meta WHERE key = ?1", params![meta_key], |r| r.get(0))
        .optional()?;
    let Some(json_str) = raw else {
        return Ok(BTreeMap::new());
    };
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&json_str) else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if let Ok(parsed) = serde_json::from_value::<V>(v) {
            out.insert(k, parsed);
        }
    }
    Ok(out)
}

fn read_raw_meta_object(conn: &Connection, meta_key: &str) -> AppResult<Map<String, Value>> {
    let raw: Option<String> = conn
        .query_row("SELECT value FROM app_meta WHERE key = ?1", params![meta_key], |r| r.get(0))
        .optional()?;
    let Some(json_str) = raw else {
        return Ok(Map::new());
    };
    match serde_json::from_str::<Value>(&json_str) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(AppError::internal(format!(
            "Stored app_meta entry '{meta_key}' is corrupt and was not overwritten."
        ))),
    }
}

fn update_server_meta_map<V>(db_path: &Path, meta_key: &str, server_id: &str, value: V) -> AppResult<()>
where
    V: Serialize,
{
    let mut conn = open_hardened_connection(db_path)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let exists: Option<i64> = tx
        .query_row("SELECT 1 FROM servers WHERE id = ?1", params![server_id], |r| r.get(0))
        .optional()?;
    if exists.is_none() {
        return Err(AppError::not_found("serverNotFound", "Server profile not found."));
    }
    let mut map = read_raw_meta_object(&tx, meta_key)?;
    let encoded_val = serde_json::to_value(value)
        .map_err(|e| AppError::internal(format!("Failed encoding app_meta value: {e}")))?;
    map.insert(server_id.to_string(), encoded_val);
    let encoded = serde_json::to_string(&Value::Object(map))
        .map_err(|e| AppError::internal(format!("Failed encoding app_meta map: {e}")))?;
    tx.execute(
        "INSERT OR REPLACE INTO app_meta (key, value) VALUES (?1, ?2)",
        params![meta_key, encoded],
    )?;
    tx.commit()?;
    Ok(())
}

fn remove_from_meta_map(conn: &Connection, meta_key: &str, server_id: &str) -> AppResult<()> {
    let raw: Option<String> = conn
        .query_row("SELECT value FROM app_meta WHERE key = ?1", params![meta_key], |r| r.get(0))
        .optional()?;
    let Some(json_str) = raw else { return Ok(()) };
    let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(&json_str) else {
        return Ok(());
    };
    if map.remove(server_id).is_some() {
        let encoded = serde_json::to_string(&Value::Object(map))
            .map_err(|e| AppError::internal(format!("Failed encoding app_meta map: {e}")))?;
        conn.execute(
            "INSERT OR REPLACE INTO app_meta (key, value) VALUES (?1, ?2)",
            params![meta_key, encoded],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset_model::{AssetProfileDeleteMode, DependentRdpStrategy};
    use crate::asset_store::AssetStore;
    use crate::storage::Store;

    #[test]
    fn interactive_pty_options_preserve_security_invariants_and_differentiate_agent() {
        for mode in [
            SshAuthMode::Auto,
            SshAuthMode::PublicKey,
            SshAuthMode::Agent,
            SshAuthMode::Password,
            SshAuthMode::KeyboardInteractive,
        ] {
            let opts = build_interactive_pty_ssh_options(mode);
            assert!(opts.contains(&"StrictHostKeyChecking=yes"));
            assert!(opts.contains(&"ForwardAgent=no"));
            assert!(opts.contains(&"ForwardX11=no"));
            assert!(opts.contains(&"ClearAllForwardings=yes"));
            assert!(opts.contains(&"PermitLocalCommand=no"));
            assert!(opts.contains(&"ControlMaster=no"));
            assert!(opts.contains(&"RequestTTY=force"));
            assert!(opts.contains(&"StdinNull=no"));
        }

        let pk = build_interactive_pty_ssh_options(SshAuthMode::PublicKey);
        assert!(pk.contains(&"BatchMode=yes") && !pk.contains(&"IdentityFile=none"));

        let agent = build_interactive_pty_ssh_options(SshAuthMode::Agent);
        assert!(agent.contains(&"BatchMode=yes") && agent.contains(&"IdentityFile=none"));

        let pw = build_interactive_pty_ssh_options(SshAuthMode::Password);
        assert!(pw.contains(&"BatchMode=no") && pw.contains(&"PasswordAuthentication=yes"));
        assert!(pw.contains(&"NumberOfPasswordPrompts=3"));
    }

    #[test]
    fn auth_mode_and_protocol_preserve_unknown_entries_and_clean_up_on_delete() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("control.sqlite3")).unwrap();
        let srv1 = store.add_server("OVH VPS", "ovh-vps").unwrap();
        let srv2 = store.add_server("Asset VPS", "asset-vps").unwrap();

        // Inject a future unknown variant for another server; updating srv1 must preserve it.
        crate::storage_v3::set_meta_string(
            store.db_path(),
            META_SSH_AUTH_MODES,
            r#"{"future-srv":"fido2Touch"}"#,
        )
        .unwrap();
        set_server_auth_mode(store.db_path(), &srv1.id, SshAuthMode::Password).unwrap();
        set_server_transfer_protocol(store.db_path(), &srv1.id, TransferProtocolPref::LegacyScp).unwrap();
        let raw = crate::storage_v3::get_meta_string(store.db_path(), META_SSH_AUTH_MODES)
            .unwrap()
            .unwrap();
        assert!(raw.contains("future-srv") && raw.contains("fido2Touch"));

        // Corrupt non-object JSON fails closed instead of wiping.
        crate::storage_v3::set_meta_string(store.db_path(), META_TRANSFER_PROTOCOLS, "not-json").unwrap();
        assert!(set_server_transfer_protocol(store.db_path(), &srv1.id, TransferProtocolPref::SftpOnly).is_err());
        crate::storage_v3::set_meta_string(store.db_path(), META_TRANSFER_PROTOCOLS, "{}").unwrap();

        // Transactional server delete cleans up app_meta entries.
        set_server_transfer_protocol(store.db_path(), &srv1.id, TransferProtocolPref::LegacyScp).unwrap();
        store.delete_server_with_strategy(&srv1.id, srv1.generation, DependentRdpStrategy::BlockIfDependent).unwrap();
        assert!(!load_server_auth_modes(store.db_path()).unwrap().contains_key(&srv1.id));
        assert!(!load_server_transfer_protocols(store.db_path()).unwrap().contains_key(&srv1.id));

        // Asset DeleteProfiles also cleans up app_meta entries.
        set_server_auth_mode(store.db_path(), &srv2.id, SshAuthMode::Agent).unwrap();
        let asset_store = AssetStore::open(store.db_path()).unwrap();
        let asset = asset_store.get_asset_for_server(&srv2.id).unwrap();
        asset_store
            .delete_asset(
                &asset.id,
                AssetProfileDeleteMode::DeleteProfiles,
                DependentRdpStrategy::BlockIfDependent,
                asset.identity_epoch,
            )
            .unwrap();
        assert!(!load_server_auth_modes(store.db_path()).unwrap().contains_key(&srv2.id));
    }
}
