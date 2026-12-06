//! SQLite-backed Saved Command Snippets, Server Environment Tags, and Local Alert Thresholds.

use crate::error::{AppError, AppResult};
use chrono::{SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn is_unsafe_snippet_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
        )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandSnippet {
    pub id: String,
    pub title: String,
    pub category: String,
    pub command: String,
    pub builtin: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertThresholds {
    pub cpu_percent: u8,
    pub memory_percent: u8,
    pub disk_percent: u8,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            cpu_percent: 90,
            memory_percent: 90,
            disk_percent: 85,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelPreset {
    pub id: String,
    pub server_id: String,
    pub label: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub mode: String,
}

const MAX_PRESETS_PER_SERVER: i64 = 32;
pub const MAX_CUSTOM_SNIPPETS: usize = 200;

pub struct WorkspacePrefs {
    db_path: PathBuf,
}

pub fn ensure_snippets_schema(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS snippets (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            command TEXT NOT NULL,
            builtin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS server_tags (
            server_id TEXT PRIMARY KEY,
            tag TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tunnel_presets (
            id TEXT PRIMARY KEY,
            server_id TEXT NOT NULL,
            label TEXT NOT NULL,
            local_port INTEGER NOT NULL,
            remote_host TEXT NOT NULL,
            remote_port INTEGER NOT NULL,
            mode TEXT NOT NULL DEFAULT 'local',
            created_at TEXT NOT NULL
        );",
    )?;
    seed_builtin_snippets_on(conn)
}

fn seed_builtin_snippets_on(conn: &Connection) -> AppResult<()> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM snippets", [], |r| r.get(0))?;
    if count > 0 {
        return Ok(());
    }
    let defaults = [
        ("builtin-disk", "Largest directories in /var", "Storage", "du -xh --max-depth=2 /var 2>/dev/null | sort -hr | head -n 15"),
        ("builtin-ports", "Listening TCP/UDP sockets", "Network", "ss -tulnp"),
        ("builtin-errors", "Recent systemd errors (24h)", "Logs", "journalctl -p err --since '24 hours ago' --no-pager | tail -n 50"),
        ("builtin-docker", "Docker disk usage summary", "Docker", "docker system df"),
        ("builtin-mem", "Top 15 memory processes", "Resources", "ps -eo pid,user,%mem,%cpu,comm --sort=-%mem | head -n 16"),
        ("builtin-auth", "Recent SSH logins", "Security", "last -n 15"),
    ];
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    for (id, title, cat, cmd) in defaults {
        conn.execute(
            "INSERT OR IGNORE INTO snippets (id, title, category, command, builtin, created_at) VALUES (?1, ?2, ?3, ?4, 1, ?5)",
            params![id, title, cat, cmd, now],
        )?;
    }
    Ok(())
}

impl WorkspacePrefs {
    pub fn open(db_path: impl AsRef<Path>) -> AppResult<Self> {
        let path = db_path.as_ref().to_path_buf();
        crate::storage_v4::ensure_v4_initialized(&path)?;
        let prefs = Self { db_path: path };
        let conn = prefs.conn()?;
        ensure_snippets_schema(&conn)?;
        Ok(prefs)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn conn(&self) -> AppResult<crate::storage_backup::ManagedConn> {
        crate::storage_v3::open_hardened_connection(&self.db_path)
    }

    pub fn list_snippets(&self) -> AppResult<Vec<CommandSnippet>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT id, title, category, command, builtin FROM snippets ORDER BY builtin DESC, category ASC, title ASC")?;
        let rows = stmt.query_map([], |r| {
            Ok(CommandSnippet {
                id: r.get(0)?,
                title: r.get(1)?,
                category: r.get(2)?,
                command: r.get(3)?,
                builtin: r.get::<_, i32>(4)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn save_snippet(&self, title: &str, category: &str, command: &str) -> AppResult<CommandSnippet> {
        let title = title.trim();
        let category = category.trim();
        let command = command.trim();
        if title.is_empty() || title.len() > 80 || title.chars().any(is_unsafe_snippet_char) {
            return Err(AppError::bad_request("invalidSnippet", "Enter a snippet title (1-80 characters, single line)."));
        }
        if command.is_empty()
            || command.len() > 1024
            || command.chars().any(|c| c != '\t' && is_unsafe_snippet_char(c))
        {
            return Err(AppError::bad_request(
                "invalidSnippet",
                "Enter a single-line command (1-1024 characters) without newlines or control characters.",
            ));
        }
        let cat_owned: String = if category.is_empty() {
            "Custom".into()
        } else {
            category.chars().filter(|c| !is_unsafe_snippet_char(*c)).take(32).collect()
        };
        let cat = if cat_owned.is_empty() { "Custom" } else { cat_owned.as_str() };
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let conn = self.conn()?;
        let custom_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM snippets WHERE builtin = 0",
            [],
            |r| r.get(0),
        )?;
        if custom_count >= MAX_CUSTOM_SNIPPETS as i64 {
            return Err(AppError::conflict(
                "snippetLimit",
                "Up to 200 custom snippets are allowed.",
            ));
        }
        conn.execute(
            "INSERT INTO snippets (id, title, category, command, builtin, created_at) VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            params![&id, title, cat, command, now],
        )?;
        Ok(CommandSnippet {
            id,
            title: title.into(),
            category: cat.into(),
            command: command.into(),
            builtin: false,
        })
    }

    pub fn delete_snippet(&self, id: &str) -> AppResult<()> {
        let conn = self.conn()?;
        let builtin: Option<i32> = conn
            .query_row("SELECT builtin FROM snippets WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        match builtin {
            None => return Err(AppError::not_found("snippetNotFound", "Snippet not found.")),
            Some(v) if v != 0 => {
                return Err(AppError::forbidden(
                    "builtinSnippetImmutable",
                    "Built-in snippets cannot be modified or deleted.",
                ));
            }
            Some(_) => {}
        }
        conn.execute("DELETE FROM snippets WHERE id = ?1 AND builtin = 0", params![id])?;
        Ok(())
    }

    pub fn update_snippet(&self, id: &str, title: &str, category: &str, command: &str) -> AppResult<CommandSnippet> {
        let title = title.trim();
        let command = command.trim();
        if title.is_empty() || title.len() > 80 || title.chars().any(is_unsafe_snippet_char) {
            return Err(AppError::bad_request("invalidSnippet", "Enter a snippet title (1-80 characters, single line)."));
        }
        if command.is_empty() || command.len() > 1024 || command.chars().any(|c| c != '\t' && is_unsafe_snippet_char(c)) {
            return Err(AppError::bad_request("invalidSnippet", "Enter a single-line command (1-1024 characters) without newlines."));
        }
        let cat_clean: String = category.trim().chars().filter(|c| !is_unsafe_snippet_char(*c)).take(32).collect();
        let cat = if cat_clean.is_empty() { "Custom".to_string() } else { cat_clean };
        let conn = self.conn()?;
        let builtin: Option<i32> = conn
            .query_row("SELECT builtin FROM snippets WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        match builtin {
            None => return Err(AppError::not_found("snippetNotFound", "Custom snippet not found.")),
            Some(v) if v != 0 => {
                return Err(AppError::forbidden(
                    "builtinSnippetImmutable",
                    "Built-in snippets cannot be modified or deleted.",
                ));
            }
            Some(_) => {}
        }
        conn.execute(
            "UPDATE snippets SET title = ?1, category = ?2, command = ?3 WHERE id = ?4 AND builtin = 0",
            params![title, &cat, command, id],
        )?;
        Ok(CommandSnippet { id: id.into(), title: title.into(), category: cat, command: command.into(), builtin: false })
    }

    pub fn get_thresholds(&self) -> AppResult<AlertThresholds> {
        let conn = self.conn()?;
        let raw: Option<String> = conn
            .query_row("SELECT value FROM app_meta WHERE key = 'alert_thresholds'", [], |r| r.get(0))
            .optional()?;
        Ok(raw.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default())
    }

    pub fn set_thresholds(&self, t: AlertThresholds) -> AppResult<AlertThresholds> {
        let clean = AlertThresholds {
            cpu_percent: t.cpu_percent.clamp(50, 100),
            memory_percent: t.memory_percent.clamp(50, 100),
            disk_percent: t.disk_percent.clamp(50, 100),
        };
        let conn = self.conn()?;
        let json = serde_json::to_string(&clean).map_err(|e| AppError::internal(e.to_string()))?;
        conn.execute(
            "INSERT OR REPLACE INTO app_meta (key, value) VALUES ('alert_thresholds', ?1)",
            params![json],
        )?;
        Ok(clean)
    }

    pub fn list_tags(&self) -> AppResult<HashMap<String, String>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT server_id, tag FROM server_tags")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut map = HashMap::new();
        for r in rows {
            let (k, v) = r?;
            map.insert(k, v);
        }
        Ok(map)
    }

    pub fn set_tag(&self, server_id: &str, tag: &str) -> AppResult<HashMap<String, String>> {
        let clean = tag.trim();
        let conn = self.conn()?;
        if clean.is_empty() {
            conn.execute("DELETE FROM server_tags WHERE server_id = ?1", params![server_id])?;
        } else {
            let bounded: String = clean.chars().filter(|c| !c.is_control()).take(24).collect();
            conn.execute(
                "INSERT OR REPLACE INTO server_tags (server_id, tag) VALUES (?1, ?2)",
                params![server_id, bounded],
            )?;
        }
        self.list_tags()
    }

    pub fn list_tunnel_presets(&self, server_id: Option<&str>) -> AppResult<Vec<TunnelPreset>> {
        let conn = self.conn()?;
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<TunnelPreset> {
            Ok(TunnelPreset {
                id: r.get(0)?,
                server_id: r.get(1)?,
                label: r.get(2)?,
                local_port: r.get(3)?,
                remote_host: r.get(4)?,
                remote_port: r.get(5)?,
                mode: r.get(6)?,
            })
        };
        let mut out = Vec::new();
        if let Some(sid) = server_id {
            let mut stmt = conn.prepare(
                "SELECT id, server_id, label, local_port, remote_host, remote_port, COALESCE(mode, 'local') FROM tunnel_presets
                 WHERE server_id = ?1 ORDER BY created_at ASC, id ASC",
            )?;
            for r in stmt.query_map(params![sid], map_row)? {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, server_id, label, local_port, remote_host, remote_port, COALESCE(mode, 'local') FROM tunnel_presets
                 ORDER BY created_at ASC, id ASC",
            )?;
            for r in stmt.query_map([], map_row)? {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn save_tunnel_preset(
        &self,
        server_id: &str,
        local_port: u16,
        remote_host: &str,
        remote_port: u16,
        label: &str,
        mode: &str,
    ) -> AppResult<TunnelPreset> {
        let mode = crate::tunnels::normalize_tunnel_mode(mode)?;
        if mode == "remote" {
            if local_port == 0 {
                return Err(AppError::bad_request("invalidPort", "Local target port must be between 1 and 65535."));
            }
            if remote_port < 1024 {
                return Err(AppError::bad_request("invalidPort", "Remote bind port must be between 1024 and 65535."));
            }
        } else {
            if local_port < 1024 {
                return Err(AppError::bad_request("invalidPort", "Local tunnel port must be between 1024 and 65535."));
            }
            if mode == "local" && remote_port == 0 {
                return Err(AppError::bad_request("invalidPort", "Remote port must be between 1 and 65535."));
            }
        }
        let clean_host = if mode == "dynamic" {
            "socks5".to_string()
        } else {
            let trimmed = remote_host.trim();
            if trimmed.is_empty() || !crate::ssh::is_valid_host(trimmed) {
                return Err(AppError::bad_request("invalidHost", "Enter a valid host (e.g. 127.0.0.1)."));
            }
            if mode == "remote" && !matches!(trimmed, "127.0.0.1" | "localhost") {
                return Err(AppError::bad_request(
                    "unsafeRemoteTarget",
                    "Remote (-R) tunnel presets may only forward to 127.0.0.1 or localhost.",
                ));
            }
            trimmed.to_string()
        };
        let clean_rport = if mode == "dynamic" { 0 } else { remote_port };
        let cleaned: String = label.trim().chars().filter(|c| !c.is_control()).take(60).collect();
        let label = if cleaned.is_empty() {
            match mode {
                "dynamic" => format!("SOCKS5 127.0.0.1:{local_port}"),
                "remote" => format!("Remote 127.0.0.1:{clean_rport} -> {clean_host}:{local_port}"),
                _ => format!("127.0.0.1:{local_port} -> {clean_host}:{clean_rport}"),
            }
        } else {
            cleaned
        };
        let conn = self.conn()?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM tunnel_presets WHERE server_id = ?1", params![server_id], |r| r.get(0))?;
        if count >= MAX_PRESETS_PER_SERVER {
            return Err(AppError::conflict("presetLimit", "Up to 32 tunnel presets per server are allowed."));
        }
        let dup: Option<String> = conn
            .query_row(
                "SELECT id FROM tunnel_presets WHERE server_id = ?1 AND COALESCE(mode, 'local') = ?2 AND local_port = ?3 AND remote_port = ?4",
                params![server_id, mode, local_port, clean_rport],
                |r| r.get(0),
            )
            .optional()?;
        if dup.is_some() {
            return Err(AppError::conflict("duplicatePresetPort", format!("A {mode} preset already uses those ports.")));
        }
        let id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO tunnel_presets (id, server_id, label, local_port, remote_host, remote_port, mode, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![&id, server_id, &label, local_port, &clean_host, clean_rport, mode, Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)],
        )?;
        Ok(TunnelPreset {
            id,
            server_id: server_id.into(),
            label,
            local_port,
            remote_host: clean_host,
            remote_port: clean_rport,
            mode: mode.into(),
        })
    }

    pub fn delete_tunnel_preset(&self, id: &str) -> AppResult<()> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM tunnel_presets WHERE id = ?1", params![id])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Store;

    #[test]
    fn snippets_tags_and_thresholds_persist() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let _store = Store::open(&db).unwrap();
        let prefs = WorkspacePrefs::open(&db).unwrap();
        assert!(prefs.list_snippets().unwrap().len() >= 6);
        let custom = prefs.save_snippet("Check uptime", "", "uptime -p").unwrap();
        assert_eq!(custom.title, "Check uptime");
        assert_eq!(custom.category, "Custom");
        assert!(prefs.save_snippet("Multiline", "Logs", "echo a\nrm -rf /").is_err());
        assert!(prefs.save_snippet("CR inject", "Logs", "echo a\recho b").is_err());
        assert_eq!(prefs.delete_snippet("builtin-disk").unwrap_err().code, "builtinSnippetImmutable");
        assert_eq!(prefs.update_snippet("builtin-disk", "Hack", "Logs", "id").unwrap_err().code, "builtinSnippetImmutable");
        assert_eq!(prefs.delete_snippet("missing-id").unwrap_err().code, "snippetNotFound");
        let edited = prefs.update_snippet(&custom.id, "Check uptime v2", "Ops", "uptime -s").unwrap();
        assert_eq!((edited.title.as_str(), edited.category.as_str(), edited.command.as_str()), ("Check uptime v2", "Ops", "uptime -s"));
        prefs.delete_snippet(&custom.id).unwrap();

        let th = prefs.set_thresholds(AlertThresholds { cpu_percent: 85, memory_percent: 80, disk_percent: 75 }).unwrap();
        assert_eq!(th.disk_percent, 75);
        let tags = prefs.set_tag("srv-1", "Production").unwrap();
        assert_eq!(tags.get("srv-1").map(String::as_str), Some("Production"));
    }

    #[test]
    fn tunnel_presets_are_validated_unique_and_deletable() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let _store = Store::open(&db).unwrap();
        let prefs = WorkspacePrefs::open(&db).unwrap();
        let p = prefs.save_tunnel_preset("srv-1", 15432, "127.0.0.1", 5432, " Postgres ", "local").unwrap();
        assert_eq!((p.label.as_str(), p.local_port, p.remote_port, p.mode.as_str()), ("Postgres", 15432, 5432, "local"));
        let auto = prefs.save_tunnel_preset("srv-1", 18080, "localhost", 80, "", "local").unwrap();
        assert_eq!(auto.label, "127.0.0.1:18080 -> localhost:80");
        let socks = prefs.save_tunnel_preset("srv-1", 1080, "", 0, "", "dynamic").unwrap();
        assert_eq!((socks.mode.as_str(), socks.remote_port, socks.label.as_str()), ("dynamic", 0, "SOCKS5 127.0.0.1:1080"));
        let rev = prefs.save_tunnel_preset("srv-1", 3000, "127.0.0.1", 19000, "Webhook", "remote").unwrap();
        assert_eq!(rev.mode, "remote");
        assert!(prefs.save_tunnel_preset("srv-1", 15432, "127.0.0.1", 5432, "Dup", "local").is_err());
        assert!(prefs.save_tunnel_preset("srv-1", 80, "127.0.0.1", 80, "Low", "local").is_err());
        assert!(prefs.save_tunnel_preset("srv-1", 20000, "127.0.0.1", 0, "Zero", "local").is_err());
        assert!(prefs.save_tunnel_preset("srv-1", 20001, "bad host;rm", 22, "Bad", "local").is_err());
        assert_eq!(
            prefs.save_tunnel_preset("srv-1", 3000, "10.0.0.5", 19001, "LanRemote", "remote").unwrap_err().code,
            "unsafeRemoteTarget"
        );
        prefs.save_tunnel_preset("srv-2", 15432, "127.0.0.1", 5432, "Other server", "local").unwrap();
        assert_eq!(prefs.list_tunnel_presets(Some("srv-1")).unwrap().len(), 4);
        assert_eq!(prefs.list_tunnel_presets(None).unwrap().len(), 5);
        prefs.delete_tunnel_preset(&p.id).unwrap();
        assert_eq!(prefs.list_tunnel_presets(Some("srv-1")).unwrap().len(), 3);
    }
}
