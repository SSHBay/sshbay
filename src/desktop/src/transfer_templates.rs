//! Parameterized SCP/SFTP transfer templates (`WP-B10` / `ADR-010`).
//! Provides 10 curated built-in templates plus custom templates stored in `app_meta["transfer_templates_v1"]`
//! (preserving SQLite `PRAGMA user_version = 4` unchanged).

use crate::error::{AppError, AppResult};
use crate::storage_v3::{get_meta_string, set_meta_string};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use uuid::Uuid;

const META_TEMPLATES_KEY: &str = "transfer_templates_v1";
pub const MAX_CUSTOM_TEMPLATES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferTemplate {
    pub id: String,
    pub title: String,
    pub category: String,
    pub description: String,
    /// `"local-pwsh" | "local-cmd" | "local-wsl" | "local-posix" | "remote-ssh"`
    pub execution_context: String,
    /// `"autoSftp" | "sftpOnly" | "legacyScp"`
    pub protocol: String,
    /// `"upload" | "download" | "bridge"`
    pub direction: String,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub preserve_times: bool,
    pub command_template: String,
    #[serde(default)]
    pub variables: Vec<String>,
    #[serde(default)]
    pub builtin: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferTemplateInput {
    #[serde(default)]
    pub id: Option<String>,
    pub title: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_exec_ctx")]
    pub execution_context: String,
    #[serde(default = "default_proto")]
    pub protocol: String,
    #[serde(default = "default_dir")]
    pub direction: String,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub preserve_times: bool,
    pub command_template: String,
    #[serde(default)]
    pub variables: Vec<String>,
}

fn default_exec_ctx() -> String { "local-pwsh".into() }
fn default_proto() -> String { "autoSftp".into() }
fn default_dir() -> String { "upload".into() }

pub fn builtin_transfer_templates() -> Vec<TransferTemplate> {
    vec![
        mk_builtin("tpl-upload-file", "Upload local file (Modern SCP / SFTP)", "Upload",
            "Uploads a single local file to the server over Modern OpenSSH SCP (SFTP protocol).",
            "autoSftp", "upload", false, false,
            "scp {ssh_args} -- {local_file} {target}:{remote_directory}",
            &["local_file", "remote_directory"]),
        mk_builtin("tpl-upload-dir", "Upload local directory recursively", "Upload",
            "Recursively uploads a local folder and its contents to the remote directory.",
            "autoSftp", "upload", true, false,
            "scp -r {ssh_args} -- {local_directory} {target}:{remote_directory}",
            &["local_directory", "remote_directory"]),
        mk_builtin("tpl-download-file", "Download remote file (Modern SCP / SFTP)", "Download",
            "Downloads a single remote file into a local directory.",
            "autoSftp", "download", false, false,
            "scp {ssh_args} -- {target}:{remote_file} {local_directory}",
            &["remote_file", "local_directory"]),
        mk_builtin("tpl-download-dir", "Download remote directory recursively", "Download",
            "Recursively downloads a remote directory into a local folder.",
            "autoSftp", "download", true, false,
            "scp -r {ssh_args} -- {target}:{remote_directory} {local_directory}",
            &["remote_directory", "local_directory"]),
        mk_builtin("tpl-bridge-copy", "Client-mediated server-to-server copy (scp -3)", "Server-to-Server",
            "Copies a file between two SSH hosts through your local workstation with zero remote private keys.",
            "autoSftp", "bridge", false, false,
            "scp -3 -- {source_target}:{source_path} {target}:{remote_directory}",
            &["source_host", "source_path", "remote_directory"]),
        mk_builtin("tpl-upload-alias", "Upload via OpenSSH host alias", "Alias",
            "Uses a named Host alias from ~/.ssh/config (including ADR-009 SSHBay-managed aliases).",
            "autoSftp", "upload", false, false,
            "scp -- {local_file} {ssh_alias}:{remote_directory}",
            &["local_file", "ssh_alias", "remote_directory"]),
        mk_builtin("tpl-custom-port-key", "Transfer with custom port (-P) and key (-i)", "Advanced",
            "Explicitly passes SSH port (-P) and private key path (-i) with IdentitiesOnly=yes.",
            "sftpOnly", "upload", false, false,
            "scp -P {ssh_port} -i {identity_file} -o IdentitiesOnly=yes -- {local_file} {target}:{remote_directory}",
            &["local_file", "remote_directory", "ssh_port", "identity_file"]),
        mk_builtin("tpl-jump-host", "Transfer via Bastion / Jump host (-J)", "Advanced",
            "Routes the file transfer through an intermediate SSH bastion host using ProxyJump (-J).",
            "sftpOnly", "upload", false, false,
            "scp -J {proxy_jump} {ssh_args} -- {local_file} {target}:{remote_directory}",
            &["local_file", "remote_directory", "proxy_jump"]),
        mk_builtin("tpl-preserve-dir", "Preserve timestamps and modes (-p -r)", "Upload",
            "Recursively uploads a directory while preserving modification times and POSIX file modes.",
            "autoSftp", "upload", true, true,
            "scp -p -r {ssh_args} -- {local_directory} {target}:{remote_directory}",
            &["local_directory", "remote_directory"]),
        mk_builtin("tpl-legacy-scp", "Legacy SCP compatibility mode (-O)", "Compatibility",
            "Uses legacy SCP (-O) only for hosts without an SFTP subsystem. Never selected silently.",
            "legacyScp", "upload", false, false,
            "scp -O {ssh_args} -- {local_file} {target}:{remote_directory}",
            &["local_file", "remote_directory"]),
    ]
}

#[allow(clippy::too_many_arguments)]
fn mk_builtin(
    id: &str,
    title: &str,
    category: &str,
    description: &str,
    protocol: &str,
    direction: &str,
    recursive: bool,
    preserve_times: bool,
    command_template: &str,
    vars: &[&str],
) -> TransferTemplate {
    TransferTemplate {
        id: id.into(),
        title: title.into(),
        category: category.into(),
        description: description.into(),
        execution_context: "local-pwsh".into(),
        protocol: protocol.into(),
        direction: direction.into(),
        recursive,
        preserve_times,
        command_template: command_template.into(),
        variables: vars.iter().map(|s| (*s).into()).collect(),
        builtin: true,
    }
}

pub fn list_transfer_templates(db_path: &Path) -> AppResult<Vec<TransferTemplate>> {
    let mut out = builtin_transfer_templates();
    out.extend(load_custom_templates(db_path)?);
    Ok(out)
}

pub fn load_custom_templates(db_path: &Path) -> AppResult<Vec<TransferTemplate>> {
    let raw = get_meta_string(db_path, META_TEMPLATES_KEY)?;
    let Some(text) = raw.filter(|s| !s.trim().is_empty()) else {
        return Ok(vec![]);
    };
    let parsed: Vec<TransferTemplate> = serde_json::from_str(&text).unwrap_or_default();
    Ok(parsed
        .into_iter()
        .take(MAX_CUSTOM_TEMPLATES)
        .map(|mut t| {
            t.builtin = false;
            t
        })
        .collect())
}

pub fn save_transfer_template(db_path: &Path, input: TransferTemplateInput) -> AppResult<TransferTemplate> {
    let validated = validate_template_input(input)?;
    let builtin_ids: HashSet<String> = builtin_transfer_templates().into_iter().map(|t| t.id).collect();
    if let Some(ref id) = validated.id {
        if builtin_ids.contains(id) {
            return Err(AppError::forbidden(
                "builtinTemplateImmutable",
                "Built-in transfer templates cannot be modified or deleted.",
            ));
        }
    }
    let mut custom = load_custom_templates(db_path)?;
    let saved = if let Some(ref edit_id) = validated.id {
        let Some(slot) = custom.iter_mut().find(|t| t.id == *edit_id) else {
            return Err(AppError::not_found("templateNotFound", "Custom transfer template not found."));
        };
        slot.title = validated.title;
        slot.category = validated.category;
        slot.description = validated.description;
        slot.execution_context = validated.execution_context;
        slot.protocol = validated.protocol;
        slot.direction = validated.direction;
        slot.recursive = validated.recursive;
        slot.preserve_times = validated.preserve_times;
        slot.command_template = validated.command_template;
        slot.variables = validated.variables;
        slot.clone()
    } else {
        if custom.len() >= MAX_CUSTOM_TEMPLATES {
            return Err(AppError::conflict(
                "templateLimit",
                "Up to 64 custom transfer templates are allowed.",
            ));
        }
        let item = TransferTemplate {
            id: format!("custom-{}", Uuid::new_v4().simple()),
            title: validated.title,
            category: validated.category,
            description: validated.description,
            execution_context: validated.execution_context,
            protocol: validated.protocol,
            direction: validated.direction,
            recursive: validated.recursive,
            preserve_times: validated.preserve_times,
            command_template: validated.command_template,
            variables: validated.variables,
            builtin: false,
        };
        custom.push(item.clone());
        item
    };
    persist_custom_templates(db_path, &custom)?;
    Ok(saved)
}

pub fn delete_transfer_template(db_path: &Path, id: &str) -> AppResult<()> {
    let builtin_ids: HashSet<String> = builtin_transfer_templates().into_iter().map(|t| t.id).collect();
    if builtin_ids.contains(id) {
        return Err(AppError::forbidden(
            "builtinTemplateImmutable",
            "Built-in transfer templates cannot be modified or deleted.",
        ));
    }
    let mut custom = load_custom_templates(db_path)?;
    let before = custom.len();
    custom.retain(|t| t.id != id);
    if custom.len() == before {
        return Err(AppError::not_found("templateNotFound", "Custom transfer template not found."));
    }
    persist_custom_templates(db_path, &custom)
}

pub fn import_custom_templates_array(db_path: &Path, arr: &[Value], update_existing: bool) -> AppResult<(usize, usize)> {
    let mut custom = load_custom_templates(db_path)?;
    let (mut imported, mut updated) = (0usize, 0usize);
    for entry in arr.iter().take(MAX_CUSTOM_TEMPLATES) {
        let Ok(raw_in) = serde_json::from_value::<TransferTemplateInput>(entry.clone()) else { continue };
        let Ok(mut valid) = validate_template_input(raw_in) else { continue };
        valid.id = None;
        let key = valid.title.to_ascii_lowercase();
        if let Some(slot) = custom.iter_mut().find(|t| t.title.to_ascii_lowercase() == key) {
            let changed = slot.category != valid.category
                || slot.description != valid.description
                || slot.execution_context != valid.execution_context
                || slot.protocol != valid.protocol
                || slot.direction != valid.direction
                || slot.recursive != valid.recursive
                || slot.preserve_times != valid.preserve_times
                || slot.command_template != valid.command_template
                || slot.variables != valid.variables;
            if update_existing && changed {
                slot.category = valid.category;
                slot.description = valid.description;
                slot.execution_context = valid.execution_context;
                slot.protocol = valid.protocol;
                slot.direction = valid.direction;
                slot.recursive = valid.recursive;
                slot.preserve_times = valid.preserve_times;
                slot.command_template = valid.command_template;
                slot.variables = valid.variables;
                updated += 1;
            }
        } else if custom.len() < MAX_CUSTOM_TEMPLATES {
            custom.push(TransferTemplate {
                id: format!("custom-{}", Uuid::new_v4().simple()),
                title: valid.title,
                category: valid.category,
                description: valid.description,
                execution_context: valid.execution_context,
                protocol: valid.protocol,
                direction: valid.direction,
                recursive: valid.recursive,
                preserve_times: valid.preserve_times,
                command_template: valid.command_template,
                variables: valid.variables,
                builtin: false,
            });
            imported += 1;
        }
    }
    if imported > 0 || updated > 0 {
        persist_custom_templates(db_path, &custom)?;
    }
    Ok((imported, updated))
}

fn is_unsafe_template_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
        )
}

fn validate_template_input(input: TransferTemplateInput) -> AppResult<TransferTemplateInput> {
    let title = input.title.trim();
    if title.is_empty() || title.len() > 80 || title.chars().any(is_unsafe_template_char) {
        return Err(AppError::bad_request("invalidTemplate", "Enter a template title (1-80 chars, single line)."));
    }
    let cmd = input.command_template.trim();
    if cmd.is_empty() || cmd.len() > 1024 || cmd.chars().any(is_unsafe_template_char) {
        return Err(AppError::bad_request(
            "invalidTemplate",
            "Enter a single-line command template (1-1024 chars) without newlines or control characters.",
        ));
    }
    let exec_ctx = match input.execution_context.trim() {
        "local-pwsh" | "local-cmd" | "local-wsl" | "local-posix" | "remote-ssh" => {
            input.execution_context.trim().to_string()
        }
        _ => {
            return Err(AppError::bad_request(
                "invalidTemplate",
                "Execution context must be local-pwsh, local-cmd, local-wsl, local-posix, or remote-ssh.",
            ));
        }
    };
    let protocol = match input.protocol.trim() {
        "autoSftp" | "sftpOnly" | "legacyScp" => input.protocol.trim().to_string(),
        _ => return Err(AppError::bad_request("invalidTemplate", "Protocol must be autoSftp, sftpOnly, or legacyScp.")),
    };
    let direction = match input.direction.trim() {
        "upload" | "download" | "bridge" => input.direction.trim().to_string(),
        _ => return Err(AppError::bad_request("invalidTemplate", "Direction must be upload, download, or bridge.")),
    };
    let cat: String = input.category.trim().chars().filter(|c| !is_unsafe_template_char(*c)).take(32).collect();
    let desc: String = input.description.trim().chars().filter(|c| !is_unsafe_template_char(*c)).take(240).collect();
    let vars: Vec<String> = input
        .variables
        .into_iter()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && v.len() <= 32 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .take(12)
        .collect();
    Ok(TransferTemplateInput {
        id: input.id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        title: title.into(),
        category: if cat.is_empty() { "Custom".into() } else { cat },
        description: desc,
        execution_context: exec_ctx,
        protocol,
        direction,
        recursive: input.recursive,
        preserve_times: input.preserve_times,
        command_template: cmd.into(),
        variables: vars,
    })
}

fn persist_custom_templates(db_path: &Path, custom: &[TransferTemplate]) -> AppResult<()> {
    let json = serde_json::to_string(custom).map_err(|e| AppError::internal(e.to_string()))?;
    set_meta_string(db_path, META_TEMPLATES_KEY, &json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Store;

    #[test]
    fn lists_10_builtins_and_enforces_custom_crud_and_immutability() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("control.sqlite3");
        let _store = Store::open(&db).unwrap();

        let all = list_transfer_templates(&db).unwrap();
        assert_eq!(all.len(), 10);
        assert!(all.iter().all(|t| t.builtin && t.execution_context == "local-pwsh"));

        // Built-ins cannot be modified or deleted.
        assert_eq!(
            delete_transfer_template(&db, "tpl-upload-file").unwrap_err().code,
            "builtinTemplateImmutable"
        );
        assert_eq!(
            save_transfer_template(&db, TransferTemplateInput {
                id: Some("tpl-upload-file".into()),
                title: "Hack".into(),
                category: "Upload".into(),
                description: "".into(),
                execution_context: "local-pwsh".into(),
                protocol: "autoSftp".into(),
                direction: "upload".into(),
                recursive: false,
                preserve_times: false,
                command_template: "scp a b".into(),
                variables: vec![],
            })
            .unwrap_err()
            .code,
            "builtinTemplateImmutable"
        );

        let saved = save_transfer_template(&db, TransferTemplateInput {
            id: None,
            title: "Deploy dist bundle".into(),
            category: "Release".into(),
            description: "Uploads dist folder".into(),
            execution_context: "local-wsl".into(),
            protocol: "sftpOnly".into(),
            direction: "upload".into(),
            recursive: true,
            preserve_times: true,
            command_template: "scp -p -r -- {local_directory} {target}:{remote_directory}".into(),
            variables: vec!["local_directory".into(), "remote_directory".into()],
        })
        .unwrap();
        assert!(!saved.builtin);
        assert_eq!(list_transfer_templates(&db).unwrap().len(), 11);

        let updated = save_transfer_template(&db, TransferTemplateInput {
            id: Some(saved.id.clone()),
            title: "Deploy dist bundle v2".into(),
            category: "Release".into(),
            description: "Updated".into(),
            execution_context: "local-pwsh".into(),
            protocol: "autoSftp".into(),
            direction: "upload".into(),
            recursive: true,
            preserve_times: false,
            command_template: "scp -r -- {local_directory} {target}:{remote_directory}".into(),
            variables: vec!["local_directory".into(), "remote_directory".into()],
        })
        .unwrap();
        assert_eq!(updated.title, "Deploy dist bundle v2");

        delete_transfer_template(&db, &saved.id).unwrap();
        assert_eq!(list_transfer_templates(&db).unwrap().len(), 10);
    }
}
