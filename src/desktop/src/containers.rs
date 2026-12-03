//! Single-host Docker & Podman container management (`OS-07`) inspired by
//! Portainer, Podman Desktop, OrbStack, and Rancher Desktop.

use crate::collector_scripts::wrap_python;
use crate::containers_scripts::{build_action_py, build_inspect_py, build_logs_py, str_arr, LIST_CONTAINERS_PY};
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, run_ssh};
use crate::storage::Store;
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

const SECRET_ENV_MARKERS: &[&str] = &[
    "PASS", "SECRET", "TOKEN", "KEY", "AUTH", "CREDENTIAL", "DSN", "PRIVATE", "COOKIE", "JWT",
    "CONNECTION_STRING", "CONN_STR", "SALT", "HMAC", "SIGNING", "CERT", "PEM", "BEARER", "OAUTH",
    "SESSION_ID", "WEBHOOK",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerItem {
    pub id: String,
    pub name: String,
    pub runtime: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
    pub created_at: String,
    pub compose_project: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposeStackItem {
    pub name: String,
    pub runtime: String,
    pub services: usize,
    pub running: usize,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_manager: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerImageItem {
    pub id: String,
    pub repository: String,
    pub tag: String,
    pub size: String,
    pub created_since: String,
    pub runtime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerVolumeItem {
    pub name: String,
    pub driver: String,
    pub mountpoint: String,
    pub runtime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerNetworkItem {
    pub id: String,
    pub name: String,
    pub driver: String,
    pub scope: String,
    pub runtime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerInventory {
    pub observed_at: String,
    pub runtimes: Vec<String>,
    pub containers: Vec<ContainerItem>,
    pub stacks: Vec<ComposeStackItem>,
    pub images: Vec<ContainerImageItem>,
    pub volumes: Vec<ContainerVolumeItem>,
    pub networks: Vec<ContainerNetworkItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerInspect {
    pub id: String,
    pub name: String,
    pub runtime: String,
    pub image: String,
    pub state: String,
    pub restart_policy: String,
    pub created_at: String,
    pub ports: Vec<String>,
    pub mounts: Vec<String>,
    pub networks: Vec<String>,
    pub env: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerLogs {
    pub container_id: String,
    pub runtime: String,
    pub tail: u16,
    pub timestamps: bool,
    pub observed_at: String,
    pub lines: Vec<String>,
}

pub fn validate_runtime(raw: &str) -> AppResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "docker" => Ok("docker"),
        "podman" => Ok("podman"),
        _ => Err(AppError::bad_request("invalidRuntime", "Runtime must be docker or podman.")),
    }
}

pub fn validate_container_id(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed.as_bytes()[0].is_ascii_alphanumeric()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-');
    if !valid {
        return Err(AppError::bad_request("invalidContainerId", "Invalid container ID or name."));
    }
    Ok(trimmed.to_string())
}

pub fn validate_action(raw: &str) -> AppResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "start" => Ok("start"),
        "stop" => Ok("stop"),
        "restart" => Ok("restart"),
        "pause" => Ok("pause"),
        "unpause" => Ok("unpause"),
        "rm" => Ok("rm"),
        _ => Err(AppError::bad_request(
            "invalidContainerAction",
            "Container action must be start, stop, restart, pause, unpause, or rm.",
        )),
    }
}

pub fn redact_env_entry(entry: &str) -> String {
    static CRED_URI_RE: OnceLock<Regex> = OnceLock::new();
    match entry.split_once('=') {
        Some((k, v)) => {
            let upper = k.to_ascii_uppercase();
            let key_is_secret = upper != "PWD"
                && (upper.ends_with("_PWD")
                    || upper.starts_with("PWD_")
                    || upper.ends_with("_CRED")
                    || upper.ends_with("_CREDS")
                    || upper.starts_with("CRED_")
                    || upper.ends_with("_PAT")
                    || upper.starts_with("PAT_")
                    || SECRET_ENV_MARKERS.iter().any(|m| upper.contains(m)));
            let cred_re = CRED_URI_RE.get_or_init(|| Regex::new(r"://[^/\s:@]+:[^/\s@]+@").unwrap());
            let val_is_secret = v.contains("-----BEGIN")
                || v.contains("Bearer ")
                || cred_re.is_match(v)
                || ["eyJ", "ghp_", "gho_", "glpat-", "sk-", "AKIA", "xoxb-", "xoxp-"]
                    .iter()
                    .any(|p| v.starts_with(p));
            if key_is_secret || val_is_secret {
                format!("{k}=•••••••• (redacted)")
            } else {
                format!("{k}={v}")
            }
        }
        None => entry.to_string(),
    }
}

pub fn build_exec_remote_cmd(runtime: &str, container_id: &str) -> AppResult<String> {
    let rt = validate_runtime(runtime)?;
    let id = validate_container_id(container_id)?;
    Ok(format!(
        "{rt} exec -it {id} /bin/sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'"
    ))
}

pub async fn list_containers(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
) -> AppResult<ContainerInventory> {
    require_view(store, server_id)?;
    let root = run_py(data_dir, observations, server_id, LIST_CONTAINERS_PY, "containerListFailed").await?;
    Ok(parse_inventory(&root))
}

pub async fn inspect_container(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    runtime: &str,
    container_id: &str,
) -> AppResult<ContainerInspect> {
    require_view(store, server_id)?;
    let rt = validate_runtime(runtime)?;
    let id = validate_container_id(container_id)?;
    let root = run_py(data_dir, observations, server_id, &build_inspect_py(rt, &id), "containerInspectFailed").await?;
    parse_inspect(rt, &id, &root)
}

pub async fn read_container_logs(
    state: &crate::state::AppState,
    server_id: &str,
    runtime: &str,
    container_id: &str,
    tail: u16,
    timestamps: bool,
) -> AppResult<ContainerLogs> {
    require_view(&state.store, server_id)?;
    let rt = validate_runtime(runtime)?;
    let id = validate_container_id(container_id)?;
    let clamped = tail.clamp(20, 500);
    let root = run_py(
        &state.data_dir,
        &state.observations,
        server_id,
        &build_logs_py(rt, &id, clamped, timestamps),
        "containerLogsFailed",
    )
    .await?;
    let lines = root
        .get("lines")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    Ok(ContainerLogs {
        container_id: id,
        runtime: rt.to_string(),
        tail: clamped,
        timestamps,
        observed_at: Utc::now().to_rfc3339(),
        lines,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_container_action(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    generation: Option<i64>,
    runtime: &str,
    container_id: &str,
    action: &str,
) -> AppResult<Value> {
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Container management")?;
    if let Some(gen) = generation {
        if profile.generation != gen {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
        }
    }
    if !profile.access.view || !profile.access.interactive_shell {
        return Err(AppError::forbidden(
            "shellDenied",
            "Enable interactive shell permission before running container lifecycle actions.",
        ));
    }
    let rt = validate_runtime(runtime)?;
    let id = validate_container_id(container_id)?;
    let act = validate_action(action)?;
    let root = run_py(
        data_dir,
        observations,
        server_id,
        &build_action_py(rt, &id, act),
        "containerActionFailed",
    )
    .await?;
    if root.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = root.get("error").and_then(Value::as_str).unwrap_or("Container action failed.");
        return Err(AppError::bad_request("containerActionFailed", msg));
    }
    Ok(root)
}

fn require_view(store: &Store, server_id: &str) -> AppResult<()> {
    let p = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Container management")?;
    if !p.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required."));
    }
    Ok(())
}

async fn run_py(
    data_dir: &Path,
    observations: &ObservationManager,
    server_id: &str,
    script: &str,
    err_code: &str,
) -> AppResult<Value> {
    let (binding, target) = crate::commander_types::verified_fresh_binding(observations, server_id).await?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;
    let out = run_ssh(&binding, Some(&lease.path), &wrap_python(script), None, Duration::from_secs(24), 512 * 1024).await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    if out.exit_code != 0 && out.stdout.trim().is_empty() {
        return Err(AppError::unavailable(
            err_code,
            format!("Container runtime command exited with code {}.", out.exit_code),
        ));
    }
    serde_json::from_str(out.stdout.trim())
        .map_err(|_| AppError::unavailable(err_code, "Invalid container runtime response."))
}

fn parse_inventory(root: &Value) -> ContainerInventory {
    let runtimes = str_arr(root.get("runtimes"));
    let containers = root
        .get("containers")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| serde_json::from_value(v.clone()).ok()).collect())
        .unwrap_or_default();
    let stacks = root
        .get("stacks")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| serde_json::from_value(v.clone()).ok()).collect())
        .unwrap_or_default();
    let images = root
        .get("images")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| serde_json::from_value(v.clone()).ok()).collect())
        .unwrap_or_default();
    let volumes = root
        .get("volumes")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| serde_json::from_value(v.clone()).ok()).collect())
        .unwrap_or_default();
    let networks = root
        .get("networks")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| serde_json::from_value(v.clone()).ok()).collect())
        .unwrap_or_default();
    ContainerInventory {
        observed_at: Utc::now().to_rfc3339(),
        runtimes,
        containers,
        stacks,
        images,
        volumes,
        networks,
    }
}

fn parse_inspect(rt: &str, id: &str, root: &Value) -> AppResult<ContainerInspect> {
    if root.get("found").and_then(Value::as_bool) != Some(true) {
        return Err(AppError::not_found("containerNotFound", format!("Container `{id}` not found.")));
    }
    let env = str_arr(root.get("env"))
        .into_iter()
        .map(|e| redact_env_entry(&e))
        .collect();
    Ok(ContainerInspect {
        id: root.get("id").and_then(Value::as_str).unwrap_or(id).to_string(),
        name: root.get("name").and_then(Value::as_str).unwrap_or(id).to_string(),
        runtime: rt.to_string(),
        image: root.get("image").and_then(Value::as_str).unwrap_or("").to_string(),
        state: root.get("state").and_then(Value::as_str).unwrap_or("").to_string(),
        restart_policy: root.get("restartPolicy").and_then(Value::as_str).unwrap_or("").to_string(),
        created_at: root.get("createdAt").and_then(Value::as_str).unwrap_or("").to_string(),
        ports: str_arr(root.get("ports")),
        mounts: str_arr(root.get("mounts")),
        networks: str_arr(root.get("networks")),
        env,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators_and_secret_redaction_work() {
        assert_eq!(validate_runtime("Docker").unwrap(), "docker");
        assert_eq!(validate_runtime("podman").unwrap(), "podman");
        assert!(validate_runtime("bash").is_err());

        assert_eq!(validate_container_id("web_app.1-main").unwrap(), "web_app.1-main");
        assert!(validate_container_id("caddy;rm -rf /").is_err());
        assert!(validate_container_id("-bad").is_err());

        assert_eq!(validate_action("restart").unwrap(), "restart");
        assert!(validate_action("exec").is_err());

        assert_eq!(redact_env_entry("DB_PASSWORD=supersecret"), "DB_PASSWORD=•••••••• (redacted)");
        assert_eq!(redact_env_entry("API_TOKEN=tok123"), "API_TOKEN=•••••••• (redacted)");
        assert_eq!(redact_env_entry("DATABASE_URL=postgres://ops:pw@127.0.0.1/app"), "DATABASE_URL=•••••••• (redacted)");
        assert_eq!(redact_env_entry("MYSQL_PWD=secret"), "MYSQL_PWD=•••••••• (redacted)");
        assert_eq!(redact_env_entry("MY_PAT=ghp_12345"), "MY_PAT=•••••••• (redacted)");
        assert_eq!(redact_env_entry("PWD=/srv/app"), "PWD=/srv/app");
        assert_eq!(redact_env_entry("NODE_ENV=production"), "NODE_ENV=production");
        assert!(build_exec_remote_cmd("docker", "caddy").unwrap().starts_with("docker exec -it caddy "));
    }
}
