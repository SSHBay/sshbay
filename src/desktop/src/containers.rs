//! Single-host Docker & Podman container management (`OS-07`) inspired by
//! Portainer, Podman Desktop, OrbStack, and Rancher Desktop.

use crate::collector_scripts::wrap_python;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, run_ssh};
use crate::storage::Store;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

const SECRET_ENV_MARKERS: &[&str] = &[
    "PASS", "SECRET", "TOKEN", "KEY", "AUTH", "CREDENTIAL", "DSN", "PRIVATE", "COOKIE", "JWT",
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
    match entry.split_once('=') {
        Some((k, v)) => {
            let upper = k.to_ascii_uppercase();
            if SECRET_ENV_MARKERS.iter().any(|m| upper.contains(m)) {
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

pub async fn run_container_action(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    runtime: &str,
    container_id: &str,
    action: &str,
) -> AppResult<Value> {
    let profile = store.get_server(server_id)?;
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
    let (binding, target, _) = observations.verified_binding(server_id)?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;
    let out = run_ssh(&binding, Some(&lease.path), &wrap_python(script), None, Duration::from_secs(24), 256 * 1024).await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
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

fn str_arr(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

const LIST_CONTAINERS_PY: &str = r#"import json, shutil, subprocess
def run(args, sec=5):
    p = subprocess.run(['/usr/bin/timeout','--signal=TERM','--kill-after=1s',str(sec)+'s']+args,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={'PATH':'/usr/local/bin:/usr/bin:/bin','LC_ALL':'C'})
    return p.returncode, p.stdout[:131072].decode('utf-8', errors='replace')
def clean_name(s):
    return s.strip().strip('[]').split(',')[0].lstrip('/')
out = {'runtimes':[],'containers':[],'stacks':[],'images':[],'volumes':[],'networks':[]}
stacks_map = {}
for rt in ('docker', 'podman'):
    exe = shutil.which(rt)
    if not exe: continue
    c, ps = run([exe,'ps','-a','--format','{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}\t{{.CreatedAt}}\t{{.Label "com.docker.compose.project"}}'])
    if c != 0: continue
    out['runtimes'].append(rt)
    for line in ps.splitlines()[:64]:
        cols = (line.split('\t') + ['']*8)[:8]
        proj = cols[7].strip()
        state = cols[3].strip().lower()
        out['containers'].append({'id':cols[0][:32],'name':clean_name(cols[1])[:80],'runtime':rt,'image':cols[2][:120],'state':state,'status':cols[4][:80],'ports':cols[5][:120],'createdAt':cols[6][:40],'composeProject':proj[:64]})
        if proj:
            st = stacks_map.setdefault((rt, proj), {'name':proj,'runtime':rt,'services':0,'running':0,'status':'stopped'})
            st['services'] += 1
            if 'running' in state: st['running'] += 1
    ci, im = run([exe,'images','--format','{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.Size}}\t{{.CreatedSince}}'])
    if ci == 0:
        for line in im.splitlines()[:48]:
            cols = (line.split('\t') + ['']*5)[:5]
            out['images'].append({'id':cols[0][:24],'repository':cols[1][:96],'tag':cols[2][:40],'size':cols[3][:24],'createdSince':cols[4][:40],'runtime':rt})
    cv, vo = run([exe,'volume','ls','--format','{{.Name}}\t{{.Driver}}\t{{.Mountpoint}}'])
    if cv == 0:
        for line in vo.splitlines()[:48]:
            cols = (line.split('\t') + ['']*3)[:3]
            out['volumes'].append({'name':cols[0][:80],'driver':cols[1][:32],'mountpoint':cols[2][:120],'runtime':rt})
    cn, nw = run([exe,'network','ls','--format','{{.ID}}\t{{.Name}}\t{{.Driver}}\t{{.Scope}}'])
    if cn == 0:
        for line in nw.splitlines()[:48]:
            cols = (line.split('\t') + ['']*4)[:4]
            out['networks'].append({'id':cols[0][:24],'name':cols[1][:80],'driver':cols[2][:32],'scope':cols[3][:24],'runtime':rt})
for st in stacks_map.values():
    st['status'] = 'running' if st['running'] == st['services'] else ('partial' if st['running'] > 0 else 'stopped')
    out['stacks'].append(st)
print(json.dumps(out, separators=(',',':')))
"#;

fn build_inspect_py(rt: &str, id: &str) -> String {
    format!(
        r#"import json, shutil, subprocess
exe = shutil.which('{rt}')
if not exe:
    print(json.dumps({{'found':False}})); raise SystemExit(0)
p = subprocess.run(['/usr/bin/timeout','5s',exe,'inspect','{id}'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={{'PATH':'/usr/local/bin:/usr/bin:/bin','LC_ALL':'C'}})
if p.returncode != 0:
    print(json.dumps({{'found':False}})); raise SystemExit(0)
arr = json.loads(p.stdout[:131072].decode('utf-8', errors='replace'))
if not arr:
    print(json.dumps({{'found':False}})); raise SystemExit(0)
d = arr[0]
cfg = d.get('Config') or {{}}
host = d.get('HostConfig') or {{}}
st = d.get('State') or {{}}
net = d.get('NetworkSettings') or {{}}
mounts = [f"{{m.get('Source','')}} -> {{m.get('Destination','')}} ({{m.get('Mode') or ('rw' if m.get('RW') else 'ro')}})" for m in (d.get('Mounts') or [])[:32]]
ports = [f"{{k}} -> {{(v[0].get('HostIp') or '0.0.0.0')+':'+v[0].get('HostPort','') if v else 'exposed'}}" for k, v in (net.get('Ports') or {{}}).items()]
nets = list((net.get('Networks') or {{}}).keys())
env = [str(x)[:200] for x in (cfg.get('Env') or [])[:64]]
print(json.dumps({{'found':True,'id':str(d.get('Id',''))[:16],'name':str(d.get('Name','')).lstrip('/'),'image':str(cfg.get('Image','')),'state':str(st.get('Status','')),'restartPolicy':str((host.get('RestartPolicy') or {{}}).get('Name','')),'createdAt':str(d.get('Created',''))[:32],'ports':ports,'mounts':mounts,'networks':nets,'env':env}}))
"#
    )
}

fn build_logs_py(rt: &str, id: &str, tail: u16, timestamps: bool) -> String {
    let ts_flag = if timestamps { "'--timestamps'," } else { "" };
    format!(
        r#"import json, shutil, subprocess
exe = shutil.which('{rt}')
if not exe:
    print(json.dumps({{'lines':[]}})); raise SystemExit(0)
p = subprocess.run(['/usr/bin/timeout','6s',exe,'logs',{ts_flag}'--tail','{tail}','{id}'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={{'PATH':'/usr/local/bin:/usr/bin:/bin','LC_ALL':'C'}})
lines = [l[:320] for l in p.stdout[:131072].decode('utf-8', errors='replace').splitlines()[:500]]
print(json.dumps({{'lines':lines}}))
"#
    )
}

fn build_action_py(rt: &str, id: &str, action: &str) -> String {
    format!(
        r#"import json, shutil, subprocess
exe = shutil.which('{rt}')
if not exe:
    print(json.dumps({{'ok':False,'error':'Container runtime not installed.'}})); raise SystemExit(0)
p = subprocess.run(['/usr/bin/timeout','15s',exe,'{action}','{id}'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={{'PATH':'/usr/local/bin:/usr/bin:/bin','LC_ALL':'C'}})
if p.returncode != 0:
    err = (p.stderr or p.stdout).decode('utf-8', errors='replace').strip()[:220] or 'Action failed.'
    print(json.dumps({{'ok':False,'error':err}}))
else:
    print(json.dumps({{'ok':True,'runtime':'{rt}','containerId':'{id}','action':'{action}'}}))
"#
    )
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
        assert_eq!(redact_env_entry("NODE_ENV=production"), "NODE_ENV=production");
        assert!(build_exec_remote_cmd("docker", "caddy").unwrap().starts_with("docker exec -it caddy "));
    }
}
