//! Single-host Docker & Podman Compose stack actions (`up`, `restart`, `down`) for OS-09.
//! Validates project name, optional working directory, and action strictly; passes inputs over JSON stdin.

use crate::collector_scripts::wrap_python_timeout;
use crate::commander_remote::validate_remote_commander_path;
use crate::commander_types::verified_fresh_binding;
use crate::containers::validate_runtime;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, run_ssh};
use crate::storage::Store;
use regex::Regex;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

pub fn validate_compose_project(raw: &str) -> AppResult<String> {
    static PROJ_RE: OnceLock<Regex> = OnceLock::new();
    let trimmed = raw.trim();
    let re = PROJ_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$").unwrap());
    if !re.is_match(trimmed) || trimmed.contains("..") {
        return Err(AppError::bad_request(
            "invalidComposeProject",
            "Invalid Compose project name.",
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_compose_action(raw: &str) -> AppResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "up" => Ok("up"),
        "restart" => Ok("restart"),
        "down" => Ok("down"),
        _ => Err(AppError::bad_request(
            "invalidComposeAction",
            "Compose action must be up, restart, or down.",
        )),
    }
}

const COMPOSE_ACTION_PY: &str = r#"import json, os, shutil, subprocess, sys
req = json.loads(sys.stdin.read())
rt = req['runtime']
proj = req['project']
act = req['action']
wdir = req.get('workingDir') or None

if wdir:
    if not isinstance(wdir, str) or not wdir.startswith('/') or '..' in wdir.split('/'):
        print(json.dumps({'ok': False, 'error': 'Invalid compose working directory.'}))
        raise SystemExit(0)
    real_dir = os.path.realpath(wdir)
    if not os.path.isdir(real_dir):
        print(json.dumps({'ok': False, 'error': 'Compose working directory does not exist on server.'}))
        raise SystemExit(0)
    wdir = real_dir

cmd = None
if rt == 'docker':
    exe = shutil.which('docker')
    if exe:
        cmd = [exe, 'compose', '-p', proj]
    else:
        dc = shutil.which('docker-compose')
        if dc:
            cmd = [dc, '-p', proj]
elif rt == 'podman':
    pc = shutil.which('podman-compose')
    pe = shutil.which('podman')
    if pc:
        cmd = [pc, '-p', proj]
    elif pe:
        cmd = [pe, 'compose', '-p', proj]

if not cmd:
    print(json.dumps({'ok': False, 'error': f'Compose CLI for {rt} is not installed on this server.'}))
    raise SystemExit(0)

if act == 'up':
    cmd.extend(['up', '-d'])
elif act == 'restart':
    cmd.append('restart')
elif act == 'down':
    cmd.append('down')
else:
    print(json.dumps({'ok': False, 'error': 'Unsupported compose action.'}))
    raise SystemExit(0)

p = subprocess.run(
    ['/usr/bin/timeout', '--signal=TERM', '--kill-after=2s', '45s'] + cmd,
    cwd=wdir,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': os.path.expanduser('~')},
)
if p.returncode != 0:
    msg = (p.stderr or p.stdout).decode('utf-8', errors='replace').strip()[:260] or f'Compose {act} failed.'
    print(json.dumps({'ok': False, 'error': msg}, separators=(',', ':')))
else:
    out = (p.stdout or p.stderr).decode('utf-8', errors='replace').strip()[:260]
    print(json.dumps({'ok': True, 'runtime': rt, 'project': proj, 'action': act, 'detail': out}, separators=(',', ':')))
"#;

#[allow(clippy::too_many_arguments)]
pub async fn run_compose_action(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    generation: Option<i64>,
    runtime: &str,
    project: &str,
    working_dir: Option<&str>,
    action: &str,
) -> AppResult<Value> {
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Compose stack actions")?;
    if let Some(gen) = generation {
        if profile.generation != gen {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
        }
    }
    if !profile.access.view || !profile.access.interactive_shell {
        return Err(AppError::forbidden(
            "shellDenied",
            "Enable interactive shell permission before running Compose stack actions.",
        ));
    }
    let rt = validate_runtime(runtime)?;
    let proj = validate_compose_project(project)?;
    let act = validate_compose_action(action)?;
    let clean_dir = working_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_remote_commander_path)
        .transpose()?;

    let (fresh, target) = verified_fresh_binding(observations, server_id).await?;
    let lease = acquire_pinned_known_hosts(data_dir, &fresh, &target.host_key)?;
    let stdin = serde_json::to_vec(&json!({
        "runtime": rt,
        "project": proj,
        "action": act,
        "workingDir": clean_dir,
    }))
    .map_err(|e| AppError::internal(e.to_string()))?;

    let out = run_ssh(
        &fresh,
        Some(&lease.path),
        &wrap_python_timeout(COMPOSE_ACTION_PY, 48),
        Some(&stdin),
        Duration::from_secs(52),
        128 * 1024,
    )
    .await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    let root: Value = serde_json::from_str(out.stdout.trim())
        .map_err(|_| AppError::unavailable("composeActionFailed", "Compose command returned invalid output."))?;
    if root.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = root
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Compose stack action failed.");
        return Err(AppError::bad_request("composeActionFailed", msg));
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_validators_block_injection_and_unknown_actions() {
        assert_eq!(validate_compose_project("prod-stack_01").unwrap(), "prod-stack_01");
        assert!(validate_compose_project("bad;rm -rf /").is_err());
        assert!(validate_compose_project("-leading").is_err());
        assert!(validate_compose_project("a..b").is_err());
        assert_eq!(validate_compose_action("up").unwrap(), "up");
        assert_eq!(validate_compose_action("restart").unwrap(), "restart");
        assert_eq!(validate_compose_action("down").unwrap(), "down");
        assert!(validate_compose_action("prune").is_err());
        assert!(validate_compose_action("down -v").is_err());
    }
}
