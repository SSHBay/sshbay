//! Read-only process detail inspection and guarded process signaling (`OS-06`).
//! Rejects PID <= 1 and critical system daemons; runs as the operator SSH user (no sudo).

use crate::collector_scripts::wrap_python;
use crate::error::{AppError, AppResult};
use crate::observations::ObservationManager;
use crate::ssh::{acquire_pinned_known_hosts, run_ssh};
use crate::storage::Store;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

const PROTECTED_COMMS: &[&str] = &[
    "systemd",
    "init",
    "sshd",
    "dbus-daemon",
    "systemd-journald",
    "systemd-logind",
    "systemd-udevd",
    "dockerd",
    "containerd",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessDetail {
    pub pid: u32,
    pub ppid: u32,
    pub user: String,
    pub state: String,
    pub cpu_percent: f64,
    pub mem_percent: f64,
    pub rss_kb: u64,
    pub elapsed: String,
    pub command: String,
    pub cmdline: String,
    pub cgroup: String,
    pub sockets: Vec<String>,
    pub protected: bool,
    pub protected_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSignalResult {
    pub pid: u32,
    pub action: String,
    pub signal: String,
    pub detail: String,
}

pub fn is_protected_process(pid: u32, comm: &str) -> Option<&'static str> {
    if pid <= 1 {
        return Some("PID 1 / init cannot be signaled.");
    }
    let clean = comm.trim();
    if clean.starts_with('[') && clean.ends_with(']') {
        return Some("Kernel threads cannot be signaled.");
    }
    let base = clean.rsplit('/').next().unwrap_or(clean).to_ascii_lowercase();
    if PROTECTED_COMMS.iter().any(|p| base == *p) {
        return Some("Protected system daemon cannot be signaled from SSHBay.");
    }
    None
}

pub fn validate_signal_request(pid: u32, action: &str, nice_value: Option<i32>) -> AppResult<&'static str> {
    if pid <= 1 {
        return Err(AppError::forbidden("protectedProcess", "PID 1 / init cannot be signaled."));
    }
    match action.trim().to_ascii_lowercase().as_str() {
        "term" => Ok("TERM"),
        "hup" => Ok("HUP"),
        "kill" => Ok("KILL"),
        "renice" => {
            let n = nice_value.ok_or_else(|| {
                AppError::bad_request("invalidNice", "Provide a nice priority between -20 and 19.")
            })?;
            if !(-20..=19).contains(&n) {
                return Err(AppError::bad_request(
                    "invalidNice",
                    "Nice priority must be between -20 and 19.",
                ));
            }
            Ok("RENICE")
        }
        _ => Err(AppError::bad_request(
            "invalidProcessAction",
            "Process action must be term, hup, kill, or renice.",
        )),
    }
}

pub async fn inspect_process(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    pid: u32,
) -> AppResult<ProcessDetail> {
    if pid == 0 {
        return Err(AppError::bad_request("invalidPid", "PID must be >= 1."));
    }
    let profile = store.get_server(server_id)?;
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required."));
    }
    let script = build_inspect_script(pid);
    let root = run_pinned_py(data_dir, observations, server_id, &script, "processInspectFailed").await?;
    parse_process_detail(pid, &root)
}

pub async fn signal_process(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    pid: u32,
    action: &str,
    nice_value: Option<i32>,
) -> AppResult<ProcessSignalResult> {
    let op = validate_signal_request(pid, action, nice_value)?;
    let profile = store.get_server(server_id)?;
    if !profile.access.view || !profile.access.interactive_shell {
        return Err(AppError::forbidden(
            "shellDenied",
            "Enable interactive shell permission before signaling processes.",
        ));
    }
    let script = build_signal_script(pid, op, nice_value.unwrap_or(5));
    let root = run_pinned_py(data_dir, observations, server_id, &script, "processSignalFailed").await?;
    let comm = root.get("comm").and_then(Value::as_str).unwrap_or("");
    if let Some(reason) = is_protected_process(pid, comm) {
        return Err(AppError::forbidden("protectedProcess", reason));
    }
    if root.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = root
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Process operation failed.");
        return Err(AppError::bad_request("processSignalFailed", msg));
    }
    Ok(ProcessSignalResult {
        pid,
        action: action.trim().to_ascii_lowercase(),
        signal: op.to_string(),
        detail: root
            .get("detail")
            .and_then(Value::as_str)
            .unwrap_or("Completed")
            .to_string(),
    })
}

async fn run_pinned_py(
    data_dir: &Path,
    observations: &ObservationManager,
    server_id: &str,
    script: &str,
    err_code: &str,
) -> AppResult<Value> {
    let (binding, target, _) = observations.verified_binding(server_id)?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;
    let out = run_ssh(&binding, Some(&lease.path), &wrap_python(script), None, Duration::from_secs(18), 64 * 1024).await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    serde_json::from_str(out.stdout.trim())
        .map_err(|_| AppError::unavailable(err_code, "Invalid process response from remote host."))
}

fn build_inspect_script(pid: u32) -> String {
    format!(
        r#"import json, subprocess
pid = {pid}
def run(args):
    p = subprocess.run(['/usr/bin/timeout','--signal=TERM','--kill-after=1s','4s']+args,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={{'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}})
    return p.returncode, p.stdout[:32768].decode('utf-8', errors='replace')
c, out = run(['/usr/bin/ps','-p',str(pid),'-o','pid=,ppid=,user:20=,stat=,pcpu=,pmem=,rss=,etime=,comm='])
line = out.strip().splitlines()[0] if c == 0 and out.strip() else ''
parts = line.split(None, 8)
if len(parts) < 9:
    print(json.dumps({{'found':False}}))
    raise SystemExit(0)
cmd_raw = ''
try:
    cmd_raw = open(f'/proc/{{pid}}/cmdline','rb').read(4096).replace(b'\x00', b' ').decode('utf-8', errors='replace').strip()
except OSError: pass
cg = ''
try:
    cg = ' | '.join([l.strip() for l in open(f'/proc/{{pid}}/cgroup','r',encoding='utf-8',errors='replace').read(2048).splitlines()[:3]])
except OSError: pass
socks = []
sc, sout = run(['/usr/bin/ss','-tulnp','--no-header'])
if sc == 0:
    needle = f'pid={{pid}},'
    for sl in sout.splitlines():
        if needle in sl:
            socks.append(sl.strip()[:140])
            if len(socks) >= 12: break
print(json.dumps({{'found':True,'ppid':int(parts[1]),'user':parts[2],'state':parts[3],'cpu':float(parts[4]),'mem':float(parts[5]),'rss':int(parts[6]),'elapsed':parts[7],'comm':parts[8],'cmdline':cmd_raw[:512],'cgroup':cg[:240],'sockets':socks}}))
"#
    )
}

fn build_signal_script(pid: u32, op: &str, nice_val: i32) -> String {
    let protected_list = PROTECTED_COMMS
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"import json, subprocess
pid = {pid}
op = '{op}'
nice_val = {nice_val}
protected = {{{protected_list}}}
p = subprocess.run(['/usr/bin/ps','-p',str(pid),'-o','comm='], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={{'PATH':'/usr/bin:/bin','LC_ALL':'C'}})
comm = p.stdout.decode('utf-8', errors='replace').strip()
if not comm:
    print(json.dumps({{'ok':False,'comm':'','error':'Process no longer exists.'}}))
    raise SystemExit(0)
base = comm.rsplit('/',1)[-1].lower()
if pid <= 1 or (comm.startswith('[') and comm.endswith(']')) or base in protected:
    print(json.dumps({{'ok':False,'comm':comm,'error':'Protected system process cannot be signaled.'}}))
    raise SystemExit(0)
args = ['/usr/bin/renice','-n',str(nice_val),'-p',str(pid)] if op == 'RENICE' else ['/usr/bin/kill','-s',op,'--',str(pid)]
r = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={{'PATH':'/usr/bin:/bin','LC_ALL':'C'}})
if r.returncode != 0:
    err = (r.stderr or r.stdout).decode('utf-8', errors='replace').strip()[:200] or 'Signal failed.'
    print(json.dumps({{'ok':False,'comm':comm,'error':err}}))
else:
    msg = f'Sent {{op}} to PID {{pid}} ({{comm}}).' if op != 'RENICE' else f'Reniced PID {{pid}} ({{comm}}) to {{nice_val}}.'
    print(json.dumps({{'ok':True,'comm':comm,'detail':msg}}))
"#
    )
}

fn parse_process_detail(pid: u32, root: &Value) -> AppResult<ProcessDetail> {
    if root.get("found").and_then(Value::as_bool) != Some(true) {
        return Err(AppError::not_found("processNotFound", format!("Process {pid} not found.")));
    }
    let comm = root.get("comm").and_then(Value::as_str).unwrap_or("").to_string();
    let prot_reason = is_protected_process(pid, &comm).map(String::from);
    Ok(ProcessDetail {
        pid,
        ppid: root.get("ppid").and_then(Value::as_u64).unwrap_or(0) as u32,
        user: root.get("user").and_then(Value::as_str).unwrap_or("").to_string(),
        state: root.get("state").and_then(Value::as_str).unwrap_or("").to_string(),
        cpu_percent: root.get("cpu").and_then(Value::as_f64).unwrap_or(0.0),
        mem_percent: root.get("mem").and_then(Value::as_f64).unwrap_or(0.0),
        rss_kb: root.get("rss").and_then(Value::as_u64).unwrap_or(0),
        elapsed: root.get("elapsed").and_then(Value::as_str).unwrap_or("").to_string(),
        cmdline: root.get("cmdline").and_then(Value::as_str).unwrap_or(&comm).to_string(),
        command: comm,
        cgroup: root.get("cgroup").and_then(Value::as_str).unwrap_or("").to_string(),
        sockets: root
            .get("sockets")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default(),
        protected: prot_reason.is_some(),
        protected_reason: prot_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn protected_process_and_signal_validation_enforced() {
        assert!(is_protected_process(1, "systemd").is_some());
        assert!(is_protected_process(412, "sshd").is_some());
        assert!(is_protected_process(88, "[kworker/0:1]").is_some());
        assert!(is_protected_process(2340, "node").is_none());

        assert!(validate_signal_request(1, "term", None).is_err());
        assert!(validate_signal_request(999, "bad", None).is_err());
        assert!(validate_signal_request(999, "renice", Some(25)).is_err());
        assert_eq!(validate_signal_request(999, "term", None).unwrap(), "TERM");
        assert_eq!(validate_signal_request(999, "renice", Some(5)).unwrap(), "RENICE");

        let parsed = parse_process_detail(
            412,
            &json!({"found":true,"ppid":1,"user":"root","state":"Ss","cpu":1.2,"mem":0.5,"rss":1200,"elapsed":"10:00","comm":"sshd","cmdline":"/usr/sbin/sshd -D","cgroup":"system.slice/ssh.service","sockets":["LISTEN 0 128 0.0.0.0:22"]}),
        )
        .unwrap();
        assert!(parsed.protected);
        assert_eq!(parsed.sockets.len(), 1);
    }
}
