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
    "kthreadd",
    "sshd",
    "sshd-session",
    "sshd-auth",
    "dbus-daemon",
    "systemd-journal",
    "systemd-journald",
    "systemd-logind",
    "systemd-udevd",
    "systemd-network",
    "systemd-networkd",
    "systemd-resolve",
    "systemd-resolved",
    "networkmanager",
    "tailscaled",
    "polkitd",
    "dockerd",
    "containerd",
];

const MAX_LINUX_PID: u32 = 4_194_304;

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
    pub start_time: String,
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

pub fn is_protected_process_with_ppid(pid: u32, ppid: u32, comm: &str) -> Option<&'static str> {
    if pid <= 1 {
        return Some("PID 1 / init cannot be signaled.");
    }
    if pid == 2 || ppid == 2 {
        return Some("Kernel threads cannot be signaled.");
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

pub fn is_protected_process(pid: u32, comm: &str) -> Option<&'static str> {
    is_protected_process_with_ppid(pid, 0, comm)
}

pub fn validate_signal_request(pid: u32, action: &str, nice_value: Option<i32>) -> AppResult<&'static str> {
    if pid <= 1 || pid > MAX_LINUX_PID {
        return Err(AppError::forbidden("protectedProcess", "Target PID is outside the allowed signal range."));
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
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Process inspection")?;
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required."));
    }
    let script = build_inspect_script(pid);
    let root = run_pinned_py(data_dir, observations, server_id, &script, "processInspectFailed").await?;
    parse_process_detail(pid, &root)
}

#[allow(clippy::too_many_arguments)]
pub async fn signal_process(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
    generation: Option<i64>,
    pid: u32,
    action: &str,
    nice_value: Option<i32>,
    expected_start_time: Option<&str>,
) -> AppResult<ProcessSignalResult> {
    let op = validate_signal_request(pid, action, nice_value)?;
    let clean_start = expected_start_time
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Process signaling")?;
    if let Some(gen) = generation {
        if profile.generation != gen {
            return Err(AppError::conflict("staleGeneration", "The server profile has changed."));
        }
    }
    if !profile.access.view || !profile.access.interactive_shell {
        return Err(AppError::forbidden(
            "shellDenied",
            "Enable interactive shell permission before signaling processes.",
        ));
    }
    let script = build_signal_script(pid, op, nice_value.unwrap_or(5), clean_start);
    let root = run_pinned_py(data_dir, observations, server_id, &script, "processSignalFailed").await?;
    let comm = root.get("comm").and_then(Value::as_str).unwrap_or("");
    let ppid = root.get("ppid").and_then(Value::as_u64).unwrap_or(0) as u32;
    if let Some(reason) = is_protected_process_with_ppid(pid, ppid, comm) {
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
    let (binding, target) = crate::commander_types::verified_fresh_binding(observations, server_id).await?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;
    let out = run_ssh(&binding, Some(&lease.path), &wrap_python(script), None, Duration::from_secs(18), 64 * 1024).await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    if out.exit_code != 0 && out.stdout.trim().is_empty() {
        return Err(AppError::unavailable(
            err_code,
            format!("Remote process inspection exited with code {}.", out.exit_code),
        ));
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
start_time = ''
try:
    st = open(f'/proc/{{pid}}/stat','r',encoding='utf-8',errors='replace').read(1024)
    rp = st.rfind(')')
    if rp != -1:
        rest = st[rp+2:].split()
        if len(rest) > 19: start_time = rest[19]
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
print(json.dumps({{'found':True,'ppid':int(parts[1]),'user':parts[2],'state':parts[3],'cpu':float(parts[4]),'mem':float(parts[5]),'rss':int(parts[6]),'elapsed':parts[7],'comm':parts[8],'cmdline':cmd_raw[:512],'cgroup':cg[:240],'sockets':socks,'startTime':start_time}}))
"#
    )
}

fn build_signal_script(pid: u32, op: &str, nice_val: i32, expected_start: Option<&str>) -> String {
    let protected_list = PROTECTED_COMMS
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(",");
    let exp_start = expected_start.unwrap_or("");
    format!(
        r#"import json, os, signal, subprocess
pid = {pid}
op = '{op}'
nice_val = {nice_val}
expected_start = '{exp_start}'
protected = {{{protected_list}}}
p = subprocess.run(['/usr/bin/ps','-p',str(pid),'-o','ppid=,comm='], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={{'PATH':'/usr/bin:/bin','LC_ALL':'C'}})
line = p.stdout.decode('utf-8', errors='replace').strip()
parts = line.split(None, 1)
if len(parts) < 2:
    print(json.dumps({{'ok':False,'comm':'','ppid':0,'error':'Process no longer exists.'}}))
    raise SystemExit(0)
ppid = int(parts[0])
comm = parts[1].strip()
kthread = False
start_time = ''
try:
    st = open(f'/proc/{{pid}}/stat','r',encoding='utf-8',errors='replace').read(1024)
    rp = st.rfind(')')
    if rp != -1:
        rest = st[rp+2:].split()
        if len(rest) > 19: start_time = rest[19]
    status_txt = open(f'/proc/{{pid}}/status','r',encoding='utf-8',errors='replace').read(2048)
    if '\nKthread:\t1' in status_txt: kthread = True
except OSError: pass
if expected_start and start_time and start_time != expected_start:
    print(json.dumps({{'ok':False,'comm':comm,'ppid':ppid,'error':'PID start time changed; re-inspect the process before signaling.'}}))
    raise SystemExit(0)
base = comm.rsplit('/',1)[-1].lower()
if pid <= 2 or ppid == 2 or kthread or (comm.startswith('[') and comm.endswith(']')) or base in protected:
    print(json.dumps({{'ok':False,'comm':comm,'ppid':ppid,'error':'Protected system process cannot be signaled.'}}))
    raise SystemExit(0)
sig_map = {{'TERM': signal.SIGTERM, 'HUP': signal.SIGHUP, 'KILL': signal.SIGKILL}}
if op in sig_map and hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'):
    try:
        fd = os.pidfd_open(pid, 0)
        try: signal.pidfd_send_signal(fd, sig_map[op])
        finally: os.close(fd)
        print(json.dumps({{'ok':True,'comm':comm,'ppid':ppid,'detail':f'Sent {{op}} to PID {{pid}} ({{comm}}).'}}))
        raise SystemExit(0)
    except OSError as e:
        print(json.dumps({{'ok':False,'comm':comm,'ppid':ppid,'error':str(e)[:200]}}))
        raise SystemExit(0)
args = ['/usr/bin/renice','-n',str(nice_val),'-p',str(pid)] if op == 'RENICE' else ['/usr/bin/kill','-s',op,'--',str(pid)]
r = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={{'PATH':'/usr/bin:/bin','LC_ALL':'C'}})
if r.returncode != 0:
    err = (r.stderr or r.stdout).decode('utf-8', errors='replace').strip()[:200] or 'Signal failed.'
    print(json.dumps({{'ok':False,'comm':comm,'ppid':ppid,'error':err}}))
else:
    msg = f'Sent {{op}} to PID {{pid}} ({{comm}}).' if op != 'RENICE' else f'Reniced PID {{pid}} ({{comm}}) to {{nice_val}}.'
    print(json.dumps({{'ok':True,'comm':comm,'ppid':ppid,'detail':msg}}))
"#
    )
}

fn parse_process_detail(pid: u32, root: &Value) -> AppResult<ProcessDetail> {
    if root.get("found").and_then(Value::as_bool) != Some(true) {
        return Err(AppError::not_found("processNotFound", format!("Process {pid} not found.")));
    }
    let comm = root.get("comm").and_then(Value::as_str).unwrap_or("").to_string();
    let ppid = root.get("ppid").and_then(Value::as_u64).unwrap_or(0) as u32;
    let prot_reason = is_protected_process_with_ppid(pid, ppid, &comm).map(String::from);
    Ok(ProcessDetail {
        pid,
        ppid,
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
        start_time: root.get("startTime").and_then(Value::as_str).unwrap_or("").to_string(),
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
        assert!(is_protected_process(413, "sshd-session").is_some());
        assert!(is_protected_process(414, "systemd-journal").is_some());
        assert!(is_protected_process(415, "systemd-network").is_some());
        assert!(is_protected_process(416, "tailscaled").is_some());
        assert!(is_protected_process_with_ppid(88, 2, "kworker/0:1").is_some());
        assert!(is_protected_process(88, "[kworker/0:1]").is_some());
        assert!(is_protected_process(2340, "node").is_none());

        assert!(validate_signal_request(1, "term", None).is_err());
        assert!(validate_signal_request(9_999_999, "term", None).is_err());
        assert!(validate_signal_request(999, "bad", None).is_err());
        assert!(validate_signal_request(999, "renice", Some(25)).is_err());
        assert_eq!(validate_signal_request(999, "term", None).unwrap(), "TERM");
        assert_eq!(validate_signal_request(999, "renice", Some(5)).unwrap(), "RENICE");

        let parsed = parse_process_detail(
            412,
            &json!({"found":true,"ppid":1,"user":"root","state":"Ss","cpu":1.2,"mem":0.5,"rss":1200,"elapsed":"10:00","comm":"sshd","cmdline":"/usr/sbin/sshd -D","cgroup":"system.slice/ssh.service","sockets":["LISTEN 0 128 0.0.0.0:22"],"startTime":"99812"}),
        )
        .unwrap();
        assert!(parsed.protected);
        assert_eq!(parsed.start_time, "99812");
        assert_eq!(parsed.sockets.len(), 1);
    }
}
