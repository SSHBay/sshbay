//! Read-only host diagnostics: listening ports (`ss -tuln`), top processes (`ps`),
//! active sessions (`who`), firewall state, and live Docker container resource stats.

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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListeningPort {
    pub proto: String,
    pub address: String,
    pub port: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessStat {
    pub pid: u32,
    pub user: String,
    pub cpu_percent: f64,
    pub mem_percent: f64,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerStat {
    pub name: String,
    pub cpu_percent: String,
    pub mem_usage: String,
    pub mem_percent: String,
    pub net_io: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostDiagnostics {
    pub observed_at: String,
    pub firewall: String,
    pub sessions: Vec<String>,
    pub ports: Vec<ListeningPort>,
    pub top_processes: Vec<ProcessStat>,
    pub container_stats: Vec<ContainerStat>,
}

const DIAG_PY: &str = r#"import json, os, subprocess
def run(args, sec=4, cap=65536):
    p = subprocess.run(['/usr/bin/timeout','--signal=TERM','--kill-after=1s',str(sec)+'s']+args,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    return p.returncode, p.stdout[:cap].decode('utf-8', errors='replace')

out = {'firewall':'Unknown','sessions':[],'ports':[],'procs':[],'containers':[]}
try:
    c, s = run(['/usr/bin/ss','-tuln','--no-header'])
    if c == 0:
        for line in s.splitlines()[:120]:
            parts = line.split()
            if len(parts) < 5: continue
            proto, state, local = parts[0], parts[1], parts[4]
            if ':' in local:
                addr, port = local.rsplit(':', 1)
            else:
                addr, port = local, ''
            out['ports'].append({'proto':proto[:10],'state':state[:16],'address':addr[:64],'port':port[:10]})
except OSError: pass

try:
    c, s = run(['/usr/bin/ps','-eo','pid=,user:20=,pcpu=,pmem=,comm=','--sort=-pcpu'])
    if c == 0:
        for line in s.splitlines()[:30]:
            parts = line.split(None, 4)
            if len(parts) == 5:
                try:
                    out['procs'].append({'pid':int(parts[0]),'user':parts[1][:32],'cpu':float(parts[2]),'mem':float(parts[3]),'cmd':parts[4].strip()[:64]})
                except ValueError: pass
except OSError: pass

try:
    c, s = run(['/usr/bin/who'])
    if c == 0:
        out['sessions'] = [l.strip()[:120] for l in s.splitlines()[:20] if l.strip()]
except OSError: pass

try:
    c, s = run(['/usr/bin/systemctl','is-active','ufw.service','nftables.service','fail2ban.service'])
    lines = s.splitlines()
    labels = ['ufw','nftables','fail2ban']
    parts = [f'{labels[i]}: {lines[i].strip()}' for i in range(min(len(labels), len(lines)))]
    if parts: out['firewall'] = ' · '.join(parts)
except OSError: pass

try:
    if os.access('/var/run/docker.sock', os.R_OK | os.W_OK):
        c, s = run(['/usr/bin/docker','--host','unix:///var/run/docker.sock','--config','/nonexistent-sshbay-read-config',
            'stats','--no-stream','--format','{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.NetIO}}'], sec=5)
        if c == 0:
            for line in s.splitlines()[:48]:
                cols = line.split('\t')
                if len(cols) == 5:
                    out['containers'].append({'name':cols[0][:80],'cpu':cols[1][:16],'mem':cols[2][:40],'memPct':cols[3][:16],'net':cols[4][:40]})
except OSError: pass

print(json.dumps(out, separators=(',',':')))
"#;

pub async fn collect_host_diagnostics(
    data_dir: &Path,
    store: &Store,
    observations: &ObservationManager,
    server_id: &str,
) -> AppResult<HostDiagnostics> {
    let profile = store.get_server(server_id)?;
    crate::asset_query::require_linux_server(store.db_path(), server_id, "Host diagnostics")?;
    if !profile.access.view {
        return Err(AppError::forbidden("viewDenied", "View access is required to inspect host diagnostics."));
    }
    let (binding, target) = crate::commander_types::verified_fresh_binding(observations, server_id).await?;
    let lease = acquire_pinned_known_hosts(data_dir, &binding, &target.host_key)?;
    let out = run_ssh(&binding, Some(&lease.path), &wrap_python(DIAG_PY), None, Duration::from_secs(24), 128 * 1024).await?;
    if out.host_key.as_deref() != Some(target.host_key.as_str()) {
        return Err(AppError::conflict("remoteIdentityChanged", "SSH host key verification mismatch."));
    }
    if out.exit_code != 0 {
        return Err(AppError::unavailable("diagnosticsFailed", "Could not collect host diagnostics."));
    }
    let root: Value = serde_json::from_str(out.stdout.trim())
        .map_err(|_| AppError::unavailable("invalidObservation", "Invalid diagnostics payload."))?;

    let ports = root
        .get("ports")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    Some(ListeningPort {
                        proto: p.get("proto")?.as_str()?.into(),
                        address: p.get("address")?.as_str()?.into(),
                        port: p.get("port")?.as_str()?.into(),
                        state: p.get("state")?.as_str()?.into(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let top_processes = root
        .get("procs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    Some(ProcessStat {
                        pid: p.get("pid")?.as_u64()? as u32,
                        user: p.get("user")?.as_str()?.into(),
                        cpu_percent: p.get("cpu")?.as_f64()?,
                        mem_percent: p.get("mem")?.as_f64()?,
                        command: p.get("cmd")?.as_str()?.into(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let container_stats = root
        .get("containers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|c| {
                    Some(ContainerStat {
                        name: c.get("name")?.as_str()?.into(),
                        cpu_percent: c.get("cpu")?.as_str()?.into(),
                        mem_usage: c.get("mem")?.as_str()?.into(),
                        mem_percent: c.get("memPct")?.as_str()?.into(),
                        net_io: c.get("net")?.as_str()?.into(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let sessions = root
        .get("sessions")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();

    Ok(HostDiagnostics {
        observed_at: Utc::now().to_rfc3339(),
        firewall: root.get("firewall").and_then(Value::as_str).unwrap_or("Unknown").into(),
        sessions,
        ports,
        top_processes,
        container_stats,
    })
}
