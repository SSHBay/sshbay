//! Fixed Python helper scripts for Docker & Podman inspection, logs, and actions.

use serde_json::Value;

pub const LIST_CONTAINERS_PY: &str = r#"import json, shutil, subprocess, time
t0 = time.monotonic()
def run(args, sec=3):
    if time.monotonic() - t0 > 18: return 124, ''
    p = subprocess.run(['/usr/bin/timeout','--signal=TERM','--kill-after=1s',str(sec)+'s']+args,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={'PATH':'/usr/local/bin:/usr/bin:/bin','LC_ALL':'C'})
    return p.returncode, p.stdout[:262144].decode('utf-8', errors='replace')
def clean_name(val):
    if isinstance(val, list): val = val[0] if val else ''
    return str(val or '').strip().strip('[]').split(',')[0].lstrip('/')
def fmt_ports(val):
    if isinstance(val, str): return val[:120]
    if isinstance(val, list):
        parts = []
        for p in val[:6]:
            if isinstance(p, dict):
                hi = p.get('host_ip') or p.get('HostIp') or '127.0.0.1'
                hp = p.get('host_port') or p.get('HostPort') or ''
                cp = p.get('container_port') or p.get('ContainerPort') or ''
                parts.append(f"{hi}:{hp}->{cp}" if hp else str(cp))
        return ', '.join(parts)[:120]
    return ''
out = {'runtimes':[],'containers':[],'stacks':[],'images':[],'volumes':[],'networks':[]}
stacks_map = {}
for rt in ('docker', 'podman'):
    exe = shutil.which(rt)
    if not exe: continue
    if rt == 'docker':
        c, ps = run([exe,'ps','-a','--format','{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}\t{{.CreatedAt}}\t{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.compose.project.working_dir"}}\t{{.Label "coolify.managed"}}'])
        if c != 0: continue
        out['runtimes'].append(rt)
        for line in ps.splitlines()[:64]:
            cols = (line.split('\t') + ['']*10)[:10]
            proj, state, wdir, coolify = cols[7].strip(), cols[3].strip().lower(), cols[8].strip(), cols[9].strip()
            out['containers'].append({'id':cols[0][:32],'name':clean_name(cols[1])[:80],'runtime':rt,'image':cols[2][:120],'state':state,'status':cols[4][:80],'ports':cols[5][:120],'createdAt':cols[6][:40],'composeProject':proj[:64]})
            if proj:
                ext_mgr = 'Coolify' if (coolify or '/data/coolify' in wdir or proj.lower() == 'coolify') else None
                st = stacks_map.setdefault((rt, proj), {'name':proj,'runtime':rt,'services':0,'running':0,'status':'stopped','workingDir':wdir or None,'externalManager':ext_mgr})
                if wdir and not st.get('workingDir'): st['workingDir'] = wdir
                if ext_mgr and not st.get('externalManager'): st['externalManager'] = ext_mgr
                st['services'] += 1
                if 'running' in state: st['running'] += 1
    else:
        c, ps = run([exe,'ps','-a','--format','json'])
        if c != 0: continue
        out['runtimes'].append(rt)
        try: items = json.loads(ps or '[]')
        except Exception: items = []
        if not isinstance(items, list): items = []
        for it in items[:64]:
            labels = it.get('Labels') or {}
            proj = str(labels.get('com.docker.compose.project') or labels.get('io.podman.compose.project') or '')
            wdir = str(labels.get('com.docker.compose.project.working_dir') or '')
            coolify = str(labels.get('coolify.managed') or '')
            state = str(it.get('State') or '').lower()
            cid = str(it.get('Id') or it.get('ID') or '')[:12]
            cname = clean_name(it.get('Names') or '')[:80]
            out['containers'].append({'id':cid,'name':cname,'runtime':rt,'image':str(it.get('Image') or '')[:120],'state':state,'status':str(it.get('Status') or state)[:80],'ports':fmt_ports(it.get('Ports')),'createdAt':str(it.get('CreatedAt') or '')[:40],'composeProject':proj[:64]})
            if proj:
                ext_mgr = 'Coolify' if (coolify or '/data/coolify' in wdir or proj.lower() == 'coolify') else None
                st = stacks_map.setdefault((rt, proj), {'name':proj,'runtime':rt,'services':0,'running':0,'status':'stopped','workingDir':wdir or None,'externalManager':ext_mgr})
                if wdir and not st.get('workingDir'): st['workingDir'] = wdir
                if ext_mgr and not st.get('externalManager'): st['externalManager'] = ext_mgr
                st['services'] += 1
                if 'running' in state: st['running'] += 1
    ci, im = run([exe,'images','--format','{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.Size}}'])
    if ci == 0:
        for line in im.splitlines()[:48]:
            cols = (line.split('\t') + ['']*4)[:4]
            out['images'].append({'id':cols[0][:24],'repository':cols[1][:96],'tag':cols[2][:40],'size':cols[3][:24],'createdSince':'','runtime':rt})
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

pub fn build_inspect_py(rt: &str, id: &str) -> String {
    format!(
        r#"import json, re, shutil, subprocess
KEY_MARKERS = ('PASS','SECRET','TOKEN','KEY','AUTH','CREDENTIAL','DSN','PRIVATE','COOKIE','JWT','CONNECTION_STRING','CONN_STR','SALT','HMAC','SIGNING','CERT','PEM','BEARER','OAUTH','SESSION_ID','WEBHOOK')
def is_secret_key(k):
    u = k.upper()
    if u == 'PWD': return False
    if u.endswith(('_PWD','_CRED','_CREDS','_PAT')) or u.startswith(('PWD_','CRED_','PAT_')): return True
    return any(m in u for m in KEY_MARKERS)
def is_secret_val(v):
    if '-----BEGIN' in v or 'Bearer ' in v: return True
    if re.search(r'://[^/\s:@]+:[^/\s@]+@', v): return True
    return v.startswith(('eyJ','ghp_','gho_','glpat-','sk-','AKIA','xoxb-','xoxp-'))
def redact(entry):
    s = str(entry)
    if '=' not in s: return s[:200]
    k, v = s.split('=', 1)
    if is_secret_key(k) or is_secret_val(v): return k[:80] + '=•••••••• (redacted)'
    return (k + '=' + v)[:200]
exe = shutil.which('{rt}')
if not exe:
    print(json.dumps({{'found':False}})); raise SystemExit(0)
p = subprocess.run(['/usr/bin/timeout','--signal=TERM','--kill-after=1s','6s',exe,'container','inspect','--','{id}'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={{'PATH':'/usr/local/bin:/usr/bin:/bin','LC_ALL':'C'}})
if p.returncode != 0:
    print(json.dumps({{'found':False}})); raise SystemExit(0)
arr = json.loads(p.stdout[:1048576].decode('utf-8', errors='replace'))
if not arr:
    print(json.dumps({{'found':False}})); raise SystemExit(0)
d = arr[0]
cfg = d.get('Config') or {{}}
host = d.get('HostConfig') or {{}}
st = d.get('State') or {{}}
net = d.get('NetworkSettings') or {{}}
mounts = [f"{{m.get('Source','')}} -> {{m.get('Destination','')}} ({{m.get('Mode') or ('rw' if m.get('RW') else 'ro')}})" for m in (d.get('Mounts') or [])[:32]]
ports = []
for k, v in (net.get('Ports') or {{}}).items():
    if isinstance(v, list) and v:
        for b in v[:4]:
            ports.append(f"{{k}} -> {{(b.get('HostIp') or '0.0.0.0')+':'+(b.get('HostPort') or '')}}")
    else:
        ports.append(f"{{k}} -> exposed")
nets = list((net.get('Networks') or {{}}).keys())
env = [redact(x) for x in (cfg.get('Env') or [])[:64]]
print(json.dumps({{'found':True,'id':str(d.get('Id',''))[:16],'name':str(d.get('Name','')).lstrip('/'),'image':str(cfg.get('Image','')),'state':str(st.get('Status','')),'restartPolicy':str((host.get('RestartPolicy') or {{}}).get('Name','')),'createdAt':str(d.get('Created',''))[:32],'ports':ports,'mounts':mounts,'networks':nets,'env':env}}))
"#
    )
}

pub fn build_logs_py(rt: &str, id: &str, tail: u16, timestamps: bool) -> String {
    let ts_flag = if timestamps { "'--timestamps'," } else { "" };
    format!(
        r#"import json, shutil, subprocess
exe = shutil.which('{rt}')
if not exe:
    print(json.dumps({{'lines':[]}})); raise SystemExit(0)
p = subprocess.run(['/usr/bin/timeout','--signal=TERM','--kill-after=1s','6s',exe,'logs',{ts_flag}'--tail','{tail}','--','{id}'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={{'PATH':'/usr/local/bin:/usr/bin:/bin','LC_ALL':'C'}})
lines = [l[:320] for l in p.stdout[:131072].decode('utf-8', errors='replace').splitlines()[:500]]
print(json.dumps({{'lines':lines}}))
"#
    )
}

pub fn build_action_py(rt: &str, id: &str, action: &str) -> String {
    format!(
        r#"import json, shutil, subprocess
exe = shutil.which('{rt}')
if not exe:
    print(json.dumps({{'ok':False,'error':'Container runtime not installed.'}})); raise SystemExit(0)
p = subprocess.run(['/usr/bin/timeout','--signal=TERM','--kill-after=1s','15s',exe,'container','{action}','--','{id}'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={{'PATH':'/usr/local/bin:/usr/bin:/bin','LC_ALL':'C'}})
if p.returncode != 0:
    err = (p.stderr or p.stdout).decode('utf-8', errors='replace').strip()[:220] or 'Action failed.'
    print(json.dumps({{'ok':False,'error':err}}))
else:
    print(json.dumps({{'ok':True,'runtime':'{rt}','containerId':'{id}','action':'{action}'}}))
"#
    )
}

pub fn str_arr(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default()
}
