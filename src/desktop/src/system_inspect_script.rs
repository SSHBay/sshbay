//! Static remote read-only Python probe for systemd timers, cron jobs, and UFW posture (OS-10).
//! Uses structured `systemctl --output=json` / `systemctl show` and strictly non-interactive `sudo -n ufw`.

pub const INSPECT_SCHEDULE_FW_PY: &str = r#"import datetime, glob, json, os, shutil, subprocess
def run(args, sec=5):
    try:
        p = subprocess.run(['/usr/bin/timeout','--signal=TERM','--kill-after=1s',f'{sec}s'] + args,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        return p.returncode, p.stdout[:131072].decode('utf-8', errors='replace'), p.stderr[:16384].decode('utf-8', errors='replace')
    except Exception:
        return 1, '', ''

def fmt_usec(val):
    if not isinstance(val, (int, float)) or val <= 0:
        return '-'
    try:
        dt = datetime.datetime.fromtimestamp(val / 1_000_000.0, tz=datetime.timezone.utc)
        return dt.strftime('%Y-%m-%d %H:%M UTC')
    except Exception:
        return '-'

def fmt_left(val):
    if not isinstance(val, (int, float)) or val <= 0:
        return '-'
    now_us = datetime.datetime.now(datetime.timezone.utc).timestamp() * 1_000_000.0
    diff = int((val - now_us) / 1_000_000.0)
    if diff <= 0:
        return 'due'
    if diff < 60:
        return f'{diff}s'
    if diff < 3600:
        return f'{diff // 60}m'
    if diff < 86400:
        return f'{diff // 3600}h {(diff % 3600) // 60}m'
    return f'{diff // 86400}d {(diff % 86400) // 3600}h'

timers = []
sc = shutil.which('systemctl')
if sc:
    rc, out, _ = run([sc, 'list-timers', '--all', '--no-pager', '--output=json'])
    parsed_json = False
    if rc == 0 and out.strip():
        try:
            arr = json.loads(out)
            if isinstance(arr, list):
                parsed_json = True
                for item in arr[:64]:
                    if not isinstance(item, dict):
                        continue
                    unit = str(item.get('unit') or '').strip()
                    if not unit:
                        continue
                    nxt = item.get('next')
                    lst = item.get('last')
                    timers.append({
                        'unit': unit[:80],
                        'activates': str(item.get('activates') or '-')[:80],
                        'nextRun': fmt_usec(nxt)[:40],
                        'lastRun': fmt_usec(lst)[:40],
                        'left': fmt_left(nxt)[:24],
                    })
        except Exception:
            parsed_json = False
    if not parsed_json:
        rc2, out2, _ = run([sc, 'show', '--type=timer', '--all', '--no-pager',
                            '--property=Id,Triggers,NextElapseUSecRealtime,LastTriggerUSec'])
        if rc2 == 0 and out2.strip():
            for block in out2.strip().split('\n\n')[:64]:
                kv = {}
                for ln in block.splitlines():
                    if '=' in ln:
                        k, v = ln.split('=', 1)
                        kv[k.strip()] = v.strip()
                unit = kv.get('Id', '')
                if not unit:
                    continue
                nxt = kv.get('NextElapseUSecRealtime') or '-'
                lst = kv.get('LastTriggerUSec') or '-'
                timers.append({
                    'unit': unit[:80],
                    'activates': (kv.get('Triggers') or '-')[:80],
                    'nextRun': ('-' if nxt in ('', 'n/a', '0') else nxt)[:40],
                    'lastRun': ('-' if lst in ('', 'n/a', '0') else lst)[:40],
                    'left': '-',
                })

cron_jobs = []
def parse_cron_lines(src, text, has_user):
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or ('=' in line and not line.startswith('@') and not line[0].isdigit() and not line[0] == '*'):
            continue
        toks = line.split()
        if line.startswith('@'):
            if has_user and len(toks) >= 3:
                cron_jobs.append({'source': src, 'schedule': toks[0][:32], 'user': toks[1][:32], 'command': ' '.join(toks[2:])[:180]})
            elif not has_user and len(toks) >= 2:
                cron_jobs.append({'source': src, 'schedule': toks[0][:32], 'user': os.environ.get('USER', 'user'), 'command': ' '.join(toks[1:])[:180]})
        elif len(toks) >= (7 if has_user else 6):
            sched = ' '.join(toks[:5])
            usr = toks[5] if has_user else os.environ.get('USER', 'user')
            cmd = ' '.join(toks[6:] if has_user else toks[5:])
            cron_jobs.append({'source': src, 'schedule': sched[:48], 'user': usr[:32], 'command': cmd[:180]})
        if len(cron_jobs) >= 80:
            break

ct = shutil.which('crontab')
if ct:
    rc, out, _ = run([ct, '-l'])
    if rc == 0: parse_cron_lines('user crontab', out, False)
for path in ['/etc/crontab'] + sorted(glob.glob('/etc/cron.d/*'))[:16]:
    try:
        if os.path.isfile(path) and os.access(path, os.R_OK):
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                parse_cron_lines(path, f.read(32768), True)
    except OSError:
        pass

fw_raw = ''
fw_backend = 'ufw'
ufw = shutil.which('ufw')
sudo_bin = shutil.which('sudo')
if ufw:
    if sudo_bin:
        rc0, out0, _ = run([sudo_bin, '-n', ufw, 'status', 'verbose'])
        if rc0 == 0 and out0.strip():
            fw_raw = out0
    if not fw_raw:
        rc, out, _ = run([ufw, 'status', 'verbose'])
        if rc == 0 and out.strip():
            fw_raw = out
    if not fw_raw:
        rc2, out2, _ = run([ufw, 'status', 'numbered'])
        if rc2 == 0 and out2.strip():
            fw_raw = out2
if not fw_raw:
    try:
        if os.path.isfile('/etc/ufw/ufw.conf') and os.access('/etc/ufw/ufw.conf', os.R_OK):
            with open('/etc/ufw/ufw.conf', 'r', encoding='utf-8', errors='replace') as f:
                txt = f.read(4096)
            fw_raw = 'Status: active (rules require sudo)' if 'ENABLED=yes' in txt else 'Status: inactive'
    except OSError:
        pass

print(json.dumps({'timers': timers, 'cronJobs': cron_jobs[:80], 'firewallBackend': fw_backend, 'firewallRaw': fw_raw[:32768]}, separators=(',', ':')))
"#;
