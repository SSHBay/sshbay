//! Fixed read-only Linux Python collector scripts (never mutate host state or read secret env).

pub const COMMON_PY: &str = r#"import json, os, re, selectors, signal, socket, stat, subprocess, time
def read(path):
    with open(path, 'r', encoding='ascii') as f:
        value = f.read(65537)
        if len(value) > 65536: raise ValueError('input limit')
        return value.strip()
def run(args, cap=65536, seconds=4):
    bounded = ['/usr/bin/timeout','--signal=TERM','--kill-after=1s',str(seconds)+'s'] + args
    p = subprocess.Popen(bounded, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}, start_new_session=True)
    data = bytearray(); deadline = time.monotonic() + seconds; completed = False
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout, selectors.EVENT_READ)
            while sel.get_map():
                if time.monotonic() >= deadline: raise TimeoutError()
                for key, _ in sel.select(min(.1, max(0, deadline-time.monotonic()))):
                    chunk = os.read(key.fileobj.fileno(), 4096)
                    if not chunk: sel.unregister(key.fileobj); continue
                    data.extend(chunk)
                    if len(data) > cap: raise ValueError('output limit')
        p.wait(timeout=max(.01, deadline-time.monotonic()))
        completed = True
        return p.returncode, data.decode('utf-8', errors='replace')
    finally:
        if not completed or p.poll() is None:
            try: os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError: pass
        if p.poll() is None: p.wait(timeout=1)
        p.stdout.close()
def cancelled(_signal, _frame): raise SystemExit(124)
signal.signal(signal.SIGTERM, cancelled)
def safe(value, limit=256):
    value = str(value)
    if not value or len(value) > limit or any(ord(c)<32 or ord(c)==127 for c in value): raise ValueError('invalid field')
    return value
observed = int(time.time())
code, account = run(['/usr/bin/id','-un'], 256)
if code: raise ValueError('account unavailable')
identity = {'machine': read('/etc/machine-id'), 'boot': read('/proc/sys/kernel/random/boot_id'),
    'account': account.strip(), 'hostname': socket.gethostname(), 'observed': observed}
result = {'protocol':1, 'identity':identity}
def finish():
    identity['endBoot'] = read('/proc/sys/kernel/random/boot_id')
    text = json.dumps(result, separators=(',',':'), allow_nan=False)
    if len(text) > 480000: raise ValueError('output limit')
    print(text)
"#;

pub const METRICS_BODY: &str = r#"
m = {'cpu':None,'memory':None,'uptime':None,'memoryTotal':None,'memoryAvailable':None,
     'iowait':None,'steal':None,'cpus':None,'load1':None,'disks':[],'reboot':None,
     'cpuState':'unavailable','memoryState':'unavailable','diskState':'unavailable','uptimeState':'unavailable'}
def cpu():
    lines = read('/proc/stat').splitlines()
    first = lines[0].split()
    if first[0] != 'cpu' or len(first) < 9: raise ValueError('invalid CPU sample')
    values = [int(x) for x in first[1:9]]
    if any(x<0 for x in values): raise ValueError('invalid CPU counters')
    return values, sum(1 for line in lines if re.match(r'^cpu[0-9]+ ',line))
try:
    a, count = cpu(); m['cpus'] = count
    m['cpuState'] = 'pending'; time.sleep(1)
    b, secondCount = cpu()
    delta = [y-x for x,y in zip(a,b)]; total = sum(delta)
    if total <= 0 or any(x<0 for x in delta) or count != secondCount: raise ValueError('CPU interval unavailable')
    m['cpu'] = 100 * (total-delta[3]-delta[4])/total
    m['iowait'] = 100*delta[4]/total; m['steal'] = 100*delta[7]/total; m['cpuState']='fresh'
except PermissionError: m['cpuState']='denied'
except (OSError,ValueError): pass
try:
    mem = {}
    for line in read('/proc/meminfo').splitlines():
        key, value = line.split(':',1)
        if key in ['MemTotal','MemAvailable']: mem[key] = int(value.strip().split()[0])*1024
    total, available = mem['MemTotal'], mem['MemAvailable']
    if total <= 0 or available < 0 or available > total: raise ValueError('invalid memory')
    m.update(memory=100*(total-available)/total,memoryTotal=total,memoryAvailable=available,memoryState='fresh')
except PermissionError: m['memoryState']='denied'
except (OSError,ValueError,KeyError): pass
try:
    uptime = float(read('/proc/uptime').split()[0])
    if uptime < 0: raise ValueError('invalid uptime')
    m['uptime']=int(uptime); m['uptimeState']='fresh'
except PermissionError: m['uptimeState']='denied'
except (OSError,ValueError,IndexError): pass
try: m['load1']=float(read('/proc/loadavg').split()[0])
except (OSError,ValueError,IndexError): pass
try:
    code, output = run(['/usr/bin/df','-P','-B1','-T','-x','tmpfs','-x','devtmpfs','-x','squashfs','-x','efivarfs'], 65536)
    if code: raise ValueError('disk unavailable')
    rows = output.splitlines()[1:]
    if len(rows)>128: rows=rows[:128]; m['diskState']='partial'
    else: m['diskState']='fresh'
    for row in rows:
        values = row.split(None, 6)
        if len(values)!=7: m['diskState']='partial'; continue
        fs, kind, total, used, available, capacity, mount = values
        mount = re.sub(r'\\([0-7]{3})',lambda x:chr(int(x.group(1),8)),mount)
        total, used, available = int(total), int(used), max(0,int(available))
        if total<=0: continue
        inodes=freeInodes=inodePercent=None
        try:
            st=os.statvfs(mount)
            if 0 < st.f_files <= 9223372036854775807 and 0 <= st.f_favail <= st.f_files:
                inodes=st.f_files; freeInodes=st.f_favail; inodePercent=100*(inodes-freeInodes)/inodes
            else: m['diskState']='partial'
        except OSError: m['diskState']='partial'
        m['disks'].append({'mount':safe(mount,512),'total':total,'available':available,
            'percent':min(100,100*used/max(1,used+available)),'inodes':inodes,'freeInodes':freeInodes,'inodePercent':inodePercent})
    if not m['disks']: m['diskState']='unavailable'
except PermissionError: m['diskState']='denied'
except (OSError,ValueError,TimeoutError,subprocess.TimeoutExpired): m['diskState']='unavailable'; m['disks']=[]
try:
    os.stat('/var/run/reboot-required'); m['reboot']=True
except FileNotFoundError: m['reboot']=False
except OSError: pass
result['metrics']=m
finish()
"#;

pub const WORKLOADS_BODY: &str = r#"
w={'items':[],'systemd':'unavailable','docker':'unavailable','pm2':'unsupported'}
try:
    code, output=run(['/usr/bin/systemctl','show','*.service','--type=service','--all','--no-pager',
        '--property=Id,LoadState,ActiveState,SubState,NRestarts'], 262144, 5)
    if code: raise ValueError('systemd unavailable')
    blocks=output.strip().split('\n\n') if output.strip() else []
    w['systemd']='fresh'
    if len(blocks)>128: blocks=blocks[:128]; w['systemd']='partial'
    for block in blocks:
        props=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
        if props.get('LoadState')!='loaded': continue
        name=safe(props['Id']); active=safe(props.get('ActiveState','unknown'),40)
        if not re.fullmatch(r'[A-Za-z0-9_.@:\-]+\.service',name): w['systemd']='partial'; continue
        restart=props.get('NRestarts','')
        w['items'].append({'id':name,'name':name,'kind':'systemd','owner':'Systemd',
            'runtime':{'active':'running','inactive':'stopped'}.get(active,active),'health':'unconfigured',
            'restarts':int(restart) if restart.isdigit() else None,
            'detail':'Unit state only; application health and dependencies are unverified.'})
except PermissionError: w['systemd']='denied'
except (OSError,ValueError,KeyError,TimeoutError,subprocess.TimeoutExpired): w['systemd']='unavailable'
try:
    if not os.access('/var/run/docker.sock',os.R_OK|os.W_OK):
        w['docker']='denied' if os.path.exists('/var/run/docker.sock') else 'unavailable'
    else:
        docker=['/usr/bin/docker','--host','unix:///var/run/docker.sock','--config','/nonexistent-sshbay-read-config']
        code, output=run(docker+['ps','--all','--no-trunc','--format','{{.ID}}'], 16384, 3)
        if code: raise ValueError('docker unavailable')
        ids=output.splitlines(); w['docker']='fresh'
        if len(ids)>128: ids=ids[:128]; w['docker']='partial'
        if any(not re.fullmatch(r'[a-f0-9]{64}',x) for x in ids): raise ValueError('invalid container ID')
        template='{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Image}},"runtime":{{json .State.Status}},"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}"unconfigured"{{end}},"restarts":{{.RestartCount}},"coolify":{{json (index .Config.Labels "coolify.managed")}},"compose":{{json (index .Config.Labels "com.docker.compose.project")}}}'
        if ids:
            code, output=run(docker+['inspect','--format',template]+ids, 96000, 4)
            if code: raise ValueError('container details unavailable')
            rows=output.splitlines()
            if len(rows)!=len(ids): raise ValueError('incomplete container details')
            for row in rows:
                item=json.loads(row)
                if item['id'] not in ids: raise ValueError('container identity mismatch')
                coolify=item['coolify']; compose=item['compose']
                owner='Coolify' if coolify else 'Compose: '+safe(compose,100) if compose else 'Unknown'
                w['items'].append({'id':safe(item['id']),'name':safe(item['name']).lstrip('/'),'kind':'container',
                    'owner':owner,'runtime':safe(item['runtime'],40),'health':{'healthy':'passing','unhealthy':'failing'}.get(item['health'],item['health']),
                    'restarts':item['restarts'],'detail':'Image '+safe(item['image'],100)+'; ownership labels only; lifecycle actions unavailable.'})
except PermissionError: w['docker']='denied'
except (OSError,ValueError,KeyError,TypeError,TimeoutError,subprocess.TimeoutExpired): w['docker']='unavailable'
result['workloads']=w
finish()
"#;

pub const UPDATES_BODY: &str = r#"
u={'items':[],'state':'unavailable','indexTime':None,'automatic':'Unknown',
    'constraints':'Evaluated via read-only APT DepCache (phasing, holds, and --no-remove dependency checks); restart impact remains unverified.'}
try:
    import apt_pkg
    apt_pkg.init_config()
    apt_pkg.config.set('Dir::Cache::pkgcache',''); apt_pkg.config.set('Dir::Cache::srcpkgcache','')
    root_pins_unreadable=False
    pref_file=apt_pkg.config.find_file('Dir::Etc::preferences')
    if pref_file and os.path.exists(pref_file) and not os.access(pref_file, os.R_OK):
        apt_pkg.config.set('Dir::Etc::preferences','/dev/null'); root_pins_unreadable=True
    pref_dir=apt_pkg.config.find_dir('Dir::Etc::preferencesparts')
    if pref_dir and os.path.isdir(pref_dir):
        try:
            with os.scandir(pref_dir) as p_entries:
                for pe in p_entries:
                    if pe.is_file(follow_symlinks=True) and not os.access(pe.path, os.R_OK):
                        apt_pkg.config.set('Dir::Etc::preferencesparts','/dev/null'); root_pins_unreadable=True; break
        except OSError:
            apt_pkg.config.set('Dir::Etc::preferencesparts','/dev/null'); root_pins_unreadable=True
    if root_pins_unreadable:
        u['constraints']='Evaluated via read-only APT DepCache (some root-only pin files were unreadable; helper preview verifies exact root policy).'
    apt_pkg.init_system()
    cache=apt_pkg.Cache(None); depcache=apt_pkg.DepCache(cache)
    phasing_fn=getattr(depcache,'phasing_applied',None)
    def is_phased(p):
        if not callable(phasing_fn): return False
        try: return bool(phasing_fn(p))
        except (AttributeError,TypeError,SystemError,apt_pkg.Error): return False
    native_arch=apt_pkg.config.find('APT::Architecture')
    u['state']='fresh'
    held_pkgs=[p for p in cache.packages if p.current_ver is not None and p.selected_state==apt_pkg.SELSTATE_HOLD]
    raw_rows=[]; sim_pkgs=[]
    for pkg in cache.packages:
        installed=pkg.current_ver
        if installed is None: continue
        candidate=depcache.get_candidate_ver(pkg)
        held=pkg.selected_state==apt_pkg.SELSTATE_HOLD
        newer=candidate is not None and apt_pkg.version_compare(candidate.ver_str,installed.ver_str)>0
        if not held and not newer: continue
        if len(raw_rows)>=256: u['state']='partial'; break
        origins=[]; category='unknown'
        if candidate:
            for f,_ in candidate.file_list:
                if f.origin: origins.append(safe(f.origin,80)+':'+safe(f.archive or 'unknown',80))
            ubuntu=[f for f,_ in candidate.file_list if f.origin=='Ubuntu']
            if any(f.archive.endswith('-security') for f in ubuntu): category='security'
            elif ubuntu: category='ubuntu'
            elif origins: category='vendor'
        elig='installable'
        if held: elig='held'
        elif is_phased(pkg): elig='phased'
        elif not depcache.is_upgradable(pkg): elig='pinnedBlocked'
        else: sim_pkgs.append(pkg)
        get_full=getattr(pkg,'get_fullname',None)
        name=get_full(True) if callable(get_full) else (pkg.name+(':'+installed.arch if installed.arch not in [native_arch,'all'] else ''))
        raw_rows.append((pkg,{'name':safe(name),'installed':safe(installed.ver_str),
            'candidate':safe(candidate.ver_str) if candidate else None,'category':'held' if held else category,
            'origin':'; '.join(sorted(set(origins)))[:256] or 'Unknown','eligibility':elig}))
    sim_states={}; sim_incomplete=False
    if sim_pkgs:
        def held_or_down_bad(dc):
            if any(dc.marked_upgrade(h) or dc.marked_delete(h) or dc.marked_downgrade(h) for h in held_pkgs): return True
            return any(dc.marked_downgrade(x) for x in cache.packages if x.current_ver is not None)
        sim_start=time.monotonic()
        try:
            with apt_pkg.ActionGroup(depcache):
                res=apt_pkg.ProblemResolver(depcache)
                for p in sim_pkgs: depcache.mark_install(p,False,True); res.clear(p); res.protect(p)
                for hp in held_pkgs: res.protect(hp)
                for p in sim_pkgs: depcache.mark_install(p,True,True)
                if depcache.broken_count>0:
                    try: res.resolve(True)
                    except SystemError: pass
            batch_clean=(depcache.broken_count==0 and depcache.del_count==0 and not held_or_down_bad(depcache))
            retest=[]
            if batch_clean:
                for p in sim_pkgs:
                    if depcache.marked_upgrade(p): sim_states[p.id]='installable'
                    else: retest.append(p)
            else:
                try:
                    depcache.init()
                    depcache.upgrade(False)
                    up_clean=(depcache.broken_count==0 and depcache.del_count==0 and not held_or_down_bad(depcache))
                    for p in sim_pkgs:
                        if up_clean and depcache.marked_upgrade(p): sim_states[p.id]='installable'
                        else: retest.append(p)
                except (SystemError,RuntimeError,apt_pkg.Error):
                    retest=list(sim_pkgs)
            for idx,p in enumerate(retest):
                if idx>=64 or (time.monotonic()-sim_start)>=8.0:
                    sim_incomplete=True; break
                try:
                    depcache.init()
                    with apt_pkg.ActionGroup(depcache):
                        r1=apt_pkg.ProblemResolver(depcache)
                        depcache.mark_install(p,False,True); r1.clear(p); r1.protect(p)
                        for hp in held_pkgs: r1.protect(hp)
                        depcache.mark_install(p,True,True)
                        if depcache.broken_count>0:
                            try: r1.resolve(True)
                            except SystemError: pass
                    if depcache.del_count>0: sim_states[p.id]='requiresRemoval'
                    elif depcache.broken_count>0 or not depcache.marked_upgrade(p) or held_or_down_bad(depcache): sim_states[p.id]='dependencyConflict'
                    else: sim_states[p.id]='installable'
                except (SystemError,RuntimeError,apt_pkg.Error):
                    sim_states[p.id]='dependencyConflict'
        except (SystemError,RuntimeError,apt_pkg.Error):
            sim_incomplete=True
    for pkg,row in raw_rows:
        if pkg.id in sim_states: row['eligibility']=sim_states[pkg.id]
        elif pkg in sim_pkgs:
            row['eligibility']='unverified'; sim_incomplete=True
        u['items'].append(row)
    if sim_incomplete:
        if u['state']=='fresh': u['state']='partial'
        u['constraints']+=' Some kept-back candidates exceeded read-only check budget and stay unverified until preview.'
except PermissionError: u['state']='denied'
except (ImportError,OSError,ValueError,AttributeError,SystemError,apt_pkg.Error if 'apt_pkg' in globals() else RuntimeError):
    u['state']='unavailable'; u['items']=[]
try:
    times=[]
    with os.scandir('/var/lib/apt/lists') as entries:
        for entry in entries:
            if entry.name.endswith(('_InRelease','_Release')) and entry.is_file(follow_symlinks=False):
                times.append(int(entry.stat(follow_symlinks=False).st_mtime))
    if times:
        stamps=[max(times)]
        try:
            st=os.lstat('/var/lib/apt/periodic/update-success-stamp')
            if stat.S_ISREG(st.st_mode) and st.st_uid==0: stamps.append(int(st.st_mtime))
        except OSError: pass
        try:
            st=os.lstat('/var/lib/apt/lists')
            if stat.S_ISDIR(st.st_mode) and st.st_uid==0: stamps.append(int(st.st_mtime))
        except OSError: pass
        u['indexTime']=max(stamps)
    elif u['state']=='fresh': u['state']='partial'
except PermissionError:
    if u['state']=='fresh': u['state']='partial'
except OSError:
    if u['state']=='fresh': u['state']='partial'
try:
    code, output=run(['/usr/bin/systemctl','show','apt-daily-upgrade.timer','apt-daily-upgrade.service',
        '--no-pager','--property=Id,ActiveState,UnitFileState,LastTriggerUSec,Result,ExecMainStartTimestampMonotonic'], 4096, 2)
    if code==0:
        parts=[]
        for block in output.strip().split('\n\n'):
            p=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
            if p.get('Id')=='apt-daily-upgrade.timer': parts.append('Timer '+safe(p.get('ActiveState','unknown'),40)+' / '+safe(p.get('UnitFileState','unknown'),40))
            elif p.get('Id')=='apt-daily-upgrade.service':
                started=p.get('ExecMainStartTimestampMonotonic','0')
                parts.append('Last service result '+safe(p.get('Result','unknown'),40) if started.isdigit() and int(started)>0 else 'No recorded unattended-update service run')
        if parts: u['automatic']='; '.join(parts)+'; vendor coverage unverified'
except (OSError,ValueError,TimeoutError,subprocess.TimeoutExpired): pass
result['updates']=u
finish()
"#;

pub fn wrap_python_timeout(script: &str, secs: u64) -> String {
    let escaped = script.replace('\'', "'\\''");
    let effective = secs.clamp(1, 3600);
    format!("/usr/bin/timeout --signal=TERM --kill-after=1s {effective}s /usr/bin/python3 -I -c '{escaped}'")
}

pub fn wrap_python(script: &str) -> String {
    wrap_python_timeout(script, 18)
}
