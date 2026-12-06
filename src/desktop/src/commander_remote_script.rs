//! Static remote Python script for SSHBay Commander file operations.
//! Receives all arguments as JSON over stdin (zero shell interpolation), enforces
//! protected path guards on both source and destination, blocks self/subdirectory
//! copy/move, and refuses to overwrite existing directories.

pub const REMOTE_COMMANDER_PY: &str = r#"import base64, grp, hashlib, json, os, pwd, shutil, stat, sys
req = json.loads(sys.stdin.read())
op = req['op']
home = os.path.realpath(os.path.expanduser('~'))
protected = {'/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib64', '/opt', '/proc', '/root', '/run', '/sbin', '/srv', '/sys', '/tmp', '/usr', '/var', home}

def fail(code, msg):
    print(json.dumps({'ok': False, 'code': code, 'message': msg}, separators=(',', ':')))
    sys.exit(0)

def owner_name(uid):
    try: return pwd.getpwuid(uid).pw_name
    except Exception: return str(uid)

def group_name(gid):
    try: return grp.getgrgid(gid).gr_name
    except Exception: return str(gid)

def check_clean(p):
    if not isinstance(p, str) or not p.startswith('/') or '\x00' in p or '..' in p.split('/'):
        fail('invalidPath', 'Invalid remote path.')
    return os.path.normpath(p)

def is_same_or_subpath(candidate, root):
    if candidate == root:
        return True
    prefix = '/' if root == '/' else root + '/'
    return candidate.startswith(prefix)

def check_copy_move_paths(src, dst_dir, overwrite):
    real_src = os.path.realpath(src)
    real_dir = os.path.realpath(dst_dir)
    if not os.path.isdir(real_dir):
        fail('notADirectory', 'Destination directory does not exist.')
    base = os.path.basename(src)
    if not base or base in ('.', '..'):
        fail('invalidPath', 'Invalid source filename.')
    dst = os.path.join(real_dir, base)
    real_dst = os.path.realpath(dst) if os.path.lexists(dst) else os.path.normpath(dst)
    if is_same_or_subpath(real_dst, real_src) or is_same_or_subpath(real_dir, real_src):
        fail('invalidPath', 'Cannot copy or move an item onto itself or into its own subdirectory.')
    if dst in protected or real_dst in protected:
        fail('protectedPath', 'Refusing to overwrite a protected root, $HOME, or system directory.')
    if os.path.lexists(dst):
        if not overwrite:
            fail('fileExists', 'Destination already exists.')
        if os.path.isdir(dst) and not os.path.islink(dst):
            fail('fileExists', 'Cannot overwrite an existing directory.')
    return dst

try:
    if op == 'list':
        raw_p = req['path']
        if isinstance(raw_p, str) and (raw_p == '~' or raw_p.startswith('~/')):
            if '\x00' in raw_p or '\\' in raw_p or any(seg in ('.', '..') for seg in raw_p.split('/')):
                fail('invalidPath', 'Invalid remote path.')
            raw_p = home if raw_p == '~' else os.path.join(home, raw_p[2:])
        target = os.path.realpath(check_clean(raw_p))
        entries, truncated = [], False
        with os.scandir(target) as it:
            for e in it:
                if len(entries) >= 512:
                    truncated = True
                    break
                try:
                    st = e.stat(follow_symlinks=False)
                    is_link = stat.S_ISLNK(st.st_mode)
                    is_dir = stat.S_ISDIR(st.st_mode) or (is_link and e.is_dir(follow_symlinks=True))
                    kind = 'dir' if is_dir else ('link' if is_link else 'file')
                    link_to = os.readlink(e.path) if is_link else None
                    entries.append({
                        'name': e.name, 'path': os.path.join(target, e.name), 'kind': kind,
                        'size': 0 if is_dir else int(st.st_size), 'mode': stat.filemode(st.st_mode),
                        'modeOctal': f'{stat.S_IMODE(st.st_mode):04o}',
                        'owner': owner_name(st.st_uid), 'group': group_name(st.st_gid),
                        'mtime': int(st.st_mtime), 'symlinkTarget': link_to
                    })
                except OSError:
                    pass
        entries.sort(key=lambda x: (0 if x['kind'] == 'dir' else 1, x['name'].lower()))
        parent = os.path.dirname(target) if target != '/' else None
        print(json.dumps({'ok': True, 'path': target, 'parent': parent, 'homeDir': home, 'truncated': truncated, 'entries': entries}, separators=(',', ':')))
    elif op == 'preview':
        target = os.path.realpath(check_clean(req['path']))
        st = os.stat(target)
        if not stat.S_ISREG(st.st_mode): fail('notAFile', 'Target is not a regular file.')
        cap = 131072
        with open(target, 'rb') as f: raw = f.read(cap + 1)
        data = raw[:cap]
        print(json.dumps({'ok': True, 'path': target, 'size': int(st.st_size), 'truncated': len(raw) > cap, 'b64': base64.b64encode(data).decode('ascii')}, separators=(',', ':')))
    elif op == 'stat':
        raw_p = check_clean(req['path'])
        st = os.lstat(raw_p)
        is_link = stat.S_ISLNK(st.st_mode)
        is_dir = stat.S_ISDIR(st.st_mode) or (is_link and os.path.isdir(raw_p))
        kind = 'dir' if is_dir else ('link' if is_link else 'file')
        link_to = os.readlink(raw_p) if is_link else None
        digest = None
        if req.get('sha256') and not is_dir:
            real_f = os.path.realpath(raw_p)
            fst = os.stat(real_f)
            if stat.S_ISREG(fst.st_mode) and fst.st_size <= 268435456:
                h = hashlib.sha256()
                with open(real_f, 'rb') as f:
                    while True:
                        b = f.read(65536)
                        if not b: break
                        h.update(b)
                digest = h.hexdigest()
        print(json.dumps({'ok': True, 'path': raw_p, 'name': os.path.basename(raw_p) or '/', 'kind': kind, 'size': int(st.st_size), 'mode': stat.filemode(st.st_mode), 'modeOctal': f'{stat.S_IMODE(st.st_mode):04o}', 'owner': owner_name(st.st_uid), 'group': group_name(st.st_gid), 'mtime': int(st.st_mtime), 'symlinkTarget': link_to, 'sha256': digest}, separators=(',', ':')))
    elif op == 'mkdir':
        parent = os.path.realpath(check_clean(req['parent']))
        name = req['name']
        if '/' in name or name in ('', '.', '..'): fail('invalidName', 'Invalid folder name.')
        dst = os.path.join(parent, name)
        os.mkdir(dst)
        print(json.dumps({'ok': True, 'path': dst}, separators=(',', ':')))
    elif op == 'rename':
        src = check_clean(req['path'])
        if src in protected or os.path.realpath(src) in protected: fail('protectedPath', 'Cannot rename a protected directory.')
        name = req['newName']
        if '/' in name or name in ('', '.', '..'): fail('invalidName', 'Invalid target name.')
        dst = os.path.join(os.path.dirname(src), name)
        if dst in protected or (os.path.lexists(dst) and os.path.realpath(dst) in protected):
            fail('protectedPath', 'Cannot rename onto a protected directory.')
        if os.path.lexists(dst): fail('fileExists', 'Target already exists.')
        os.rename(src, dst)
        print(json.dumps({'ok': True, 'path': dst}, separators=(',', ':')))
    elif op == 'copy':
        src = check_clean(req['src'])
        overwrite = bool(req.get('overwrite'))
        dst = check_copy_move_paths(src, check_clean(req['destDir']), overwrite)
        src_is_dir = os.path.isdir(src) and not os.path.islink(src)
        if os.path.lexists(dst):
            if src_is_dir:
                fail('fileExists', 'Cannot overwrite an existing entry with a directory.')
            os.unlink(dst)
        if src_is_dir:
            shutil.copytree(src, dst, symlinks=True)
        else:
            shutil.copy2(src, dst, follow_symlinks=False)
        print(json.dumps({'ok': True, 'path': dst}, separators=(',', ':')))
    elif op == 'move':
        src = check_clean(req['src'])
        if src in protected or os.path.realpath(src) in protected: fail('protectedPath', 'Cannot move a protected directory.')
        overwrite = bool(req.get('overwrite'))
        dst = check_copy_move_paths(src, check_clean(req['destDir']), overwrite)
        src_is_dir = os.path.isdir(src) and not os.path.islink(src)
        if os.path.lexists(dst):
            if src_is_dir:
                fail('fileExists', 'Cannot overwrite an existing entry with a directory.')
            os.unlink(dst)
        shutil.move(src, dst)
        print(json.dumps({'ok': True, 'path': dst}, separators=(',', ':')))
    elif op == 'delete':
        target = check_clean(req['path'])
        real = os.path.realpath(target)
        if target in protected or real in protected:
            fail('protectedPath', 'Refusing to delete / or $HOME or a core system directory.')
        st = os.lstat(target)
        if stat.S_ISDIR(st.st_mode): shutil.rmtree(target)
        else: os.unlink(target)
        print(json.dumps({'ok': True, 'deleted': target}, separators=(',', ':')))
    elif op == 'chmod':
        target = check_clean(req['path'])
        if target in protected or os.path.realpath(target) in protected: fail('protectedPath', 'Cannot chmod protected root directory.')
        st_check = os.lstat(target)
        if stat.S_ISLNK(st_check.st_mode): fail('invalidPath', 'Cannot change permissions directly on a symlink.')
        mode = int(req['mode'])
        if mode < 0 or mode > 0o7777: fail('invalidMode', 'Mode out of bounds.')
        os.chmod(target, mode)
        st = os.lstat(target)
        print(json.dumps({'ok': True, 'path': target, 'mode': stat.filemode(st.st_mode), 'modeOctal': f'{stat.S_IMODE(st.st_mode):04o}'}, separators=(',', ':')))
    else:
        fail('invalidOp', 'Unsupported commander op.')
except PermissionError as e:
    fail('permissionDenied', str(e))
except FileNotFoundError as e:
    fail('notFound', str(e))
except FileExistsError as e:
    fail('fileExists', str(e))
except Exception as e:
    fail('remoteFileOpFailed', str(e))
"#;
