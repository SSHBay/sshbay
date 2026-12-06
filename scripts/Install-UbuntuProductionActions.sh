#!/bin/sh
# Explicit production action helper installer for an Ubuntu VPS.
# Installs ONLY root-owned helper code, policy.json, journal, and exact no-argument sudoers rule.
# Never modifies APT sources, holds, installed packages, or /etc/sshbay-cve.
set -eu
umask 077

test "$(id -u)" = 0
if [ "${1:-}" = "--uninstall" ]; then
    test "$#" -ge 1
    if [ -e /etc/sshbay-actions.json ] || [ -L /etc/sshbay-actions.json ]; then
        echo 'Isolated qualification policy exists; refusing production uninstall on this host.' >&2
        exit 1
    fi
    for p in /etc/sudoers.d/sshbay-actions /usr/local/libexec/sshbay-action /usr/local/lib/sshbay-actions /etc/sshbay-actions; do
        if [ -L "$p" ]; then
            echo "Refusing to remove unexpected symlink: $p" >&2
            exit 1
        fi
    done
    rm -f /etc/sudoers.d/sshbay-actions /usr/local/libexec/sshbay-action
    rm -rf /usr/local/lib/sshbay-actions /etc/sshbay-actions
    printf 'PRODUCTION_HELPER_UNINSTALLED\n'
    exit 0
fi

test "$#" -ge 3 -a "$#" -le 5
ssh_user=$1
stage=$2
services_csv=$3
probes_csv=${4:-}
allow_sshd_pq=${5:-}

case "$ssh_user" in
    ''|*[!a-zA-Z0-9._-]*|-*) echo 'Invalid SSH user name.' >&2; exit 1;;
esac
id -u "$ssh_user" >/dev/null 2>&1 || { echo "Unknown user: $ssh_user" >&2; exit 1; }
test -d "$stage"
if [ -e /etc/sshbay-actions.json ] || [ -L /etc/sshbay-actions.json ]; then
    echo 'Isolated qualification policy exists; refusing production install on this host.' >&2
    exit 1
fi

for binary in /usr/bin/python3 /usr/bin/dpkg /usr/bin/apt-get /usr/bin/sudo /usr/sbin/visudo /usr/bin/systemctl /usr/bin/systemd-run; do
    test -x "$binary"
done
/usr/bin/python3 -I -c 'import apt, apt_pkg'
audit=$(/usr/bin/dpkg --audit)
if [ -n "$audit" ]; then
    echo "dpkg --audit is not clean; resolve package state before installing." >&2
    exit 1
fi

modules='main contract journal linux_host apt_backend ubuntu_policy ubuntu_backend service production_policy production_host production_apt sshd_kex'
/usr/bin/python3 -I - "$stage" "$ssh_user" <<'PY'
import pwd, stat, sys
from pathlib import Path

stage = Path(sys.argv[1])
allowed_uids = {0, pwd.getpwnam(sys.argv[2]).pw_uid}
sinfo = stage.lstat()
assert stat.S_ISDIR(sinfo.st_mode) and not stat.S_ISLNK(sinfo.st_mode), "stage must be a real directory"
assert sinfo.st_uid in allowed_uids and (sinfo.st_mode & 0o077) == 0, "stage must be private (0700)"
modules = ('main', 'contract', 'journal', 'linux_host', 'apt_backend',
           'ubuntu_policy', 'ubuntu_backend', 'service',
           'production_policy', 'production_host', 'production_apt', 'sshd_kex')
for name in modules:
    p = stage / (name + '.py')
    info = p.lstat()
    assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode), f"unsafe module {name}"
    assert info.st_uid in allowed_uids and (info.st_mode & 0o022) == 0 and info.st_size <= 65536, f"unsafe mode/size {name}"
PY

install -d -o root -g root -m 755 /usr/local/lib/sshbay-actions /usr/local/libexec
install -d -o root -g root -m 755 /etc/sshbay-actions /var/lib/sshbay-actions
install -d -o root -g root -m 700 /var/lib/sshbay-actions/state

for module in $modules; do
    install -o root -g root -m 644 "$stage/$module.py" "/usr/local/lib/sshbay-actions/$module.py"
done

cat > "$stage/sshbay-action" <<'WRAPPER'
#!/bin/sh
test "$#" = 0 || exit 2
exec /usr/bin/python3 -I -B /usr/local/lib/sshbay-actions/main.py
WRAPPER
install -o root -g root -m 755 "$stage/sshbay-action" /usr/local/libexec/sshbay-action.tmp
mv -f /usr/local/libexec/sshbay-action.tmp /usr/local/libexec/sshbay-action

if [ ! -e /var/lib/sshbay-actions/state/helper.lock ]; then
    : > /var/lib/sshbay-actions/state/helper.lock
fi
chown root:root /var/lib/sshbay-actions/state/helper.lock
chmod 600 /var/lib/sshbay-actions/state/helper.lock

/usr/bin/python3 -I - "$services_csv" "$probes_csv" "$allow_sshd_pq" <<'PY'
import json, os, sys
from pathlib import Path

sys.path.insert(0, "/usr/local/lib/sshbay-actions")
from production_policy import validate_production_policy
from journal import Journal

services = [item.strip() for item in sys.argv[1].split(",") if item.strip()]
probes = [item.strip() for item in sys.argv[2].split(",") if item.strip()] if len(sys.argv) > 2 else []
sshd_arg = sys.argv[3].strip().lower() if len(sys.argv) > 3 else ""
allow_sshd_pq = True if sshd_arg == "true" else (False if sshd_arg == "false" else None)
target = Path("/etc/sshbay-actions/policy.json")
if target.exists() and not target.is_symlink():
    try:
        st = target.lstat()
        if st.st_uid == 0 and (st.st_mode & 0o022) == 0:
            prev = json.loads(target.read_text(encoding="utf-8"))
            if not probes and isinstance(prev.get("localProbes"), list):
                probes = [str(u).strip() for u in prev["localProbes"] if isinstance(u, str) and u.strip()]
            if allow_sshd_pq is None and isinstance(prev.get("sshd"), dict):
                if isinstance(prev["sshd"].get("allowPqKexDropIn"), bool):
                    allow_sshd_pq = prev["sshd"]["allowPqKexDropIn"]
    except Exception:
        pass
machine_id = Path("/etc/machine-id").read_text(encoding="ascii").strip()
policy = {
    "protocol": 1,
    "mode": "production",
    "machineId": machine_id,
    "allowedServices": services,
    "apt": {
        "allowRefresh": True,
        "allowPackageUpdate": True,
        "maxPackagesPerOperation": 20,
        "allowRemovals": False,
        "allowDowngrades": False,
        "allowHeld": False,
    },
}
if probes:
    policy["localProbes"] = probes
if allow_sshd_pq is True:
    policy["sshd"] = {"allowPqKexDropIn": True}
validate_production_policy(policy, machine_id)
tmp = Path("/etc/sshbay-actions/policy.json.tmp")
tmp.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n", encoding="utf-8")
os.chown(tmp, 0, 0)
os.chmod(tmp, 0o600)
os.replace(tmp, target)
Journal("/var/lib/sshbay-actions/state/journal.sqlite3")
PY

candidate=/var/lib/sshbay-actions/state/sudoers-candidate
printf '%s ALL=(root) NOPASSWD: /usr/local/libexec/sshbay-action ""\n' "$ssh_user" > "$candidate"
chown root:root "$candidate"
chmod 440 "$candidate"
/usr/sbin/visudo -cf "$candidate" >/dev/null
install -o root -g root -m 440 "$candidate" /etc/sudoers.d/sshbay-actions
rm -f "$candidate"

machine_id=$(cat /etc/machine-id | tr -d '[:space:]')
smoke=$(printf '{"protocol":1,"verb":"capabilities","machineId":"%s"}' "$machine_id" | /usr/bin/sudo -u "$ssh_user" -- /usr/bin/sudo -n -- /usr/local/libexec/sshbay-action)
printf 'PRODUCTION_HELPER_INSTALLED %s\n' "$smoke"
