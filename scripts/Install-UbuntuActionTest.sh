#!/bin/sh
# Explicit guest-only preparation. Never run this as part of ordinary app startup.
set -eu
umask 077
test "$(id -u)" = 0
test "${WSL_DISTRO_NAME:-}" = SSHBay-SSH-Test
test "$#" = 2
provision_id=$1
stage=$2
case "$provision_id" in *[!a-f0-9]*|'') exit 1;; esac
test "${#provision_id}" = 32
test "$stage" = "/root/sshbay-action-install-$provision_id"
test "$(cat /etc/sshbay-ssh-test)" = "$provision_id"
test "$(cat /etc/sshbay-ssh-test-ready)" = "$provision_id"
test "$(id -nG vpsreader)" = vpsreader
for binary in /usr/bin/python3 /usr/bin/dpkg-deb /usr/bin/dpkg /usr/bin/apt-get /usr/bin/sudo /usr/sbin/visudo; do
    test -x "$binary"
done
/usr/bin/python3 -I -c 'import apt, apt_pkg'
audit=$(/usr/bin/dpkg --audit)
test -z "$audit"
if /usr/bin/dpkg-query -W -f='${db:Status-Status}' sshbay-qualification-data 2>/dev/null | grep -q installed; then
    echo 'Qualification package already exists; refusing fresh provisioning.' >&2
    exit 1
fi
for path in /etc/sshbay-actions.json /usr/local/lib/sshbay-actions \
    /usr/local/libexec/sshbay-action /var/lib/sshbay-actions \
    /etc/apt/sources.list.d/sshbay-qualification.list /etc/sudoers.d/sshbay-actions; do
    test ! -e "$path" && test ! -L "$path"
done
modules='main contract journal linux_host apt_backend ubuntu_policy ubuntu_backend service'
/usr/bin/python3 -I - "$stage" <<'PY'
import os, stat, sys
from pathlib import Path
stage = Path(sys.argv[1])
for path in [*reversed(stage.parents), stage, *[stage / (name + '.py') for name in
             ('main', 'contract', 'journal', 'linux_host', 'apt_backend', 'ubuntu_policy', 'ubuntu_backend', 'service')]]:
    info = path.lstat()
    assert info.st_uid == 0 and not info.st_mode & 0o022 and not stat.S_ISLNK(info.st_mode)
    if path.suffix == '.py':
        assert stat.S_ISREG(info.st_mode) and info.st_size <= 65536
for target in ('/usr/local/lib/sshbay-actions', '/usr/local/libexec/sshbay-action',
               '/var/lib/sshbay-actions', '/etc/sshbay-actions.json',
               '/etc/apt/sources.list.d/sshbay-qualification.list', '/etc/sudoers.d/sshbay-actions'):
    for parent in reversed(Path(target).parents):
        if parent.exists() or parent.is_symlink():
            info = parent.lstat()
            assert stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
PY

install -d -m 755 /usr/local/lib/sshbay-actions /usr/local/libexec
install -d -m 755 /var/lib/sshbay-actions /var/lib/sshbay-actions/repository
install -d -m 700 /var/lib/sshbay-actions/state /var/lib/sshbay-actions/build
for module in $modules; do
    install -o root -g root -m 644 "$stage/$module.py" "/usr/local/lib/sshbay-actions/$module.py"
done
cat > /usr/local/libexec/sshbay-action <<'WRAPPER'
#!/bin/sh
test "$#" = 0 || exit 2
exec /usr/bin/python3 -I /usr/local/lib/sshbay-actions/main.py
WRAPPER
chmod 755 /usr/local/libexec/sshbay-action
: > /var/lib/sshbay-actions/state/helper.lock
chmod 600 /var/lib/sshbay-actions/state/helper.lock

for version in 1.0 2.0; do
    tree="/var/lib/sshbay-actions/build/$version"
    install -d -m 755 "$tree/DEBIAN" "$tree/usr/share/sshbay-qualification"
    cat > "$tree/DEBIAN/control" <<CONTROL
Package: sshbay-qualification-data
Version: $version
Architecture: all
Maintainer: SSHBay qualification <noreply@example.invalid>
Description: Data-only package for isolated SSHBay transaction qualification
CONTROL
    printf '%s\n' "$version" > "$tree/usr/share/sshbay-qualification/version"
    chmod 644 "$tree/DEBIAN/control" "$tree/usr/share/sshbay-qualification/version"
    /usr/bin/dpkg-deb --build --root-owner-group "$tree" \
        "/var/lib/sshbay-actions/repository/sshbay-qualification-data_${version}_all.deb" >/dev/null
done
/usr/bin/python3 -I - <<'PY'
import hashlib, json, os, subprocess
from pathlib import Path
repository = Path('/var/lib/sshbay-actions/repository')
entries, hashes = [], {}
for version in ('1.0', '2.0'):
    package = repository / f'sshbay-qualification-data_{version}_all.deb'
    content = package.read_bytes()
    hashes[version] = hashlib.sha256(content).hexdigest()
    control = subprocess.check_output(['/usr/bin/dpkg-deb', '-f', str(package)], text=True)
    entries.append(control.rstrip() + '\nFilename: ' + package.name + '\nSize: ' + str(len(content)) +
                   '\nMD5sum: ' + hashlib.md5(content).hexdigest() + '\nSHA1: ' + hashlib.sha1(content).hexdigest() +
                   '\nSHA256: ' + hashes[version] + '\n')
(repository / 'Packages').write_text('\n'.join(entries))
os.chmod(repository / 'Packages', 0o644)
for package in repository.glob('*.deb'):
    os.chmod(package, 0o644)
policy = {'protocol': 1, 'machineId': Path('/etc/machine-id').read_text().strip(),
          'provisionId': Path('/etc/sshbay-ssh-test').read_text().strip(),
          'serviceSha256': hashlib.sha256(Path('/etc/systemd/system/sshbay-qualification.service').read_bytes()).hexdigest(),
          'archives': hashes}
Path('/etc/sshbay-actions.json').write_text(json.dumps(policy, sort_keys=True))
os.chmod('/etc/sshbay-actions.json', 0o600)
PY

# dpkg takes its own locks. This data-only archive has no scripts/dependencies/triggers;
# the preparation does not upgrade an installed Ubuntu package or run apt upgrade.
/usr/bin/dpkg --no-triggers --install \
    /var/lib/sshbay-actions/repository/sshbay-qualification-data_1.0_all.deb >/dev/null
printf 'deb [trusted=yes] file:/var/lib/sshbay-actions/repository ./\n' \
    > /etc/apt/sources.list.d/sshbay-qualification.list
chmod 644 /etc/apt/sources.list.d/sshbay-qualification.list
/usr/bin/python3 -I - <<'PY'
import sys
sys.path.insert(0, '/usr/local/lib/sshbay-actions')
from apt.progress.base import AcquireProgress
from linux_host import LinuxHost
from apt_backend import AptBackend
from journal import Journal
host = LinuxHost()
backend = AptBackend(host)
cache = backend.apt.Cache()
assert cache.update(AcquireProgress(), sources_list='/etc/apt/sources.list.d/sshbay-qualification.list')
Journal('/var/lib/sshbay-actions/state/journal.sqlite3')
PY
printf 'vpsreader ALL=(root) NOPASSWD: /usr/local/libexec/sshbay-action ""\n' \
    > /var/lib/sshbay-actions/state/sudoers-candidate
chmod 440 /var/lib/sshbay-actions/state/sudoers-candidate
/usr/sbin/visudo -cf /var/lib/sshbay-actions/state/sudoers-candidate >/dev/null
install -o root -g root -m 440 /var/lib/sshbay-actions/state/sudoers-candidate /etc/sudoers.d/sshbay-actions
printf 'Isolated action helper installed; only the qualification package and service are allowed.\n'
