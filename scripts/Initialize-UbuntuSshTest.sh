#!/bin/sh
# Runs only inside the newly imported, provenance-marked disposable guest.
set -eu
test "${WSL_DISTRO_NAME:-}" = 'SSHBay-SSH-Test' || { echo 'Unexpected test distribution.' >&2; exit 1; }
test "$(id -u)" = 0 || { echo 'Guest provisioning requires the guest root account.' >&2; exit 1; }
test "$#" = 3 || { echo 'Expected provenance, port and public client key.' >&2; exit 1; }
provision_id=$1
port=$2
public_key=$3
case "$provision_id" in *[!a-f0-9]*|'') exit 1;; esac
test "${#provision_id}" = 32
test "$(cat /etc/sshbay-ssh-test)" = "$provision_id"
test "$port" = 40222
printf '%s\n' "$public_key" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]+={0,3} sshbay-ssh-test$'
test ! -e /etc/sshbay-ssh-test-ready
test ! -e /home/vpsreader
test ! -e /etc/ssh/ssh_host_ed25519_key
test -f /usr/sbin/policy-rc.d
umask 077

# All package writes below are explicit provisioning in this new guest, not dashboard actions.
printf 'No package installations required.\n' > /var/log/sshbay-ssh-test-package-plan
missing=''
for package in openssh-server python3 python3-apt systemd-sysv; do
    status=$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)
    if test "$status" != installed; then missing="$missing $package"; fi
done
if test -n "$missing"; then
    export DEBIAN_FRONTEND=noninteractive
    lists=/var/lib/apt/lists
    archives=/var/cache/sshbay-test-apt/archives
    test ! -e /var/cache/sshbay-test-apt
    install -d -m 755 "$lists" "$archives"
    apt_options="-o Dir::State::Lists=$lists -o Dir::Cache::archives=$archives -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache="
    apt-get $apt_options -o Acquire::Languages=none -o Acquire::Retries=0 -o Acquire::MaxFileSize=209715200 update >/dev/null
    metadata_bytes=$(du -sb "$lists" | cut -f1)
    test "$metadata_bytes" -le 209715200 || { echo 'Guest index metadata exceeded the preparation budget; no packages installed.' >&2; exit 1; }
    apt-mark showhold > /run/sshbay-test-holds-before
    apt-get $apt_options --simulate --no-remove --yes --no-install-recommends install $missing > /var/log/sshbay-ssh-test-package-plan
    if grep -q '^Remv ' /var/log/sshbay-ssh-test-package-plan; then echo 'Package removal is outside test provisioning.' >&2; exit 1; fi
    awk '/^Inst / && $3 ~ /^\[/ { old=$3; new=$4; gsub(/^\[|\]$/,"",old); sub(/^\(/,"",new); print old, new }' /var/log/sshbay-ssh-test-package-plan > /run/sshbay-test-version-checks
    while read -r old new; do
        if dpkg --compare-versions "$new" lt "$old"; then echo 'Package downgrade is outside test provisioning.' >&2; exit 1; fi
    done < /run/sshbay-test-version-checks
    apt-get $apt_options --yes --no-remove --no-install-recommends --download-only --print-uris install $missing > /run/sshbay-test-package-uris
    bytes=$(awk '$1 ~ /^\047/ && $3 ~ /^[0-9]+$/ { total += $3 } END { printf "%.0f", total+0 }' /run/sshbay-test-package-uris)
    test "$((bytes+metadata_bytes))" -le 209715200 || { echo 'Guest metadata plus package archives exceed the 200 MiB budget.' >&2; exit 1; }
    apt-get $apt_options --yes --no-remove --no-install-recommends --download-only install $missing >/dev/null
    archive_bytes=$(du -sb "$archives" | cut -f1)
    test "$((archive_bytes+metadata_bytes))" -le 209715200 || { echo 'Downloaded guest artifacts exceed the preparation budget; no packages installed.' >&2; exit 1; }
    apt-get $apt_options --yes --no-remove --no-install-recommends --no-download install $missing >/dev/null
    apt-mark showhold > /run/sshbay-test-holds-after
    cmp /run/sshbay-test-holds-before /run/sshbay-test-holds-after
fi
test -x /usr/bin/python3
/usr/bin/python3 -I -c 'import apt_pkg'
test -x /usr/sbin/sshd
useradd --create-home --shell /bin/bash vpsreader
install -d -m 700 -o vpsreader -g vpsreader /home/vpsreader/.ssh
printf '%s\n' "$public_key" > /home/vpsreader/.ssh/authorized_keys
chmod 600 /home/vpsreader/.ssh/authorized_keys
chown vpsreader:vpsreader /home/vpsreader/.ssh/authorized_keys
test "$(id -nG vpsreader)" = vpsreader

# A post-install script may already have generated this new guest's host key.
if test ! -e /etc/ssh/ssh_host_ed25519_key; then
    ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key
fi
install -d -m 755 /run/sshd
cat > /etc/ssh/sshbay-test-sshd_config <<'SSHCONFIG'
Port 40222
ListenAddress 127.0.0.1
HostKey /etc/ssh/ssh_host_ed25519_key
PidFile /run/sshbay-test-sshd.pid
AllowUsers vpsreader
AuthorizedKeysFile .ssh/authorized_keys
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PermitEmptyPasswords no
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no
GatewayPorts no
PermitUserEnvironment no
PermitUserRC no
UsePAM yes
StrictModes yes
SSHCONFIG
/usr/sbin/sshd -t -f /etc/ssh/sshbay-test-sshd_config
/usr/bin/python3 -I - <<'PY'
import socket
with socket.socket() as s:
    s.bind(('127.0.0.1', 40222))
PY
cat > /etc/systemd/system/sshbay-test-sshd.service <<'UNIT'
[Unit]
Description=SSHBay isolated SSH qualification listener
After=network.target
[Service]
Type=simple
ExecStartPre=/usr/bin/mkdir -p /run/sshd
ExecStart=/usr/sbin/sshd -D -e -f /etc/ssh/sshbay-test-sshd_config
Restart=no
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/sshbay-qualification.service <<'UNIT'
[Unit]
Description=SSHBay disposable observation workload
[Service]
Type=simple
User=vpsreader
ExecStart=/usr/bin/sleep infinity
Restart=no
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable sshbay-test-sshd.service sshbay-qualification.service >/dev/null
# Package post-installation hooks must not have removed the offline administrative masks.
mask_units='apt-daily.timer apt-daily.service apt-daily-upgrade.timer apt-daily-upgrade.service unattended-upgrades.service ssh.service ssh.socket systemd-networkd.service systemd-networkd.socket NetworkManager.service systemd-resolved.service systemd-timesyncd.service'
for unit in $mask_units; do
    test "$(readlink "/etc/systemd/system/$unit")" = /dev/null || {
        echo 'A guest administrative mask changed; systemd remains disabled.' >&2
        exit 1
    }
done
sed -i 's/^systemd=false$/systemd=true/' /etc/wsl.conf
printf '%s\n' "$provision_id" > /etc/sshbay-ssh-test-ready
printf 'Guest provisioning completed; only the named test distribution needs a restart.\n'
