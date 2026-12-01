# SSHBay Quickstart

Get started with **SSHBay Open Source** on Windows 10/11 in a few minutes.

---

## 1. Install SSHBay on Windows

Install via PowerShell (downloads from GitHub Releases and verifies `SHA-256` against `SHA256SUMS.txt`):

```powershell
irm https://sshbay.com/install.ps1 | iex
```

To install the `.msi` package instead of the per-user NSIS `.exe` setup:

```powershell
$env:SSHBAY_FORMAT = "msi"; irm https://sshbay.com/install.ps1 | iex
```

Prefer a direct file download? Download **`SSHBay_0.1.2_x64-setup.exe`** (NSIS) or **`SSHBay_0.1.2_x64_en-US.msi`** (WiX) alongside `SHA256SUMS.txt` from [GitHub Releases](https://github.com/SSHBay/sshbay/releases). From WSL, `curl -fsSL https://sshbay.com/install.sh | bash` verifies and launches the Windows installer on your host. Native macOS and Linux desktop builds are **Planned** (`Milestone 6`).

---

## 2. Prerequisites on Windows

1. **Windows Native OpenSSH Client** (`C:\Windows\System32\OpenSSH\ssh.exe` - built into Windows 10/11).
2. **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 11 and modern Windows 10).
3. **SSH key authentication** configured on your Ubuntu server (`ssh-agent` or `~/.ssh/id_ed25519` - SSHBay never prompts for or stores SSH passwords).

---

## 3. Add Your First Server (4 Ways)

Click **Add server** (or choose directly from the empty-fleet screen):

1. **From `~/.ssh/config` (Auto-Discovery)**
   - SSHBay reads `~/.ssh/config` and `Include` files read-only, displays resolved endpoints (`user@host:port`) and checks whether each host key is already pinned in `~/.ssh/known_hosts`.
   - Click **Add** for one host or select multiple hosts and click **Import selected**.

2. **Quick Connect (Direct OpenSSH Profile)**
   - Enter `Host`, `User`, `Port`, optional `IdentityFile`, and optional `Jump host -J` (`ProxyJump`), or paste an existing command like:
     ```powershell
     ssh -J bastion@203.0.113.2 -p 2222 -i ~/.ssh/id_ed25519 ops@203.0.113.10
     ```
     and click **Parse**.
   - Click **Test SSH & agent** to verify handshake latency, `known_hosts` pinning, and local Windows `ssh-agent` keys before saving.
   - Direct profiles pass explicit `-F none` options to native `ssh.exe` and **never modify `~/.ssh/config`**.
   - Keep **Allow interactive SSH terminal** checked if you want terminal, container/Compose actions, process signals, and remote Commander writes enabled right away (you can change permissions anytime under **Access & checks**).

3. **OpenSSH Alias (Manual)**
   - Enter a display name and literal `Host` alias from `~/.ssh/config`.

4. **Import CSV / JSON**
   - Load or paste a local `.csv` or `.json` host inventory (`name,host,user,port,tag`).
   - Any `password`, `passphrase`, or `secret` columns are stripped automatically with a warning.

---

## 4. Pin Host Keys in `~/.ssh/known_hosts`

SSHBay connects with strict host-key verification (`StrictHostKeyChecking=yes`, `UpdateHostKeys=no`, `@revoked` keys rejected) and **never edits `~/.ssh/known_hosts`**.

Before clicking **Connect** on a new host for the first time, verify and pin its host key once using native OpenSSH:

```powershell
# Using an alias from ~/.ssh/config
ssh prod-web-01

# Or directly by host and port
ssh -p 2222 ops@203.0.113.10
```

Confirm the server's key fingerprint when prompted, then exit and click **Connect** in SSHBay.

---

## 5. Optional: Ubuntu Guided Action Helper

Live monitoring, 1h/24h/7d history charts, systemd/Docker/Podman workloads and Compose stacks, live log streaming (`-f`), package inventory, ports/UFW/timers/cron and local `ssh-agent` inspectors, **SSHBay Commander** (dual-pane SFTP), SSH tunnels (`-L`/`-R`/`-D`), 1-click **RDP-over-SSH** (`OS-13`), detachable multi-window panes (**Pop out**), and the native ConPTY terminal work out of the box with a normal SSH account (`View` and `Interactive shell` permissions).

To enable **two-step previewed systemd service restarts** and **version-pinned APT upgrades** (up to 20 packages per operation, no removals or downgrades) on an Ubuntu LTS host:

1. Connect the server in SSHBay.
2. Open **Access & checks**, enable **Guided actions**, and click **Save permissions**.
3. Under **Guided action helper setup wizard**, select the specific systemd services you want allowlisted and click **Install action helper** (or **Update helper allowlist** when updating; run the printed PowerShell setup command if interactive `sudo` is needed).
4. Optional loopback checks (`OS-05`): pass `-LocalProbes 'http://127.0.0.1:8080/healthz'` to `Install-UbuntuProductionActions.ps1` to allowlist read-only localhost HTTP probes inside `/etc/sshbay-actions/policy.json`.

---

## 6. Shortcuts & Built-in Guides

- **Built-in Help:** Click **Help** in the top bar for the searchable guide modal, or expand the inline **Guide** drawer on each view.
- **Command Palette:** Press `Ctrl+K` anywhere (including inside the terminal) to jump to servers, views, settings, or saved RDP profiles.
- **Terminal:** Press `Ctrl+Shift+F` for scrollback search, use **Split view** + opt-in **Broadcast input** across two panes, drag and drop local files onto a terminal pane for SHA-256 verified upload, or click **Export log** to save `.log.txt`.
- **SSHBay Commander:** Press `F9` (or `Alt+Left` / `Alt+Right`) to switch panes while `Tab` keeps standard keyboard focus navigation. Use `F2` (or `Shift+F6`) rename, `F3` Text/Hex Viewer (`Ctrl+F` search), `F5` copy/transfer, `F6` move, `F7` mkdir, `F8` delete, `Alt+Enter` Properties/SHA-256/`chmod`, `Ctrl+T`/`Ctrl+W` tabs, `Ctrl+D` Directory Hotlist, and `Backspace` parent folder.
- **Multi-window panes:** Click **Pop out** on Terminal, SSHBay Commander, Live Logs, or Network & tunnels to float the pane in its own desktop window and **Dock back** without dropping SSH connections.

---

## 7. Local Data, Backups & Loopback Web Access

- All settings, profiles, operator notes, tags, alert thresholds, tunnel presets, RDP profiles, and metric rollups live locally in `%LOCALAPPDATA%\SSHBay\control.sqlite3`.
- **Workspace backup & restore (`Settings -> Workspace backup & restore`):** Export and import secret-free JSON backups (passwords, passphrases, keys, and tokens are stripped automatically).
- **Signed application updates (`Settings -> Application updates`):** Off by default so SSHBay makes zero background update requests unless you check manually or opt in.
- **Serve in browser (`Settings -> Web access`):** Binds strictly to `127.0.0.1` with a rotatable 256-bit ephemeral token. Desktop-only operations (local Commander paths, launching `mstsc.exe`, detaching windows, Web Access config changes, and installing app updates) stay blocked in browser sessions.
