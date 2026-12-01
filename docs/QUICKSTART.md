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

Prefer a direct file download? Download **`SSHBay_0.1.1_x64-setup.exe`** (NSIS) or **`SSHBay_0.1.1_x64_en-US.msi`** (WiX) alongside `SHA256SUMS.txt` from [GitHub Releases](https://github.com/SSHBay/sshbay/releases). From WSL, `curl -fsSL https://sshbay.com/install.sh | bash` verifies and launches the Windows installer on your host. Native macOS and Linux desktop builds are **Planned** (`Milestone 6`).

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
   - Enter `Host`, `User`, `Port`, and optional `IdentityFile`, or paste an existing command like:
     ```powershell
     ssh -p 2222 -i ~/.ssh/id_ed25519 ops@203.0.113.10
     ```
     and click **Parse**.
   - Direct profiles pass explicit `-F none` options to native `ssh.exe` and **never modify `~/.ssh/config`**.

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

Live monitoring, workloads, package inventory, diagnostics, file browser, tunnels, and ConPTY terminal work out of the box with a normal SSH account (`View` and `Interactive shell` permissions).

To enable **two-step previewed systemd service restarts** and **version-pinned APT upgrades** on an Ubuntu host:

1. Connect the server in SSHBay.
2. Open **Access & checks**, enable **Guided actions**, and click **Save permissions**.
3. Under **Production action helper**, select the specific systemd services you want allowlisted and click **Install / update helper** (or run the printed PowerShell setup command if interactive `sudo` is needed).

---

## 6. Local Data & Loopback Web Access

- All settings, profiles, alert thresholds, tunnel presets, and metric rollups live locally in `%LOCALAPPDATA%\SSHBay\control.sqlite3`.
- Optional **Serve in browser** (**Settings → Web access**) binds strictly to `127.0.0.1` and requires an ephemeral 256-bit token.
