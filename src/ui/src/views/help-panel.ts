import { el, icon, showManagedModal } from "../dom";
import { t } from "../i18n";

export type HelpTopic = "network" | "workloads" | "terminal" | "files" | "access" | "fleet" | "settings";

interface HelpRecipe {
  heading: string;
  summary: string;
  example?: string;
}

interface HelpTopicDoc {
  id: HelpTopic;
  tab: string;
  title: string;
  intro: string;
  recipes: HelpRecipe[];
}

const HELP_DOCS: HelpTopicDoc[] = [
  {
    id: "network",
    tab: "Network & tunnels",
    title: "SSH tunnels (-L / -R / -D), RDP & host inspectors",
    intro: "SSHBay runs native ssh -N tunnels pinned to loopback (127.0.0.1) so internal server ports stay private.",
    recipes: [
      {
        heading: "Local port forward (-L): Reach a server DB or UI locally",
        summary: "Mode: Local (-L). Local port: free port on Windows (e.g. 15432). Remote host: 127.0.0.1 on the server. Remote port: 5432 (Postgres). Connect locally to 127.0.0.1:15432.",
        example: "ssh -N -L 127.0.0.1:15432:127.0.0.1:5432 user@server",
      },
      {
        heading: "Remote forward (-R): Expose a local dev port to the server",
        summary: "Mode: Remote (-R). Local port: app running on Windows (e.g. 3000). Remote host: 127.0.0.1. Remote port: >= 1024 on the server (e.g. 8080). Needs GatewayPorts yes in remote sshd_config only if non-loopback server access is wanted.",
        example: "ssh -N -R 127.0.0.1:8080:127.0.0.1:3000 user@server",
      },
      {
        heading: "Dynamic SOCKS5 proxy (-D): Route browser or curl through the server",
        summary: "Mode: Dynamic SOCKS5 (-D). Set Local port (e.g. 1080). Remote host/port stay disabled. Point your browser or curl to socks5h://127.0.0.1:1080 for remote DNS resolution too.",
        example: "curl --proxy socks5h://127.0.0.1:1080 https://ifconfig.me",
      },
      {
        heading: "Process signals (SIGTERM / SIGHUP / SIGKILL / Renice)",
        summary: "Click Inspect on any process to view cmdline, cgroup, and open sockets. Use SIGTERM first to stop cleanly, SIGHUP to reload configs, and SIGKILL only when hung. PID 1, sshd, and core system daemons are hard-protected.",
      },
      {
        heading: "1-Click RDP-over-SSH (-L), Dedicated Loopback IPs (127.0.x.y) & CredSSP Wizard (OS-13 / OS-20)",
        summary: "Add RDP profiles from + Add server -> Remote Desktop (RDP) or + New RDP profile. Enable opt-in Dedicated Loopback IP (127.0.x.y) on SSH-tunneled profiles so Windows Credential Manager isolates TERMSRV/127.0.x.y credentials per server, use the Guided CredSSP / Credential Manager setup wizard, configure Display Options (Dynamic Resolution, presets up to 4K, Multi-Monitor, DPI scaling), Security (Strict NLA+TLS Level 2 default, optional Level 1 warning for xrdp/self-signed LAN, Restricted Admin), and opt-in Redirection with explicit drive warnings (raw USB/COM/POS stay permanently disabled).",
        example: "ssh -N -L 127.0.42.10:13389:10.0.1.25:3389 user@bastion",
      },
      {
        heading: "Firewall (UFW), systemd timers & cron inspector (OS-10)",
        summary: "Click Inspect timers, cron & UFW at the bottom of Network & tunnels for a read-only snapshot of structured UFW rules, systemd timer schedules, and cron jobs. Use Pop out in the desktop app to float Network & tunnels in its own window.",
      },
    ],
  },
  {
    id: "workloads",
    tab: "Containers & Workloads",
    title: "Docker, Podman & systemd management",
    intro: "Inspect systemd services and manage Docker or Podman containers, Compose stacks, images, volumes, and networks.",
    recipes: [
      {
        heading: "Lifecycle actions & Exec shell",
        summary: "Open Containers & Stacks inside Workloads. Start, Stop, Restart, Pause, Unpause, or Remove containers with Interactive shell enabled, or click Exec shell to open an interactive ConPTY session inside the container.",
      },
      {
        heading: "Safe Inspect & bounded Logs",
        summary: "Inspect redacts sensitive environment variables (PASS, SECRET, TOKEN, KEY, AUTH) automatically. Logs support 60/120/200/500 tail lines, timestamps, and live text filtering.",
      },
      {
        heading: "Live log streaming (-f) & Compose stack actions (OS-09)",
        summary: "Click Follow live (-f) on any systemd unit or container to stream journalctl -f or docker/podman logs -f in real time (up to 2,000 buffered lines, 30-min cap) with live filtering, Pause/Resume, Auto-scroll, and Pop out. Under Containers & Stacks -> Compose stacks, run Up, Restart, or 2-click confirmed Down (requires Interactive shell).",
      },
      {
        heading: "Two-step guided systemd restarts",
        summary: "Allowlisted systemd units show Review restart when Guided actions and the root helper are active, opening a SHA-256 dry-run manifest in Change review before anything runs on the server.",
      },
    ],
  },
  {
    id: "terminal",
    tab: "Terminal",
    title: "Interactive OpenSSH ConPTY terminal",
    intro: "Each tab runs Windows native OpenSSH inside ConPTY using SSHBay's private pinned_known_hosts trust store (falling back to ~/.ssh/known_hosts when unpinned) and ssh-agent.",
    recipes: [
      {
        heading: "Search, fullscreen, transcript export & detached window",
        summary: "Press Ctrl+Shift+F to search scrollback even while typing in the terminal, Export log to save a <alias>-<timestamp>.log.txt transcript, Full screen (F11 or Escape to exit) to maximize a pane, Pop out (OS-12) to float Terminal in a separate desktop window, or Ctrl+K to open the Command Palette.",
      },
      {
        heading: "Split view & Broadcast input (OS-11)",
        summary: "Open two or more sessions and click Split view to run panes side by side. Broadcast input stays off by default; when enabled, keystrokes and snippets go to both visible panes simultaneously with a Production alert banner whenever a Production server is included.",
      },
      {
        heading: "Drag-and-drop upload, saved snippets & SCP/SFTP transfer templates",
        summary: "Drop local files onto an active terminal pane to queue SFTP v3/SCP uploads with SHA-256 verification to a target remote folder (~ or /path, requires Interactive shell). In the snippet drawer below, Insert pastes a single-line command without pressing Enter so you can inspect arguments first; Run executes immediately. Switch to Transfer Templates for parameterized SCP/SFTP recipes protected by the Wrong-Shell Guard, which blocks pasting local Windows scp commands into a remote SSH shell.",
      },
    ],
  },
  {
    id: "fleet",
    tab: "Onboarding & Fleet",
    title: "SSH, PuTTY & RDP onboarding & host keys",
    intro: "Register hosts via ~/.ssh/config discovery (read-only), Quick connect / ssh parser, OpenSSH alias, read-only PuTTY SSH import, CSV/JSON import, or Remote Desktop (RDP).",
    recipes: [
      {
        heading: "Pinning or rotating a host key (desktop-only)",
        summary: "SSHBay never silently accepts new or changed host keys. In SSHBay Desktop, click Verify & pin host key (or Rotate pinned host key on mismatch) to inspect the SHA-256 fingerprint, choose independent verification or TOFU, and pin into SSHBay's private trust store (with optional ~/.ssh/known_hosts backup and export). On password-only hosts, open the SSH Terminal directly and use Authorize SSH key in the toolbar to append a .pub key without touching private keys or sshd_config.",
      },
      {
        heading: "Direct profiles, ProxyJump (-J) & Production tags",
        summary: "Quick connect runs native ssh.exe with -F none and optional Jump host (-J) hop chains (verifying known_hosts on every hop) without editing ~/.ssh/config. Assign the Production environment tag in Add server or Access & checks to enable extra confirmation guards across Commander, Compose, Broadcast, and Change review, and store secret-free Operator notes per host on Overview.",
      },
    ],
  },
  {
    id: "access",
    tab: "Access & Helper",
    title: "Least-privilege switches, PowerShell installer & root helper",
    intro: "SSHBay separates read-only View, Interactive shell (terminal, containers/Compose, process signals, remote Commander writes), and Guided actions (optional root helper).",
    recipes: [
      {
        heading: "What the root action helper does (and does not need)",
        summary: "Metrics, processes, files, tunnels, and the ConPTY terminal need no helper. Installing the root-owned /usr/local/libexec/sshbay-action wrapper + /usr/local/lib/sshbay-actions/ modules + /etc/sshbay-actions/policy.json + /etc/sudoers.d/sshbay-actions enables two-step SHA-256 previewed restarts of allowlisted units only, APT package list refreshes, version-pinned APT updates (up to 20 packages, no removals or downgrades), and the opt-in sshd PQ-KEX drop-in - without SSHBay ever capturing or storing your sudo password.",
      },
      {
        heading: "Helper Setup Wizard v2 (PowerShell 5.1 fallback, APT-only, drift & -Uninstall)",
        summary: "When your SSH user needs an interactive sudo password, Helper Setup Wizard v2 generates a local PowerShell command (Install-UbuntuProductionActions.ps1) with Windows PowerShell 5.1 fallback, optional 0-service APT-only installs, Identity Profile flags, capability drift badges, and a matching -Uninstall path. Running it opens native interactive ssh -t in your own terminal so sudo prompts you directly while deploying the helper, unit allowlist, and optional -LocalProbes loopback URLs.",
      },
      {
        heading: "Loopback helper probes (OS-05) & sshd PQ-KEX drop-in (OS-15)",
        summary: "Passing -LocalProbes 'http://127.0.0.1:8080/healthz' allowlists read-only localhost HTTP probes. Enabling the sshd PQ-KEX opt-in in the Helper Setup Wizard (or -AllowSshdPqKex) lets the helper write /etc/ssh/sshd_config.d/05-sshbay-pq-kex.conf, verify sshd -t and sshd -T, and reload sshd (never restart) with automatic rollback on failure.",
      },
      {
        heading: "SSH-Agent key inspector (OS-10), HTTPS checks & backup attestations",
        summary: "Inspect ssh-agent keys runs read-only ssh-add -L locally to list loaded public-key types and SHA-256 fingerprints without reading private keys. Enroll public HTTPS health endpoints (private/loopback IPs blocked) and up to 8 backup/restore-drill attestations per server below.",
      },
    ],
  },
  {
    id: "files",
    tab: "Files (Commander)",
    title: "SSHBay Commander (dual-pane file manager over SSH)",
    intro: "Manage Local <-> Remote and Remote <-> Remote directories over pinned native OpenSSH with SHA-256 verification, multi-tabs, breadcrumbs, quick filters, and drag-and-drop.",
    recipes: [
      {
        heading: "Keyboard shortcuts, Classic Tab Mode & multi-endpoint transfers",
        summary: "F9 (or Alt+Left / Alt+Right) switches panes. By default, accessible single-tab-stop navigation moves across pane headers, Left list, Right list, and Function Bar without keyboard traps. Toggle Classic Tab Mode in the Commander header to cycle Left <-> Right with Tab (press Esc for the toolbar or Ctrl+F6 for the function bar; F6 stays strictly Move). Space/Insert selects with byte sum, Home/End/PgUp/PgDn navigate rows, Ctrl+F filters, Ctrl+L focuses path, Alt+E focuses endpoint, Alt+1/2/3 sort columns, F3 opens/closes Text/Hex Viewer, F5 copies (including Local/WSL2 and client-mediated Server A -> Server B bridge with ForwardAgent=no), and Actions exports shell-quoted SCP/SFTP commands.",
      },
      {
        heading: "Permissions & safety",
        summary: "Browsing, F3 Viewer, and verified downloads work under read-only View. Uploads (F5), move (F6), rename (F2), mkdir (F7), delete (F8), and chmod require Interactive shell, with extra confirmation on Production servers. Local access to ~/.ssh and %LOCALAPPDATA%\\SSHBay (including via symlinks/junctions) is hard-blocked, and local filesystem actions stay restricted to the desktop app.",
      },
    ],
  },
  {
    id: "settings",
    tab: "Settings & i18n",
    title: "Languages, backups & local web access",
    intro: "Customize language packs (including RTL), timestamps (Local/UTC), threshold alerts, and secret-free workspace backups.",
    recipes: [
      {
        heading: "Add any custom language pack",
        summary: "Click Export EN template in Settings -> Appearance, translate the strings JSON for any language code, and import it back via Import language JSON.",
      },
      {
        heading: "PuTTY import, SSH keys, Wake-on-LAN & Post-Quantum KEX (OS-15)",
        summary: "Import SSH sessions read-only from HKCU\\Software\\SimonTatham\\PuTTY\\Sessions (Telnet/Rlogin and -A are blocked), browse ~/.ssh/ keys and load them via Windows ssh-add, configure Close on Exit, Keepalive, default remote directory, and Wake-on-LAN MAC per server, inspect negotiated PQ-Hybrid vs. Classical KEX in Test SSH & agent, and optionally opt into Microsoft-signed Win32-OpenSSH in C:\\Program Files\\OpenSSH under Settings.",
      },
      {
        heading: "Secret-free Workspace Backup v2, Zero-Secret Identities & opt-in updates",
        summary: "Create reusable Zero-Secret Identity Profiles (usernames, domains, key paths, fingerprints) in Settings. Workspace Backup v2 supports selective section checkboxes and Skip/Update conflict modes, plus direct Export/Import JSON buttons on Saved Snippets (up to 200) and Remote Desktop cards. Passwords, private keys, and tokens are never exported or imported.",
      },
      {
        heading: "Unified Assets & SQLite Schema v4 recovery",
        summary: "Group SSH and RDP profiles for the same host under Unified Assets on the Fleet view without sharing credentials or permissions. Upgrading from a pre-v4 database writes a verified standalone .pre-v4-*.bak snapshot surfaced under Desktop Settings for explicit deletion or desktop-only downgrade recovery.",
      },
      {
        heading: "OpenSSH Config Integration, Transfer Dock & Appearance layout",
        summary: "In Settings -> OpenSSH Config Integration, opt into the managed ~/.ssh/config.d/sshbay.conf drop-in (with diff preview, ssh -G validation, explicit one-time Include approval, .bak backup, and rollback) so external Windows OpenSSH terminals share SSHBay aliases while SSHBay Direct profiles stay isolated with -F none. Configure per-server transfer protocol (Automatic SFTP v3, SFTP only, or explicit Legacy SCP -O), collapsible sidebar rail, and layout width under Appearance; active transfers appear in the persistent Transfer Dock.",
      },
      {
        heading: "Loopback Web access (127.0.0.1) & desktop-only boundaries",
        summary: "Browser Web access binds strictly to 127.0.0.1 and requires a rotatable 256-bit ephemeral token. Desktop-only operations (host-key pinning/rotation, active-terminal SSH key authorization, local Commander paths, launching mstsc.exe RDP, detaching windows, schema backup recovery, local automation client management, and installing app updates) are blocked in browser sessions. An authenticated browser session can still run server operator actions (container, Compose, process and remote file actions).",
      },
      {
        heading: "Local CLI & Automation (OS-14)",
        summary: "Off by default under Settings -> Local CLI & Automation. Enabling it opens a private, current-user-SID Windows Named Pipe with mutual HMAC-SHA256 authentication for sshbay-cli. Pair clients with a 60-second one-time code stored in Windows Credential Manager or issue short-lived script tokens passed via --token-stdin (never --token). Sessions fail closed on workstation lock, suspend, revocation, or shutdown.",
      },
    ],
  },
];

export function renderInlineHelp(topic: HelpTopic): HTMLElement {
  const doc = HELP_DOCS.find((d) => d.id === topic) ?? HELP_DOCS[0]!;
  return el(
    "details",
    { className: "help-drawer" },
    el(
      "summary",
      null,
      el("span", { className: "row-actions" }, icon("help", 15), el("strong", null, `Guide: ${doc.title}`)),
      el("span", { className: "muted" }, "Toggle quick reference"),
    ),
    el(
      "div",
      { className: "help-body" },
      el("p", { className: "muted" }, doc.intro),
      el(
        "div",
        { className: "help-grid" },
        ...doc.recipes.map((r) =>
          el(
            "div",
            { className: "help-recipe" },
            el("strong", null, r.heading),
            el("p", { className: "muted" }, r.summary),
            r.example ? el("pre", { className: "command-box" }, r.example) : null,
          ),
        ),
      ),
    ),
  );
}

export function openHelpModal(initialTopic: HelpTopic = "network"): void {
  let active: HelpTopic = initialTopic;
  let query = "";

  const searchIn = el("input", {
    type: "search",
    className: "input",
    placeholder: t("help.search"),
    "aria-label": "Filter help topics",
    onInput: () => {
      query = searchIn.value.trim().toLowerCase();
      renderContent();
    },
  });
  const tabHost = el("div", { className: "tabs" });
  const bodyHost = el("div", { style: "display:flex;flex-direction:column;gap:12px;max-height:58vh;overflow-y:auto;" });

  let closeManaged = () => {};
  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": t("help.title") },
    el(
      "div",
      { className: "modal-head" },
      el("div", { className: "row-actions" }, icon("help", 16), el("h3", null, t("help.title"))),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeManaged() }, icon("close", 16)),
    ),
    el("div", { className: "modal-body" }, searchIn, tabHost, bodyHost),
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn", onClick: () => closeManaged() }, t("common.close"))),
  );

  function renderContent(): void {
    tabHost.replaceChildren(
      ...HELP_DOCS.map((d) =>
        el(
          "button",
          {
            type: "button",
            className: "tab-btn",
            "aria-pressed": !query && active === d.id ? "true" : "false",
            onClick: () => {
              query = "";
              searchIn.value = "";
              active = d.id;
              renderContent();
            },
          },
          d.tab,
        ),
      ),
    );
    const docsToShow = query
      ? HELP_DOCS.filter(
          (d) =>
            d.title.toLowerCase().includes(query) ||
            d.intro.toLowerCase().includes(query) ||
            d.recipes.some((r) => r.heading.toLowerCase().includes(query) || r.summary.toLowerCase().includes(query)),
        )
      : [HELP_DOCS.find((d) => d.id === active) ?? HELP_DOCS[0]!];

    if (docsToShow.length === 0) {
      bodyHost.replaceChildren(el("div", { className: "empty-state" }, el("strong", null, "No matching help topics")));
      return;
    }

    bodyHost.replaceChildren(
      ...docsToShow.map((doc) =>
        el(
          "div",
          { className: "card", style: "padding:14px;" },
          el("h3", null, doc.title),
          el("p", { className: "muted", style: "margin:4px 0 10px;" }, doc.intro),
          el(
            "div",
            { style: "display:flex;flex-direction:column;gap:8px;" },
            ...doc.recipes.map((r) =>
              el(
                "div",
                { className: "help-recipe" },
                el("strong", null, r.heading),
                el("p", { className: "muted" }, r.summary),
                r.example ? el("pre", { className: "command-box" }, r.example) : null,
              ),
            ),
          ),
        ),
      ),
    );
  }

  renderContent();
  closeManaged = showManagedModal(dialog);
  searchIn.focus();
}
