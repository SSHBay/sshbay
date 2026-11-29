import { el, icon } from "../dom";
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
    title: "SSH tunnels (-L / -R / -D) & process signals",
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
        heading: "1-Click RDP-over-SSH (-L) & native mstsc.exe (OS-13)",
        summary: "Save unlimited RDP profiles on Fleet or Network & tunnels. SSHBay automatically connects your pinned SSH bastion, opens a loopback 127.0.0.1 -L tunnel, writes a user-DACL ephemeral .rdp file with strict NLA/TLS (authentication level 2, disabled drive redirection), delegates login to native Windows CredSSP with zero stored passwords, and tears down the tunnel when mstsc closes or Windows locks.",
        example: "ssh -N -L 127.0.0.1:13389:10.0.1.25:3389 user@bastion",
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
        summary: "Inspect redacts sensitive environment variables (PASS, SECRET, TOKEN, KEY, AUTH) automatically. Logs support 60/200/500 tail lines, timestamps, and live text filtering.",
      },
    ],
  },
  {
    id: "terminal",
    tab: "Terminal",
    title: "Interactive OpenSSH ConPTY terminal",
    intro: "Each tab runs Windows native OpenSSH inside ConPTY using your pinned ~/.ssh/known_hosts and ssh-agent.",
    recipes: [
      {
        heading: "Shortcuts & split view",
        summary: "Use Ctrl+Shift+F to search terminal output, Split to run two sessions side-by-side, and Saved snippets below the stage to insert or execute frequent commands.",
      },
    ],
  },
  {
    id: "fleet",
    tab: "Onboarding & Fleet",
    title: "4-way SSH onboarding & host keys",
    intro: "Register hosts via ~/.ssh/config discovery (read-only), Quick connect / ssh command parser, OpenSSH alias, or local CSV/JSON import.",
    recipes: [
      {
        heading: "Pinning an unknown host key once",
        summary: "SSHBay never silently accepts new or changed host keys. Run the printed ssh command once in your terminal to verify the fingerprint in ~/.ssh/known_hosts, then click Test SSH & agent.",
      },
    ],
  },
  {
    id: "access",
    tab: "Access & Helper",
    title: "Least-privilege switches, PowerShell installer & root helper",
    intro: "SSHBay separates read-only View, Interactive shell (terminal, process signals, container actions), and Guided actions (optional root helper).",
    recipes: [
      {
        heading: "What the root action helper does (and does not need)",
        summary: "Metrics, processes, files, tunnels, and the ConPTY terminal need no helper. Installing the root-owned /usr/local/libexec/sshbay-action script + /etc/sshbay/policy.json + /etc/sudoers.d/sshbay-actions enables two-step SHA-256 previewed restarts only for allowlisted units and pinned APT updates - without SSHBay ever capturing or storing your sudo password.",
      },
      {
        heading: "What the PowerShell setup command does",
        summary: "When your SSH user needs an interactive sudo password, SSHBay prints a local PowerShell command (Install-UbuntuProductionActions.ps1). Running it opens native interactive ssh -t in your own terminal so sudo prompts you directly while deploying the helper, unit allowlist, and optional -LocalProbes loopback URLs.",
      },
      {
        heading: "Loopback helper probes (OS-05)",
        summary: "Passing -LocalProbes 'http://127.0.0.1:8080/healthz' to the installer allowlists read-only localhost HTTP health checks inside the helper without exposing internal ports publicly.",
      },
    ],
  },
  {
    id: "files",
    tab: "Files (Commander)",
    title: "SSHBay Commander (Dual-Pane SFTP File Manager)",
    intro: "Manage Local <-> Remote and Remote <-> Remote directories over pinned native OpenSSH with SHA-256 verification, multi-tabs, breadcrumbs, quick filters, and drag-and-drop.",
    recipes: [
      {
        heading: "Keyboard shortcuts (F2-F8, Alt+Enter, Ctrl+D)",
        summary: "Tab switches panes, Space/Insert multi-selects with total byte sum, Ctrl+T/Ctrl+W manage tabs, Ctrl+D opens Directory Hotlist, F3 opens the Text/Hex Viewer with search, F5 copies/uploads/downloads, F6 moves, F7 creates folders, F8 deletes with root/$HOME protection, and Alt+Enter opens Properties & chmod.",
      },
      {
        heading: "Permissions & safety",
        summary: "Browsing, F3 Viewer, and downloads work under read-only View. Uploads, move, rename, mkdir, delete, and chmod require Interactive shell, with extra confirmation on Production servers.",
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

  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": t("help.title") },
    el(
      "div",
      { className: "modal-head" },
      el("div", { className: "row-actions" }, icon("help", 16), el("h3", null, t("help.title"))),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: close }, icon("close", 16)),
    ),
    el("div", { className: "modal-body" }, searchIn, tabHost, bodyHost),
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn", onClick: close }, t("common.close"))),
  );

  function close(): void {
    dialog.close();
    dialog.remove();
  }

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

  dialog.addEventListener("cancel", () => dialog.remove());
  document.body.appendChild(dialog);
  renderContent();
  dialog.showModal();
  searchIn.focus();
}
