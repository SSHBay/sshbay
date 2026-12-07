import type { EditionInfo } from "./types";

export type FeatureAvailability = "available" | "planned";

export interface ProHighlight {
  id: string;
  title: string;
  summary: string;
  practicalValue: string;
  status: FeatureAvailability;
}

export interface ComparisonRow {
  area: string;
  openSource: string;
  pro: string;
  proStatus: FeatureAvailability;
}

export const FALLBACK_EDITION_INFO: EditionInfo = {
  edition: "open-source",
  editionName: "SSHBay Open Source",
  license: "Apache-2.0",
  version: "0.1.4",
  proUrl: "https://sshbay.com/pro",
  isPlaceholderUrl: false,
};

export const PRO_HIGHLIGHTS: ProHighlight[] = [
  {
    id: "bulk-rollouts",
    title: "Fleet bulk operations & staged rollouts",
    summary: "Run allowlisted APT updates and service restarts across tag groups with canary-host verification before rolling out further.",
    practicalValue: "Replaces repetitive per-server clicks during routine maintenance across 5-50+ VPS.",
    status: "planned",
  },
  {
    id: "proactive-alerts",
    title: "Background monitoring, TLS probes & external alerts",
    summary: "Run scheduled health and TLS expiry probes in the background and dispatch alerts to Windows notifications, webhooks, Slack, Discord, Ntfy, or email.",
    practicalValue: "Surfaces downtime, expiring certificates, and resource pressure without keeping the dashboard open.",
    status: "planned",
  },
  {
    id: "posture-audits",
    title: "Agentless security posture audits & CVE correlation",
    summary: "Compare exposed ports, SSH configuration drift, and installed packages against security advisories across your entire fleet.",
    practicalValue: "Spots accidental firewall regressions and unpatched vendor CVEs across hosts in one view.",
    status: "planned",
  },
  {
    id: "retention-reports",
    title: "Long-term retention, capacity forecasts & client reports",
    summary: "Extend metric rollups up to one year, forecast disk saturation trends, and export client-ready PDF, Markdown, CSV, or JSON audit reports.",
    practicalValue: "Turns verified change history and uptime data into deliverables for clients and compliance records.",
    status: "planned",
  },
  {
    id: "workspaces-sync",
    title: "Client workspaces, E2EE sync & external uptime probes",
    summary: "Organize client workspaces with Argon2id + XChaCha20-Poly1305 encrypted BYO-storage sync and external HTTPS uptime probes while SSH keys remain strictly local.",
    practicalValue: "Keeps devices and endpoints synchronized without ever trusting a cloud vault with SSH keys.",
    status: "planned",
  },
  {
    id: "headless-team-server",
    title: "Self-hosted 24/7 headless monitor & team server",
    summary: "Run an optional headless monitor daemon on your own infrastructure for continuous health/TLS checks, RBAC team workspaces, and external alerts when laptops are closed.",
    practicalValue: "Delivers 24/7 monitoring continuity inside your own network boundary on a flat self-hosted model.",
    status: "planned",
  },
  {
    id: "baseline-packs",
    title: "Zero-secret shareable baseline & policy packs",
    summary: "Package verified alert thresholds, snippets, tunnel templates, and allowlisted policy checklists into SHA-256 signed secret-free bundles for repeatable server onboarding.",
    practicalValue: "Onboards new client hosts and teammates with consistent hardening standards in seconds.",
    status: "planned",
  },
];

export const EDITION_COMPARISON: ComparisonRow[] = [
  {
    area: "Server registry & OpenSSH trust",
    openSource: "Up to 128 servers via ~/.ssh/config auto-discovery, Direct OpenSSH (-F none / ProxyJump), manual aliases, read-only PuTTY SSH import & CSV/JSON import, Zero-Secret Identity Profiles, Wake-on-LAN, tags, strict pinned known_hosts, per-server capability gates",
    pro: "Client/project workspaces, parent/child policy templates & encrypted BYO-storage workspace sync",
    proStatus: "planned",
  },
  {
    area: "Monitoring & history",
    openSource: "Live CPU, RAM, disk, uptime & 1h / 24h / 7d local SQLite rollups with threshold flags",
    pro: "90-day to 1-year retention, trend capacity forecasting & multi-host diagnostics",
    proStatus: "planned",
  },
  {
    area: "Health checks & alerting",
    openSource: "On-demand public HTTPS checks, helper loopback HTTP probes (OS-05) & visual threshold pills",
    pro: "Scheduled background probes, TLS expiry monitoring & Windows/webhook/email alerts",
    proStatus: "planned",
  },
  {
    area: "Guided operations, containers & automation",
    openSource: "Per-server guided helper actions (allowlisted restarts, APT package list refresh, version-pinned APT upgrades), each with a dry-run preview; single-host Docker/Podman container and Compose actions (Up/Restart/Down) over SSH as the login user",
    pro: "Fleet bulk operations, canary staged rollouts, multi-host Compose/GitOps & scheduled maintenance windows",
    proStatus: "planned",
  },
  {
    area: "Security & posture",
    openSource: "On-demand ports, structured UFW rules, systemd timers, cron, local ssh-agent inspector & key picker, Post-Quantum SSH KEX diagnostics, verified Win32-OpenSSH opt-in & guided sshd drop-in (OS-15), sessions, processes & lock teardown",
    pro: "Scheduled fleet posture audits, listener/SSH drift detection & CVE correlation",
    proStatus: "planned",
  },
  {
    area: "Terminal, files & tunnels",
    openSource: "Native ConPTY terminal (Close-on-Exit, Keepalive, default directory, split-broadcast, drag-and-drop upload), up to 200 saved snippets & parameterized SCP/SFTP transfer templates with Wrong-Shell Guard, -L/-R/-D tunnels, dual-pane SSHBay Commander with SFTP v3/SCP Transfer Dock, recursive transfers, client-mediated server-to-server copy & WSL2 pane, live logs (-f) & detachable tool panes",
    pro: "Pro Commander Power-Tools (persistent cross-restart workflows, fleet 1-to-N distribution, directory sync, multi-rename, F4 diff edit, archives, FTPS, transfer audit exports) & validated remote config editing",
    proStatus: "planned",
  },
  {
    area: "Remote desktop & hybrid Windows fleets",
    openSource: "Native RDP launcher & 1-click RDP-over-SSH tunnel (-L) with 5-page Display/Security/Redirection modal, strict NLA, zero stored passwords (CredSSP/CredMan), session control & lock teardown (OS-13)",
    pro: "RD Gateway integration, policy template inheritance, RDP session audit reports, embedded multi-session IronRDP workspace & agentless Windows Server telemetry over native OpenSSH (PRO-16)",
    proStatus: "planned",
  },
  {
    area: "Reporting & recovery records",
    openSource: "90-day local operation log, operator notes, selective secret-free JSON backup v2 & backup attestations",
    pro: "Exportable PDF/Markdown/CSV maintenance & RDP audit reports, verified snapshots & shareable zero-secret baseline packs",
    proStatus: "planned",
  },
  {
    area: "24/7 team monitoring & probes",
    openSource: "On-demand checks while desktop app is open & loopback-only Web Access",
    pro: "Self-hosted 24/7 headless monitor & team RBAC server plus external HTTPS probes",
    proStatus: "planned",
  },
  {
    area: "CLI & local automation API",
    openSource: "Opt-in single-asset CLI (sshbay-cli) over a mutually authenticated local Windows Named Pipe for status, inventory, checks, operations, and tunnel listing (OS-14)",
    pro: "Fleet batch CLI, scheduled workflows, policy templates, compliance checks & audit exports on the shared CLI/API core (PRO-11)",
    proStatus: "planned",
  },
];
