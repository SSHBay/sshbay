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
  license: "MIT",
  version: "0.1.0",
  proUrl: "https://sshbay.com/pro",
  isPlaceholderUrl: false,
};

export const PRO_HIGHLIGHTS: ProHighlight[] = [
  {
    id: "bulk-rollouts",
    title: "Fleet bulk operations & staged rollouts",
    summary: "Run allowlisted APT updates and service restarts across tag groups with canary-host verification before rolling out further.",
    practicalValue: "Replaces repetitive per-server clicks during routine maintenance across 5–50+ VPS.",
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
    title: "Client workspaces & encrypted BYO-storage sync",
    summary: "Organize servers into isolated client or project workspaces with zero-knowledge end-to-end encrypted sync via your own storage folder.",
    practicalValue: "Keeps workstation and laptop configurations synchronized without trusting a cloud SSH credential vault.",
    status: "planned",
  },
];

export const EDITION_COMPARISON: ComparisonRow[] = [
  {
    area: "Server registry & OpenSSH trust",
    openSource: "Up to 128 servers via ~/.ssh/config aliases, tags, strict pinned known_hosts, per-server capability gates",
    pro: "Client/project workspaces & encrypted BYO-storage workspace sync",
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
    openSource: "On-demand public HTTPS checks (private/loopback targets blocked) & visual threshold pills",
    pro: "Scheduled background probes, TLS expiry monitoring & Windows/webhook/email alerts",
    proStatus: "planned",
  },
  {
    area: "Guided operations & automation",
    openSource: "Per-server allowlisted restarts & version-pinned APT upgrades with dry-run SHA-256 previews",
    pro: "Fleet bulk operations, canary staged rollouts & scheduled maintenance windows",
    proStatus: "planned",
  },
  {
    area: "Security & posture",
    openSource: "On-demand ports, UFW, sessions, top processes, lock/suspend teardown & security fixes",
    pro: "Scheduled fleet posture audits, listener/SSH drift detection & CVE correlation",
    proStatus: "planned",
  },
  {
    area: "Terminal, files & tunnels",
    openSource: "Native ConPTY terminal, saved snippets, -N -L tunnel presets & read-only file browser",
    pro: "Validated remote config editing with diff preview, syntax check & auto-backup",
    proStatus: "planned",
  },
  {
    area: "Reporting & recovery records",
    openSource: "90-day local operation log & operator-declared backup/restore attestations",
    pro: "Exportable PDF/Markdown/CSV maintenance reports & verified snapshot freshness checks",
    proStatus: "planned",
  },
];
