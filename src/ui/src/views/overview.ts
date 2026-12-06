import { renderHistoryChartCard } from "../charts";
import { renderFindingsStack, type DiagnosticJumpTarget } from "../diagnostic-cards";
import { buildOverviewFindings } from "../diagnostic-nav";
import { el, formatAge, formatBytes, formatUptime, sparkline, statusPill } from "../dom";
import { t } from "../i18n";
import type { AlertThresholds, MetricHistoryResponse, MetricRange, ServerDetailPayload } from "../types";
import type { ContextualSlotRenderer } from "../ui-extensions";
import { renderNotesCard } from "./notes-card";

export interface HistoryView {
  history: MetricHistoryResponse | null;
  range: MetricRange;
  loading: boolean;
  retentionDays?: number;
  onSelectRange: (r: MetricRange) => void;
  onSaveNotes?: (notes: string) => Promise<void>;
}

export interface OverviewDiagOptions {
  onJump?: (target: DiagnosticJumpTarget) => void;
  renderSlot?: ContextualSlotRenderer;
}

export function renderOverviewView(
  detail: ServerDetailPayload,
  thresholds: AlertThresholds,
  onNavigate: (view: string) => void,
  hv: HistoryView,
  diagOpts?: OverviewDiagOptions,
): HTMLElement {
  const { snapshot, operations } = detail;
  const m = snapshot.metrics;
  const chart = renderHistoryChartCard(hv.history, hv.range, hv.loading, thresholds, hv.onSelectRange, hv.retentionDays ?? 7);
  const handleJump =
    diagOpts?.onJump ??
    ((target: DiagnosticJumpTarget) => {
      if (target.kind === "view") onNavigate(target.view);
      else if (target.kind === "assets") onNavigate("fleet");
      else if (target.kind === "workloads" || target.kind === "workload-logs") onNavigate("workloads");
      else if (target.kind === "network") onNavigate("network");
      else if (target.kind === "updates-dry-run") onNavigate("updates");
      else if (target.kind === "helper-setup") onNavigate("access");
    });
  if (!m) {
    const conn = snapshot.connection;
    const connected = conn.state === "connected";
    // Connected non-Linux, minimal Linux without python3, or conflicting assets skip Linux collectors.
    const noCollectors = connected
      && (conn.diagnostic === "unsupportedPlatform" || conn.diagnostic === "assetIdentityConflict" || conn.diagnostic === "pythonUnavailable");
    let title: string;
    let detailText: string;
    if (noCollectors) {
      title = t("overview.noMetricsTitle");
      detailText = conn.diagnosticDetail || t("overview.noMetricsDesc");
    } else if (connected) {
      title = t("overview.collectingTitle");
      detailText = t("overview.collectingDesc");
    } else {
      title = t("overview.disconnectedTitle");
      detailText = conn.diagnosticDetail ?? t("overview.disconnectedDesc");
    }
    const empty = el(
      "div",
      { className: "card" },
      el(
        "div",
        { className: "empty-state", "data-overview-state": noCollectors ? "no-collectors" : connected ? "collecting" : "disconnected" },
        el("strong", null, title),
        el("p", null, detailText),
        noCollectors
          ? el(
              "div",
              { className: "row-actions", style: "justify-content:center;" },
              conn.diagnostic === "pythonUnavailable"
                ? el("button", { type: "button", className: "btn sm primary", onClick: () => handleJump({ kind: "view", view: "terminal" }) }, t("err.act.openTerminal"))
                : null,
              el("button", { type: "button", className: "btn sm", onClick: () => handleJump({ kind: "assets" }) }, t("err.act.openAssets")),
            )
          : null,
      ),
    );
    return el(
      "div",
      { className: "main-inner" },
      empty,
      hv.history && hv.history.points.length > 0 ? chart : null,
      hv.onSaveNotes ? renderNotesCard(snapshot.profile.id, snapshot.profile.notes, hv.onSaveNotes) : null,
    );
  }

  const kpis = el(
    "div",
    { className: "kpi-grid" },
    metricKpi(
      "CPU usage",
      m.cpuPercent != null ? `${Math.round(m.cpuPercent)} %` : m.cpuState,
      m.load1 != null ? `Load 1m: ${m.load1.toFixed(2)} · ${m.cpus ?? "?"} vCPU` : "Interval sample",
      snapshot.cpuHistory,
    ),
    metricKpi(
      "Memory",
      m.memoryPercent != null ? `${Math.round(m.memoryPercent)} %` : m.memoryState,
      m.memoryAvailableBytes != null && m.memoryTotalBytes != null
        ? `${formatBytes(m.memoryAvailableBytes)} free of ${formatBytes(m.memoryTotalBytes)}`
        : "MemAvailable ratio",
      snapshot.memoryHistory,
    ),
    metricKpi(
      "Root disk",
      m.diskPercent != null ? `${Math.round(m.diskPercent)} %` : m.diskState,
      `${m.disks.length} mounted filesystem${m.disks.length === 1 ? "" : "s"}`,
      snapshot.diskHistory,
    ),
    metricKpi(
      "Uptime",
      formatUptime(m.uptimeSeconds),
      `Observed ${formatAge(m.identity.observedAt)}`,
      [],
    ),
  );

  const findings = buildOverviewFindings(detail, thresholds);

  const findingsCard = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("h2", null, "Health & findings"),
      statusPill(findings.length === 0 ? "ok" : "warn", findings.length === 0 ? "All clear" : `${findings.length} item${findings.length === 1 ? "" : "s"}`),
    ),
    findings.length > 0
      ? renderFindingsStack(findings, handleJump, diagOpts?.renderSlot)
      : el("p", { className: "muted" }, "No open findings in the latest observations."),
    el(
      "div",
      { className: "row-actions" },
      el("button", { type: "button", className: "btn sm", onClick: () => onNavigate("workloads") }, "View workloads"),
      el("button", { type: "button", className: "btn sm", onClick: () => onNavigate("updates") }, "View updates"),
      el("button", { type: "button", className: "btn sm", onClick: () => onNavigate("network") }, "Network & tunnels"),
    ),
  );

  const lastVerified = operations.find((op) => op.status === "succeeded");
  const statusCard = el(
    "section",
    { className: "card" },
    el("div", { className: "card-head" }, el("h2", null, "Host identity & activity")),
    el(
      "dl",
      { className: "kv-list" },
      kv("Hostname", m.identity.hostname),
      kv("Reboot status", m.rebootRequired === true ? "Reboot required" : m.rebootRequired === false ? "No reboot required" : "Unknown"),
      kv("Last verified change", lastVerified ? `${lastVerified.kind} · ${formatAge(lastVerified.updatedAt)}` : "No verified change yet"),
      kv("Verified host key", m.identity.hostKey),
    ),
    el("div", { className: "row-actions" }, el("button", { type: "button", className: "btn sm", onClick: () => onNavigate("activity") }, "Open activity log")),
  );

  const fsCard = el(
    "section",
    { className: "card" },
    el("div", { className: "card-head" }, el("h2", null, t("overview.disks")), el("span", { className: "muted" }, `Observed ${formatAge(m.identity.observedAt)}`)),
    el(
      "div",
      { className: "fs-grid" },
      ...m.disks.map((d) => {
        const cls = d.usedPercent >= 90 ? "bar-fill err" : d.usedPercent >= 80 ? "bar-fill warn" : "bar-fill";
        return el(
          "div",
          { className: "card", style: "padding:12px 14px;background:var(--surface-subtle);" },
          el("div", { className: "card-head" }, el("code", null, d.mount), el("strong", null, `${Math.round(d.usedPercent)} %`)),
          el("div", { className: "bar-track" }, el("div", { className: cls, style: `width:${Math.min(100, Math.round(d.usedPercent))}%` })),
          el("div", { className: "muted" }, `${formatBytes(d.availableBytes)} free of ${formatBytes(d.totalBytes)}`),
          d.inodePercent != null
            ? el("div", { className: "muted" }, `Inodes used: ${Math.round(d.inodePercent)} %`)
            : null,
        );
      }),
    ),
  );

  return el(
    "div",
    { className: "main-inner" },
    kpis,
    chart,
    el("div", { className: "two-col" }, findingsCard, statusCard),
    hv.onSaveNotes ? renderNotesCard(snapshot.profile.id, snapshot.profile.notes, hv.onSaveNotes) : null,
    fsCard,
  );
}

function metricKpi(label: string, value: string, sub: string, series: (number | null)[]): HTMLElement {
  return el(
    "div",
    { className: "kpi-card" },
    el("div", { className: "kpi-label" }, label),
    el("div", { className: "kpi-value" }, value),
    series.length > 1 ? sparkline(series) : null,
    el("div", { className: "muted" }, sub),
  );
}

function kv(label: string, value: string): HTMLElement {
  return el("div", { className: "kv-row" }, el("dt", null, label), el("dd", null, el("code", null, value)));
}
