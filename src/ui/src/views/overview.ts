import { renderHistoryChartCard } from "../charts";
import { el, formatAge, formatBytes, formatUptime, sparkline, statusPill } from "../dom";
import { t } from "../i18n";
import type { AlertThresholds, MetricHistoryResponse, MetricRange, ServerDetailPayload } from "../types";
import { renderNotesCard } from "./notes-card";

export interface HistoryView {
  history: MetricHistoryResponse | null;
  range: MetricRange;
  loading: boolean;
  retentionDays?: number;
  onSelectRange: (r: MetricRange) => void;
  onSaveNotes?: (notes: string) => Promise<void>;
}

export function renderOverviewView(
  detail: ServerDetailPayload,
  thresholds: AlertThresholds,
  onNavigate: (view: string) => void,
  hv: HistoryView,
): HTMLElement {
  const { snapshot, operations } = detail;
  const m = snapshot.metrics;
  const chart = renderHistoryChartCard(hv.history, hv.range, hv.loading, thresholds, hv.onSelectRange, hv.retentionDays ?? 7);
  if (!m) {
    const empty = el(
      "div",
      { className: "card" },
      el(
        "div",
        { className: "empty-state" },
        el("strong", null, snapshot.connection.state === "connected" ? "Collecting first metrics..." : "Server disconnected"),
        el(
          "p",
          null,
          snapshot.connection.state === "connected"
            ? "First CPU interval sample takes ~2 seconds."
            : snapshot.connection.diagnosticDetail ?? "Click Connect in the top bar to begin live monitoring.",
        ),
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

  const failedWorkloads = snapshot.workloads?.items.filter((w) => w.runtime === "failed" || w.health === "failing") ?? [];
  const securityCount = snapshot.updates?.items.filter((p) => p.category === "security").length ?? 0;
  const findingsList: HTMLElement[] = [];
  if (m.cpuPercent != null && m.cpuPercent >= thresholds.cpuPercent) {
    findingsList.push(findingRow("warn", `High CPU (${Math.round(m.cpuPercent)}%)`, `Exceeds local alert threshold of ${thresholds.cpuPercent}%.`));
  }
  if (m.memoryPercent != null && m.memoryPercent >= thresholds.memoryPercent) {
    findingsList.push(findingRow("warn", `High memory (${Math.round(m.memoryPercent)}%)`, `Exceeds local alert threshold of ${thresholds.memoryPercent}%.`));
  }
  if (m.diskPercent != null && m.diskPercent >= thresholds.diskPercent) {
    findingsList.push(findingRow("warn", `High root disk (${Math.round(m.diskPercent)}%)`, `Exceeds local alert threshold of ${thresholds.diskPercent}%.`));
  }
  if (m.rebootRequired) {
    findingsList.push(findingRow("warn", "Reboot required", "/var/run/reboot-required is present on this host."));
  }
  if (securityCount > 0) {
    findingsList.push(findingRow("accent", `${securityCount} Ubuntu security update${securityCount === 1 ? "" : "s"}`, "Review and install under Updates."));
  }
  for (const w of failedWorkloads) {
    findingsList.push(findingRow("err", `${w.name} (${w.runtime})`, w.detail));
  }
  for (const [area, errCode] of Object.entries(snapshot.errors)) {
    findingsList.push(findingRow("warn", `${area} collector issue`, `Diagnostic: ${errCode}`));
  }

  const findingsCard = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("h2", null, "Health & findings"),
      statusPill(findingsList.length === 0 ? "ok" : "warn", findingsList.length === 0 ? "All clear" : `${findingsList.length} item${findingsList.length === 1 ? "" : "s"}`),
    ),
    findingsList.length > 0
      ? el("div", { style: "display:flex;flex-direction:column;gap:8px;" }, ...findingsList)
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

function findingRow(tone: "ok" | "warn" | "err" | "accent", title: string, detail: string): HTMLElement {
  return el(
    "div",
    { style: "display:flex;align-items:flex-start;gap:10px;padding:8px 10px;border-radius:7px;background:var(--surface-subtle);border:1px solid var(--border);" },
    statusPill(tone, tone === "err" ? "Failure" : tone === "warn" ? "Warning" : "Info"),
    el("div", null, el("strong", { style: "display:block;font-size:13px;" }, title), el("span", { className: "muted" }, detail)),
  );
}

function kv(label: string, value: string): HTMLElement {
  return el("div", { className: "kv-row" }, el("dt", null, label), el("dd", null, el("code", null, value)));
}
