import { el, getTimezonePref } from "./dom";
import { activeIntlLocale, t } from "./i18n";
import type { AlertThresholds, MetricHistoryResponse, MetricRange, MetricSeriesSummary } from "./types";

const NS = "http://www.w3.org/2000/svg";
const W = 640;
const H = 180;
const PAD_L = 38;
const PAD_R = 10;
const PAD_Y = 10;

type SeriesKey = "cpu" | "memory" | "disk";

const SERIES: { key: SeriesKey; label: string; cls: string; threshold: keyof AlertThresholds }[] = [
  { key: "cpu", label: "CPU", cls: "series-cpu", threshold: "cpuPercent" },
  { key: "memory", label: "Memory", cls: "series-memory", threshold: "memoryPercent" },
  { key: "disk", label: "Disk", cls: "series-disk", threshold: "diskPercent" },
];

const CORE_RANGES: MetricRange[] = ["1h", "24h", "7d"];
const PRO_RANGES: MetricRange[] = ["1h", "24h", "7d", "30d", "90d"];

function svg<K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string | number>, text?: string): SVGElementTagNameMap[K] {
  const node = document.createElementNS(NS, tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, String(value));
  if (text !== undefined) node.textContent = text;
  return node;
}

const pct = (v: number | null): string => (v === null ? "n/a" : `${Math.round(v)}%`);

function resolutionNote(bucketMinutes: number): string {
  if (bucketMinutes <= 1) return "1-minute rollups";
  return bucketMinutes < 60 ? `${bucketMinutes}-minute averages` : `${bucketMinutes / 60}-hour averages`;
}

function plot(history: MetricHistoryResponse, thresholds: AlertThresholds): SVGSVGElement {
  const pts = history.points;
  const times = pts.map((p) => Date.parse(p.at));
  const t0 = times[0] ?? 0;
  const span = Math.max(1, (times[times.length - 1] ?? 0) - t0);
  const innerW = W - PAD_L - PAD_R;
  const x = (t: number): number => (pts.length === 1 ? PAD_L + innerW / 2 : PAD_L + ((t - t0) / span) * innerW);
  const y = (v: number): number => PAD_Y + ((100 - Math.max(0, Math.min(100, v))) / 100) * (H - 2 * PAD_Y);
  const label = `${history.range} history. Latest CPU ${pct(history.cpu.latest)}, memory ${pct(history.memory.latest)}, disk ${pct(history.disk.latest)}.`;
  const root = svg("svg", { class: "history-svg", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label });

  for (const level of [0, 50, 100]) {
    root.appendChild(svg("line", { class: "history-grid", x1: PAD_L, x2: W - PAD_R, y1: y(level), y2: y(level) }));
    root.appendChild(svg("text", { class: "history-label", x: PAD_L - 6, y: y(level) + 3, "text-anchor": "end" }, `${level}%`));
  }

  const maxGap = history.bucketMinutes * 60_000 * 3;
  for (const s of SERIES) {
    root.appendChild(svg("line", { class: `history-threshold ${s.cls}`, x1: PAD_L, x2: W - PAD_R, y1: y(thresholds[s.threshold]), y2: y(thresholds[s.threshold]) }));
    const segments: [number, number][][] = [];
    let prevTime = -Infinity;
    pts.forEach((p, i) => {
      const v = p[s.key];
      if (v === null) { prevTime = -Infinity; return; }
      const t = times[i] ?? 0;
      if (t - prevTime > maxGap || segments.length === 0) segments.push([]);
      segments[segments.length - 1]?.push([x(t), y(v)]);
      prevTime = t;
    });
    for (const seg of segments) {
      if (seg.length > 1) {
        root.appendChild(svg("path", { class: `history-line ${s.cls}`, d: seg.map(([px, py], i) => `${i ? "L" : "M"}${px.toFixed(1)},${py.toFixed(1)}`).join(" ") }));
      }
      const last = seg[seg.length - 1];
      if (last) root.appendChild(svg("circle", { class: `history-dot ${s.cls}`, cx: last[0].toFixed(1), cy: last[1].toFixed(1), r: 3 }));
    }
  }
  return root;
}

function axis(history: MetricHistoryResponse): HTMLElement {
  const tz = getTimezonePref() === "utc" ? { timeZone: "UTC" } : {};
  const fmt = history.range === "1h"
    ? new Intl.DateTimeFormat(activeIntlLocale(), { hour: "2-digit", minute: "2-digit", ...tz })
    : new Intl.DateTimeFormat(activeIntlLocale(), { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", ...tz });
  const times = history.points.map((p) => Date.parse(p.at));
  const first = times[0] ?? 0;
  const last = times[times.length - 1] ?? first;
  const labels = history.points.length === 1 ? [first] : [first, first + (last - first) / 2, last];
  return el("div", { className: "history-axis", dir: "ltr", "aria-hidden": "true" }, ...labels.map((tm) => el("span", null, fmt.format(new Date(tm)))));
}

function chip(label: string, cls: string, s: MetricSeriesSummary): HTMLElement {
  return el(
    "span",
    { className: "history-chip" },
    el("span", { className: `swatch ${cls}`, "aria-hidden": "true" }),
    el("strong", null, label),
    el("span", { className: "muted" }, `${pct(s.latest)} · avg ${pct(s.avg)} · peak ${pct(s.peak)}`),
  );
}

export function renderHistoryChartCard(
  history: MetricHistoryResponse | null,
  range: MetricRange,
  loading: boolean,
  thresholds: AlertThresholds,
  onSelectRange: (r: MetricRange) => void,
  retentionDays = 7,
): HTMLElement {
  const ranges = retentionDays >= 90 ? PRO_RANGES : CORE_RANGES;
  const tabs = el(
    "div",
    { className: "tabs", role: "group", "aria-label": "History range" },
    ...ranges.map((r) => el("button", { type: "button", className: "tab-btn", "aria-pressed": String(r === range), onClick: () => onSelectRange(r) }, r)),
  );
  const note = history ? resolutionNote(history.bucketMinutes) : "SQLite rollups";
  let body: HTMLElement;
  if (!history && loading) {
    body = el("p", { className: "muted", role: "status" }, "Loading historical rollups...");
  } else if (!history || history.points.length === 0) {
    body = el("p", { className: "muted" }, "No historical rollups recorded in this window yet. Keep this server connected for 1 minute to start plotting.");
  } else {
    body = el(
      "div",
      { dir: "ltr", style: "display:flex;flex-direction:column;gap:8px;" },
      el("div", { className: "history-legend" }, ...SERIES.map((s) => chip(s.label, s.cls, history[s.key]))),
      plot(history, thresholds),
      axis(history),
    );
  }
  return el(
    "section",
    { className: "card" },
    el("div", { className: "card-head" }, el("div", null, el("h2", null, t("overview.history")), el("div", { className: "muted" }, `${note} · ${retentionDays}-day local retention`)), tabs),
    body,
  );
}
