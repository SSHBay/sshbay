/** Minimal, XSS-safe DOM builders & formatting helpers (zero framework runtime). */

export type Child = Node | string | number | false | null | undefined;

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, unknown> | null,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  let deferredValue: string | undefined;
  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (val === undefined || val === null || val === false) continue;
      if (key === "className") node.className = String(val);
      else if (key === "htmlFor") node.setAttribute("for", String(val));
      else if (key === "textContent") node.textContent = String(val);
      else if (key === "value" && "value" in node) deferredValue = String(val);
      else if (key === "checked" && "checked" in node) (node as HTMLInputElement).checked = Boolean(val);
      else if (key === "disabled" && "disabled" in node) (node as HTMLButtonElement).disabled = Boolean(val);
      else if (key.startsWith("on") && typeof val === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), val as EventListener);
      } else if (val === true) {
        node.setAttribute(key, "");
      } else {
        node.setAttribute(key, String(val));
      }
    }
  }
  append(node, children);
  if (deferredValue !== undefined) {
    (node as HTMLInputElement).value = deferredValue;
  }
  return node;
}

export function append(parent: Node, children: Child[]): void {
  for (const child of children) {
    if (child === undefined || child === null || child === false) continue;
    if (child instanceof Node) {
      parent.appendChild(child);
    } else {
      parent.appendChild(document.createTextNode(String(child)));
    }
  }
}

const ICONS = {
  server: "M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5Zm0 10a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4Zm4-8h.01M7 17h.01M11 7h6M11 17h6",
  overview: "M3 12h4l3-7 4 14 3-7h4",
  workloads: "M12 3 3 7.5 12 12l9-4.5L12 3ZM3 12l9 4.5 9-4.5M3 16.5 12 21l9-4.5",
  updates: "M21 12a9 9 0 1 1-2.64-6.36M21 3v6h-6",
  review: "M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3Zm-2.5 9.2 1.8 1.8 3.5-3.8",
  activity: "M4 6h16M4 12h16M4 18h10",
  terminal: "M4 5h16a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1Zm3.5 5 3 2.5-3 2.5M12.5 15H17",
  access: "M12 11a2 2 0 1 0 0-4 2 2 0 0 0 0 4Zm6 8v-1a4 4 0 0 0-4-4h-4a4 4 0 0 0-4 4v1",
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Zm7.4-3a7.4 7.4 0 0 0-.1-1l2-1.5-2-3.5-2.4 1a7.4 7.4 0 0 0-1.7-1L14.8 3h-5.6l-.4 3a7.4 7.4 0 0 0-1.7 1l-2.4-1-2 3.5 2 1.5a7.4 7.4 0 0 0 0 2l-2 1.5 2 3.5 2.4-1a7.4 7.4 0 0 0 1.7 1l.4 3h5.6l.4-3a7.4 7.4 0 0 0 1.7-1l2.4 1 2-3.5-2-1.5c.1-.3.1-.7.1-1Z",
  plus: "M12 5v14M5 12h14",
  refresh: "M21 12a9 9 0 1 1-2.64-6.36M21 3v6h-6",
  sun: "M12 4V2m0 20v-2M4 12H2m20 0h-2m-2.9-7.1 1.4-1.4M5.5 18.5l-1.4 1.4m0-14.8 1.4 1.4m12.8 12.8 1.4 1.4M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z",
  moon: "M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z",
  logs: "M5 4h14a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1Zm3 5h8M8 13h8M8 17h5",
  trash: "M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V4h6v3",
  info: "M12 16v-4m0-4h.01M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z",
  globe: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18",
  copy: "M9 9h10v10H9V9ZM5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1",
  external: "M14 3h7v7m0-7L10 14M19 14v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5",
  search: "M21 21l-4.35-4.35M11 19a8 8 0 1 1 0-16 8 8 0 0 1 0 16Z",
  close: "M6 6l12 12M18 6 6 18",
  folder: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z",
  file: "M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6Zm0 0v6h6",
  help: "M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3m.08 4h.01M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z",
  network: "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20ZM2 12h20M12 2a15 15 0 0 1 4 10 15 15 0 0 1-4 10 15 15 0 0 1-4-10 15 15 0 0 1 4-10Z",
  pro: "M12 3l2.6 5.8L21 9.7l-4.6 4.4 1.1 6.3L12 17.4l-5.5 3 1.1-6.3L3 9.7l6.4-.9L12 3Z",
  layers: "M12 3 3 7.5 12 12l9-4.5L12 3ZM3 12l9 4.5 9-4.5M3 16.5 12 21l9-4.5",
  bell: "M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9ZM13.73 21a2 2 0 0 1-3.46 0",
  chart: "M4 19h16M7 16V9M12 16V5M17 16v-4",
  key: "M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4",
  sidebar: "M4 5h16a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1ZM9 5v14",
} as const satisfies Record<string, string>;

export type IconName = keyof typeof ICONS;

export function icon(name: IconName, size = 16): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.7");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", ICONS[name] ?? "");
  svg.appendChild(path);
  return svg;
}

export function brandMark(size = 28): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("viewBox", "0 0 64 64");
  svg.setAttribute("fill", "none");
  svg.setAttribute("aria-hidden", "true");

  const bg = document.createElementNS(ns, "rect");
  bg.setAttribute("width", "64");
  bg.setAttribute("height", "64");
  bg.setAttribute("rx", "14");
  bg.setAttribute("fill", "#0c0f14");
  svg.appendChild(bg);

  for (const d of [
    "M28.5 16H21Q15.5 16 15.5 21.5V42.5Q15.5 48 21 48H23.5",
    "M35.5 16H43Q48.5 16 48.5 21.5V42.5Q48.5 48 43 48H40.5",
  ]) {
    const bracket = document.createElementNS(ns, "path");
    bracket.setAttribute("d", d);
    bracket.setAttribute("stroke", "#edf2f7");
    bracket.setAttribute("stroke-width", "5.5");
    bracket.setAttribute("stroke-linejoin", "round");
    svg.appendChild(bracket);
  }

  const chevron = document.createElementNS(ns, "path");
  chevron.setAttribute("d", "M25 26L31.5 31.5L25 37");
  chevron.setAttribute("stroke", "#82aaff");
  chevron.setAttribute("stroke-width", "4.5");
  chevron.setAttribute("stroke-linejoin", "miter");
  svg.appendChild(chevron);

  const cursor = document.createElementNS(ns, "rect");
  cursor.setAttribute("x", "33");
  cursor.setAttribute("y", "34.5");
  cursor.setAttribute("width", "8.5");
  cursor.setAttribute("height", "3.8");
  cursor.setAttribute("rx", "0.8");
  cursor.setAttribute("fill", "#2f63d6");
  svg.appendChild(cursor);

  return svg;
}

export function sparkline(samples: (number | null)[]): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "sparkline");
  svg.setAttribute("viewBox", "0 0 120 28");
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("aria-hidden", "true");
  const grid = document.createElementNS(ns, "path");
  grid.setAttribute("d", "M0 27H120M0 14H120");
  grid.setAttribute("class", "spark-grid");
  svg.appendChild(grid);
  const step = 120 / Math.max(1, samples.length - 1);
  let d = "";
  let prev = false;
  samples.forEach((v, idx) => {
    if (v === null || !Number.isFinite(v)) {
      prev = false;
      return;
    }
    const x = (step * idx).toFixed(1);
    const y = (26 - Math.max(0, Math.min(100, v)) * 0.24).toFixed(1);
    d += `${prev ? "L" : "M"}${x},${y} `;
    prev = true;
  });
  if (d) {
    const line = document.createElementNS(ns, "path");
    line.setAttribute("d", d.trim());
    line.setAttribute("class", "spark-data");
    svg.appendChild(line);
  }
  return svg;
}

import { activeIntlLocale } from "./i18n";
import type { TimezonePref } from "./types";

let timezonePref: TimezonePref = "local";

export function isProductionTag(tag: string | null | undefined): boolean {
  return (tag ?? "").trim().toLowerCase() === "production";
}

export function setTimezonePref(pref: TimezonePref): void {
  timezonePref = pref === "utc" ? "utc" : "local";
}

export function getTimezonePref(): TimezonePref {
  return timezonePref;
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return "Unknown";
  const d = new Date(iso);
  if (!Number.isFinite(d.valueOf())) return "Unknown";
  const fmt = new Intl.DateTimeFormat(activeIntlLocale(), {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    ...(timezonePref === "utc" ? { timeZone: "UTC" } : {}),
  });
  return timezonePref === "utc" ? `${fmt.format(d)} UTC` : fmt.format(d);
}

export function formatAge(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "Unknown";
  const ms = now - Date.parse(iso);
  if (!Number.isFinite(ms)) return "Unknown";
  const sec = Math.max(0, Math.floor(ms / 1000));
  const loc = activeIntlLocale();
  try {
    const rtf = new Intl.RelativeTimeFormat(loc, { numeric: "auto", style: "narrow" });
    if (sec < 60) return rtf.format(-sec, "second");
    if (sec < 3600) return rtf.format(-Math.floor(sec / 60), "minute");
    if (sec < 86400) return rtf.format(-Math.floor(sec / 3600), "hour");
    return rtf.format(-Math.floor(sec / 86400), "day");
  } catch {
    if (sec < 60) return `${sec}s ago`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
    return `${Math.floor(sec / 86400)}d ago`;
  }
}

export function formatBytes(bytes: number): string {
  const gib = bytes / 1024 ** 3;
  return `${gib.toLocaleString(activeIntlLocale(), { maximumFractionDigits: 2 })} GiB`;
}

export function formatUptime(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return "Unknown";
  const hrs = Math.floor(seconds / 3600);
  if (hrs >= 24) return `${Math.floor(hrs / 24)}d ${hrs % 24}h`;
  return `${hrs}h ${Math.floor((seconds % 3600) / 60)}m`;
}

export function isFresh(iso: string | null | undefined, maxAgeMs: number, now = Date.now()): boolean {
  if (!iso) return false;
  const ts = Date.parse(iso);
  return Number.isFinite(ts) && now - ts <= maxAgeMs;
}

export function statusPill(tone: "ok" | "warn" | "err" | "muted" | "accent", label: string): HTMLElement {
  return el("span", { className: `pill pill-${tone}` }, el("span", { className: "dot", "aria-hidden": "true" }), label);
}

/** Visually hidden row context appended to a repeated button label, so its accessible name names the row. */
export function srContext(context: string): HTMLElement {
  return el("span", { className: "sr-only" }, ` ${context}`);
}

export interface ManagedModalOptions {
  /** Id of the element that describes the dialog, set as `aria-describedby`. */
  describedBy?: string;
  /** Selectors tried in order when the opener left the DOM; `#main` is the last fallback. */
  fallbackFocus?: string[];
  /** Returns false while the dialog must stay open, for example during a running recovery. */
  canDismiss?: () => boolean;
}

function restoreModalFocus(opener: HTMLElement | null, fallbacks: string[]): void {
  if (opener && opener.isConnected) {
    opener.focus();
    return;
  }
  for (const selector of [...fallbacks, "#main"]) {
    const target = document.querySelector<HTMLElement>(selector);
    if (target) {
      target.focus();
      return;
    }
  }
}

/** Opens a native `<dialog>` modal and restores focus to the triggering element (or a fallback) on close or Escape. */
export function showManagedModal(dialog: HTMLDialogElement, opts: ManagedModalOptions = {}): () => void {
  const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const fallbacks = opts.fallbackFocus ?? [];
  const dismissible = () => !opts.canDismiss || opts.canDismiss();
  if (opts.describedBy) dialog.setAttribute("aria-describedby", opts.describedBy);
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    if (dialog.open) dialog.close();
    dialog.remove();
    restoreModalFocus(opener, fallbacks);
  };
  dialog.addEventListener("cancel", (ev) => {
    ev.preventDefault();
    if (dismissible()) close();
  });
  dialog.addEventListener("close", () => {
    if (closed) return;
    // A browser close request that bypassed `cancel` must not end a locked dialog.
    if (!dismissible()) {
      dialog.showModal();
      return;
    }
    closed = true;
    dialog.remove();
    restoreModalFocus(opener, fallbacks);
  });
  document.body.appendChild(dialog);
  dialog.showModal();
  return close;
}
