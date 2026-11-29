import { copyTextSafe } from "../app-actions";
import { renderDetachButton } from "../detached-pane";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import type { LogStreamInfo } from "../types";

export const MAX_UI_LOG_LINES = 2000;

export interface LiveLogState {
  active: LogStreamInfo | null;
  lines: string[];
  paused: boolean;
  pausedDropped: number;
  autoScroll: boolean;
  filter: string;
  closedReason: string | null;
}

export interface LiveLogCallbacks {
  onStop: (streamId: string) => void;
  onTogglePause: () => void;
  onToggleAutoScroll: (next: boolean) => void;
  onFilterChange: (q: string) => void;
  onClear: () => void;
  onDismiss: () => void;
  onDetach?: (info: LogStreamInfo) => void;
}

export function createInitialLiveLogState(): LiveLogState {
  return {
    active: null,
    lines: [],
    paused: false,
    pausedDropped: 0,
    autoScroll: true,
    filter: "",
    closedReason: null,
  };
}

export function appendLogLines(state: LiveLogState, streamId: string, incoming: string[]): boolean {
  if (!state.active || state.active.streamId !== streamId || incoming.length === 0) return false;
  if (state.paused) {
    state.pausedDropped += incoming.length;
    return true;
  }
  const combined = state.lines.length + incoming.length > MAX_UI_LOG_LINES
    ? [...state.lines, ...incoming].slice(-MAX_UI_LOG_LINES)
    : [...state.lines, ...incoming];
  state.lines = combined;
  return true;
}

export function markLogStreamClosed(state: LiveLogState, streamId: string, reason: string): boolean {
  if (!state.active || state.active.streamId !== streamId) return false;
  state.closedReason = reason || "ended";
  return true;
}

export function renderLiveLogsPanel(state: LiveLogState, cb: LiveLogCallbacks): HTMLElement | null {
  const info = state.active;
  if (!info) return null;

  const getVisible = () => {
    const q = state.filter.trim().toLowerCase();
    return q ? state.lines.filter((l) => l.toLowerCase().includes(q)) : state.lines;
  };

  const pre = el("pre", { className: "log-box", style: "max-height:360px;" });
  const syncPre = () => {
    const visible = getVisible();
    pre.textContent = visible.length > 0 ? visible.join("\n") : t("logs.waiting");
    if (state.autoScroll && !state.paused) {
      requestAnimationFrame(() => {
        pre.scrollTop = pre.scrollHeight;
      });
    }
  };
  syncPre();

  const filterIn = el("input", {
    type: "search",
    className: "input input-search",
    placeholder: t("logs.filterPlaceholder"),
    "aria-label": "Filter live log stream",
    value: state.filter,
    onInput: () => {
      state.filter = filterIn.value;
      cb.onFilterChange(filterIn.value);
      syncPre();
    },
  });

  const copyLbl = el("span", null, t("common.copy"));
  const popOutBtn = cb.onDetach
    ? renderDetachButton(`Pop out Live Logs for ${info.targetId}`, () => cb.onDetach!(info))
    : null;

  const isRunning = state.closedReason === null;
  const pill = !isRunning
    ? statusPill("muted", `Stopped (${state.closedReason})`)
    : state.paused
      ? statusPill("warn", `Paused${state.pausedDropped > 0 ? ` (+${state.pausedDropped})` : ""}`)
      : statusPill("ok", t("logs.liveBadge"));

  return el(
    "section",
    { className: "card", "data-live-log-stream": info.streamId },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("div", { className: "row-actions" }, el("h3", null, `${t("logs.titlePrefix")}: ${info.targetId}`), pill),
        el("div", { className: "muted" }, `${info.kind === "systemd" ? "journalctl -f" : `${info.runtime ?? "docker"} logs -f`} · ${state.lines.length}/${MAX_UI_LOG_LINES} buffered lines`),
      ),
      el(
        "div",
        { className: "live-log-bar" },
        filterIn,
        el(
          "label",
          { className: "check-item", style: "padding:4px 8px;" },
          el("input", {
            type: "checkbox",
            checked: state.autoScroll,
            onChange: (ev: Event) => cb.onToggleAutoScroll((ev.currentTarget as HTMLInputElement).checked),
          }),
          t("logs.autoScroll"),
        ),
        isRunning
          ? el("button", { type: "button", className: "btn sm", "aria-pressed": state.paused ? "true" : "false", onClick: cb.onTogglePause }, state.paused ? t("logs.resume") : t("logs.pause"))
          : null,
        el("button", { type: "button", className: "btn sm", onClick: cb.onClear }, t("logs.clear")),
        el("button", { type: "button", className: "btn sm", onClick: () => { void copyTextSafe(getVisible().join("\n")).then((ok) => { if (ok) copyLbl.textContent = t("common.copied"); }); } }, icon("copy", 13), copyLbl),
        popOutBtn,
        isRunning
          ? el("button", { type: "button", className: "btn danger sm", onClick: () => cb.onStop(info.streamId) }, t("logs.stopStream"))
          : el("button", { type: "button", className: "btn ghost sm", onClick: cb.onDismiss }, t("common.close")),
      ),
    ),
    pre,
  );
}
