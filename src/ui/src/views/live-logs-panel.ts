import { copyTextSafe } from "../app-actions";
import { renderDetachButton } from "../detached-pane";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import type { LogStreamInfo } from "../types";
import type { ContextualSlotRenderer } from "../ui-extensions";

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
  renderSlot?: ContextualSlotRenderer;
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

function getVisibleLines(state: LiveLogState): string[] {
  const q = state.filter.trim().toLowerCase();
  return q ? state.lines.filter((l) => l.toLowerCase().includes(q)) : state.lines;
}

function formatLiveLogMeta(state: LiveLogState): string {
  const info = state.active;
  if (!info) return "";
  return `${info.kind === "systemd" ? "journalctl -f" : `${info.runtime ?? "docker"} logs -f`} · ${state.lines.length}/${MAX_UI_LOG_LINES} buffered lines`;
}

function renderLiveLogStatusPill(state: LiveLogState): HTMLElement {
  const isRunning = state.closedReason === null;
  return !isRunning
    ? statusPill("muted", `Stopped (${state.closedReason})`)
    : state.paused
      ? statusPill("warn", `Paused${state.pausedDropped > 0 ? ` (+${state.pausedDropped})` : ""}`)
      : statusPill("ok", t("logs.liveBadge"));
}

/** Updates a mounted live-log panel in place so 75ms log batches never replace inputs or steal focus. */
export function syncMountedLiveLogsDom(root: ParentNode, state: LiveLogState): boolean {
  const info = state.active;
  if (!info) return false;
  const panel = Array.from(root.querySelectorAll<HTMLElement>("[data-live-log-stream]"))
    .find((node) => node.dataset.liveLogStream === info.streamId);
  if (!panel) return false;
  const pre = panel.querySelector<HTMLElement>('[data-live-log-pre="1"]');
  if (!pre) return false;
  if (!state.paused) {
    const visible = getVisibleLines(state);
    pre.textContent = visible.length > 0 ? visible.join("\n") : t("logs.waiting");
    if (state.autoScroll) {
      requestAnimationFrame(() => {
        pre.scrollTop = pre.scrollHeight;
      });
    }
  }
  const meta = panel.querySelector<HTMLElement>('[data-live-log-meta="1"]');
  if (meta) meta.textContent = formatLiveLogMeta(state);
  const pillHost = panel.querySelector<HTMLElement>('[data-live-log-pill="1"]');
  if (pillHost) pillHost.replaceChildren(renderLiveLogStatusPill(state));
  return true;
}

export function renderLiveLogsPanel(state: LiveLogState, cb: LiveLogCallbacks): HTMLElement | null {
  const info = state.active;
  if (!info) return null;

  const pre = el("pre", { className: "log-box", "data-live-log-pre": "1", style: "max-height:360px;" });
  const syncPre = () => {
    const visible = getVisibleLines(state);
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
  const pillHost = el("span", { "data-live-log-pill": "1" }, renderLiveLogStatusPill(state));

  const contextSlot = cb.renderSlot
    ? cb.renderSlot(() => ({
        surface: "workload-logs",
        serverId: info.serverId,
        targetKind: info.kind === "container" ? "container" : "systemd",
        targetName: info.targetId,
        source: info.kind === "systemd" ? "journalctl -f" : `${info.runtime ?? "docker"} logs -f`,
        lines: getVisibleLines(state),
      }))
    : null;

  return el(
    "section",
    { className: "card", "data-live-log-stream": info.streamId },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("div", { className: "row-actions" }, el("h3", null, `${t("logs.titlePrefix")}: ${info.targetId}`), pillHost),
        el("div", { className: "muted", "data-live-log-meta": "1" }, formatLiveLogMeta(state)),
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
        el("button", { type: "button", className: "btn sm", onClick: () => { void copyTextSafe(getVisibleLines(state).join("\n")).then((ok) => { if (ok) copyLbl.textContent = t("common.copied"); }); } }, icon("copy", 13), copyLbl),
        popOutBtn,
        isRunning
          ? el("button", { type: "button", className: "btn danger sm", onClick: () => cb.onStop(info.streamId) }, t("logs.stopStream"))
          : el("button", { type: "button", className: "btn ghost sm", onClick: cb.onDismiss }, t("common.close")),
      ),
    ),
    pre,
    contextSlot,
  );
}
