import { api, errMsg } from "./app-actions";
import { el, icon } from "./dom";
import { t } from "./i18n";
import { isDesktopRuntime } from "./ipc";
import type { RouterContext } from "./view-context";
import { createInitialLiveLogState } from "./views/live-logs-panel";

export type DetachedPaneKind = "terminal" | "files" | "logs" | "network";

export interface DetachedPaneInfo {
  label: string;
  pane: DetachedPaneKind;
  serverId: string;
  title: string;
  targetKind?: string;
  targetId?: string;
  runtime?: string;
}

export interface DetachedWindowParams {
  label: string;
  pane: DetachedPaneKind;
  serverId: string;
  targetKind?: string;
  targetId?: string;
  runtime?: string;
}

export function canDetachWindows(): boolean {
  return isDesktopRuntime();
}

export function isDetachedWindowUrl(): boolean {
  if (typeof window === "undefined") return false;
  return new URLSearchParams(window.location.search).get("detached") === "1";
}

const SAFE_ID_RE = /^[A-Za-z0-9._:@/-]{1,160}$/;
const SAFE_LABEL_RE = /^pane-[a-z0-9-]{1,59}$/;

function cleanQueryToken(raw: string | null, pattern = SAFE_ID_RE): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  return pattern.test(trimmed) ? trimmed : undefined;
}

export function parseDetachedParams(): DetachedWindowParams | null {
  const qs = new URLSearchParams(window.location.search);
  if (qs.get("detached") !== "1") return null;
  const rawPane = qs.get("pane");
  const serverId = cleanQueryToken(qs.get("serverId"));
  if (!serverId || (rawPane !== "terminal" && rawPane !== "files" && rawPane !== "logs" && rawPane !== "network")) {
    return null;
  }
  const label = cleanQueryToken(qs.get("label"), SAFE_LABEL_RE) ?? `pane-${rawPane}-${serverId.slice(0, 8).toLowerCase()}`;
  const rawKind = qs.get("targetKind");
  const targetKind = rawKind === "systemd" || rawKind === "container" ? rawKind : undefined;
  const rawRuntime = qs.get("runtime");
  const runtime = rawRuntime === "docker" || rawRuntime === "podman" ? rawRuntime : undefined;
  return {
    label,
    pane: rawPane,
    serverId,
    targetKind,
    targetId: cleanQueryToken(qs.get("targetId")),
    runtime,
  };
}

export function findDetachedPane(
  panes: DetachedPaneInfo[],
  pane: DetachedPaneKind,
  serverId: string | null,
  targetId?: string,
): DetachedPaneInfo | undefined {
  if (!isDesktopRuntime() || !serverId || !Array.isArray(panes)) return undefined;
  return panes.find(
    (p) => p.pane === pane && p.serverId === serverId && (!targetId || p.targetId === targetId),
  );
}

export function renderDetachButton(ariaLabel: string, onDetach: () => void): HTMLButtonElement | null {
  if (!canDetachWindows()) return null;
  return el(
    "button",
    {
      type: "button",
      className: "btn sm",
      title: t("pane.popOut"),
      "aria-label": ariaLabel,
      onClick: onDetach,
    },
    icon("external", 14),
    t("pane.popOut"),
  );
}

export function renderDetachedPlaceholder(
  info: DetachedPaneInfo,
  onFocus: () => void,
  onDock: () => void,
): HTMLElement {
  return el(
    "div",
    { className: "main-inner" },
    el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "empty-state", style: "padding:44px 20px;" },
        icon("external", 24),
        el("strong", null, `${info.title} is open in a detached window`),
        el("p", null, "Closing or docking the detached window brings this tool back here without dropping your SSH connection."),
        el(
          "div",
          { className: "row-actions", style: "margin-top:6px;" },
          el("button", { type: "button", className: "btn primary", onClick: onFocus }, t("pane.focusWindow")),
          el("button", { type: "button", className: "btn", onClick: onDock }, t("pane.dockBack")),
        ),
      ),
    ),
  );
}

export interface DetachHost {
  ctx: RouterContext;
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  renderBody: () => void;
  hydrateTerminals: () => Promise<void>;
}

export async function loadDetachedPanesOp(ctx: RouterContext): Promise<void> {
  if (!isDesktopRuntime()) {
    ctx.detachedPanes = [];
    return;
  }
  try {
    const list = await api.listDetachedPanes();
    ctx.detachedPanes = Array.isArray(list) ? list : [];
  } catch { ctx.detachedPanes = []; }
}

export async function rehydrateLiveLogOp(ctx: RouterContext, targetId?: string): Promise<void> {
  if (!ctx.serverId) return;
  try {
    const streams = await api.listLogStreams();
    const match = Array.isArray(streams)
      ? streams.find((s) => s.serverId === ctx.serverId && (!targetId || s.targetId === targetId))
      : undefined;
    if (match && ctx.liveLogState.active?.streamId !== match.streamId) {
      ctx.liveLogState.active = match;
      ctx.liveLogState.closedReason = null;
    }
  } catch { /* ignore */ }
}

export async function stopOrphanedLogStreams(serverId: string, targetId?: string): Promise<void> {
  try {
    const streams = await api.listLogStreams();
    if (!Array.isArray(streams)) return;
    const matches = streams.filter(
      (s) => s.serverId === serverId && (!targetId || s.targetId === targetId),
    );
    await Promise.allSettled(matches.map((s) => api.stopLogStream(s.streamId)));
  } catch { /* ignore */ }
}

export async function detachPaneOp(
  host: DetachHost,
  pane: DetachedPaneKind,
  serverId: string,
  extra?: { targetKind?: string; targetId?: string; runtime?: string },
): Promise<void> {
  try {
    const info = await api.detachToolPane(pane, serverId, extra);
    if (!host.ctx.detachedPanes.some((p) => p.label === info.label)) {
      host.ctx.detachedPanes = [...host.ctx.detachedPanes, info];
    }
    if (pane === "logs") {
      const active = host.ctx.liveLogState.active;
      if (active && active.serverId === serverId && (!extra?.targetId || active.targetId === extra.targetId)) {
        host.ctx.liveLogState = createInitialLiveLogState();
      }
    }
    host.renderBody();
  } catch (err) { host.flash("err", errMsg(err), err); }
}

export async function focusDetachedPaneOp(host: DetachHost, label: string): Promise<void> {
  try { await api.focusDetachedPane(label); }
  catch (err) {
    host.flash("err", errMsg(err), err);
    await loadDetachedPanesOp(host.ctx);
    host.renderBody();
  }
}

export async function dockDetachedPaneOp(host: DetachHost, label: string): Promise<void> {
  try {
    const docked = host.ctx.detachedPanes.find((p) => p.label === label);
    await api.dockToolPane(label);
    host.ctx.detachedPanes = host.ctx.detachedPanes.filter((p) => p.label !== label);
    if (docked?.pane === "terminal" || label.startsWith("pane-terminal-")) {
      await host.hydrateTerminals();
    }
    if (docked?.pane === "logs" || label.startsWith("pane-logs-")) {
      if (!docked || docked.serverId === host.ctx.serverId) {
        await rehydrateLiveLogOp(host.ctx, docked?.targetId);
      } else {
        await stopOrphanedLogStreams(docked.serverId, docked.targetId);
      }
    }
    host.renderBody();
  } catch (err) { host.flash("err", errMsg(err), err); }
}
