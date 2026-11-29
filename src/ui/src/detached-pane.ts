import { api, errMsg } from "./app-actions";
import { el, icon } from "./dom";
import { t } from "./i18n";
import { isDesktopRuntime } from "./ipc";
import type { RouterContext } from "./view-context";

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

export function parseDetachedParams(): DetachedWindowParams | null {
  const qs = new URLSearchParams(window.location.search);
  if (qs.get("detached") !== "1") return null;
  const rawPane = qs.get("pane");
  const serverId = qs.get("serverId") ?? "";
  const label = qs.get("label") ?? "";
  if (!serverId || (rawPane !== "terminal" && rawPane !== "files" && rawPane !== "logs" && rawPane !== "network")) {
    return null;
  }
  return {
    label: label || `pane-${rawPane}-${serverId.slice(0, 8)}`,
    pane: rawPane,
    serverId,
    targetKind: qs.get("targetKind") || undefined,
    targetId: qs.get("targetId") || undefined,
    runtime: qs.get("runtime") || undefined,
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

export async function rehydrateLiveLogOp(ctx: RouterContext): Promise<void> {
  if (!ctx.serverId) return;
  try {
    const streams = await api.listLogStreams();
    const match = Array.isArray(streams)
      ? streams.find((s) => s.serverId === ctx.serverId)
      : undefined;
    if (match && ctx.liveLogState.active?.streamId !== match.streamId) {
      ctx.liveLogState.active = match;
      ctx.liveLogState.closedReason = null;
    }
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
    await api.dockToolPane(label);
    host.ctx.detachedPanes = host.ctx.detachedPanes.filter((p) => p.label !== label);
    if (label.startsWith("pane-terminal-")) await host.hydrateTerminals();
    if (label.startsWith("pane-logs-")) await rehydrateLiveLogOp(host.ctx);
    host.renderBody();
  } catch (err) { host.flash("err", errMsg(err), err); }
}
