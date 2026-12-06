/** Chrome rendering and settings/preferences loaders extracted from `main.ts`. */

import { api, errMsg } from "./app-actions";
import * as appOps from "./app-ops";
import { loadAssetsStateOp, loadSchemaBackupsOp } from "./asset-ops";
import { renderSidebar, renderTopbar, type ThemePref, type ViewId } from "./chrome";
import { setTimezonePref } from "./dom";
import { hydrateCustomLocalesFromMap, setLocale } from "./i18n";
import { parseThemePref } from "./layout-prefs";
import { loadRdpStateOp } from "./rdp-ops";
import type { CommandSnippet, LiveServerSnapshot, ServerProfile } from "./types";
import type { UiExtensionHost } from "./ui-extensions";
import type { RouterContext } from "./view-context";
import { openHelpModal } from "./views/help-panel";

export interface ChromeRenderHost {
  ctx: RouterContext;
  sidebar: HTMLElement;
  topbar: HTMLElement;
  snap: LiveServerSnapshot | null;
  runtimeMode: "desktop" | "browser";
  resolvedTheme: "dark" | "light";
  serverNavOpen: boolean;
  paused: boolean;
  ops: appOps.OpsHost;
  extHost?: UiExtensionHost;
  onNavigate: (view: ViewId, serverId?: string) => void;
  onSelectServer: (id: string) => void;
  onToggleServerNav: () => void;
  onOpenPalette: () => void;
  onSetTheme: (theme: ThemePref) => void;
  onTogglePause: () => void;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

export function renderAppChrome(host: ChromeRenderHost): void {
  const { ctx } = host;
  const activeTunnelCount = ctx.serverId
    ? ctx.tunnels.filter((t) => t.serverId === ctx.serverId).length
    : 0;
  const chromeState = {
    view: ctx.view,
    serverId: ctx.serverId,
    fleet: ctx.fleet,
    snap: host.snap,
    serverTags: ctx.serverTags,
    activeTunnelCount,
    hasPlan: ctx.serverId ? ctx.plans.has(ctx.serverId) : false,
    webAccess: ctx.webAccess,
    runtimeMode: host.runtimeMode,
    theme: ctx.theme,
    resolvedTheme: host.resolvedTheme,
    serverNavOpen: host.serverNavOpen,
    paused: host.paused,
    busy: ctx.busy,
    uiExtensions: ctx.uiExtensions,
    extHost: host.extHost,
  };
  const chromeCb = {
    onNavigate: host.onNavigate,
    onSelectServer: host.onSelectServer,
    onToggleServerNav: host.onToggleServerNav,
    onAddServer: () => { void appOps.openAddServerModal(host.ops); },
    onOpenPalette: host.onOpenPalette,
    onOpenHelp: () =>
      openHelpModal(
        ctx.view === "network" ||
          ctx.view === "workloads" ||
          ctx.view === "terminal" ||
          ctx.view === "files" ||
          ctx.view === "access" ||
          ctx.view === "settings"
          ? ctx.view
          : "fleet",
      ),
    onToggleTheme: () => host.onSetTheme(host.resolvedTheme === "light" ? "dark" : "light"),
    onTogglePause: host.onTogglePause,
    onRefresh: (id: string) => {
      void api
        .refreshServer(id)
        .then(() => host.onFlash("ok", "Refresh queued."))
        .catch((err) => host.onFlash("err", errMsg(err), err));
    },
    onConnect: (p: ServerProfile) => { void appOps.connectServerOp(host.ops, p); },
    onDisconnect: (p: ServerProfile) => { void appOps.disconnectServerOp(host.ops, p); },
  };
  renderSidebar(host.sidebar, chromeState, chromeCb);
  renderTopbar(host.topbar, chromeState, chromeCb);
}

export async function loadAppSettings(ctx: RouterContext): Promise<void> {
  const [web, ret, ed, ui, upd, ids, kex] = await Promise.allSettled([
    api.getWebAccess(),
    api.getRetention(),
    api.getEditionInfo(),
    api.getUiPrefs(),
    api.getUpdateSettings(),
    api.listIdentityProfiles(),
    api.getSshClientKexInfo(),
    loadSchemaBackupsOp(ctx),
  ]);
  if (web.status === "fulfilled") ctx.webAccess = web.value;
  if (ret.status === "fulfilled") ctx.retention = ret.value;
  if (ed.status === "fulfilled") ctx.edition = ed.value;
  if (ui.status === "fulfilled") {
    ctx.timezone = ui.value.timezone;
    setTimezonePref(ui.value.timezone);
    if (ui.value.customLocales) hydrateCustomLocalesFromMap(ui.value.customLocales);
    if (ui.value.locale) ctx.locale = setLocale(ui.value.locale);
    const hydratedTheme = ui.value.themeExplicit === false ? null : parseThemePref(ui.value.theme);
    if (hydratedTheme) ctx.theme = hydratedTheme;
    if (typeof ui.value.terminalFontSize === "number") ctx.terminalFontSize = ui.value.terminalFontSize;
    if (typeof ui.value.preferProgramFilesOpenSsh === "boolean") {
      ctx.preferProgramFilesOpenSsh = ui.value.preferProgramFilesOpenSsh;
    }
  }
  if (upd.status === "fulfilled") ctx.updateSettings = upd.value;
  if (ids.status === "fulfilled" && Array.isArray(ids.value)) ctx.identities = ids.value;
  if (kex.status === "fulfilled" && kex.value && typeof kex.value.clientPath === "string") {
    ctx.clientKex = kex.value;
  }
}

export async function loadAppWorkspacePrefs(
  ctx: RouterContext,
  onSnippets: (snippets: CommandSnippet[]) => void,
): Promise<void> {
  const [snips, thresh, tags, tuns, ids, authModes, transferProtos] = await Promise.allSettled([
    api.listSnippets(),
    api.getThresholds(),
    api.listTags(),
    api.listTunnels(),
    api.listIdentityProfiles(),
    api.getServerAuthModes(),
    api.getServerTransferProtocols(),
    loadRdpStateOp(ctx),
    loadAssetsStateOp(ctx),
  ]);
  if (snips.status === "fulfilled") onSnippets(snips.value);
  if (thresh.status === "fulfilled") ctx.thresholds = thresh.value;
  if (tags.status === "fulfilled") ctx.serverTags = tags.value;
  if (tuns.status === "fulfilled") ctx.tunnels = tuns.value;
  if (ids.status === "fulfilled" && Array.isArray(ids.value)) ctx.identities = ids.value;
  if (authModes.status === "fulfilled" && authModes.value && typeof authModes.value === "object") {
    ctx.serverAuthModes = authModes.value;
  }
  if (transferProtos.status === "fulfilled" && transferProtos.value && typeof transferProtos.value === "object") {
    ctx.serverTransferProtocols = transferProtos.value;
  }
}

export function shouldSkipBackgroundRender(ctx: RouterContext, contentSlot: HTMLElement): boolean {
  if (ctx.view === "settings" || ctx.view === "pro" || ctx.view === "files" || ctx.view === "network") return true;
  if (ctx.view === "workloads" && ctx.workloadsState.subtab === "containers") return true;
  if (ctx.view === "access" && ctx.accessDraft) return true;
  const active = document.activeElement;
  const editingForm =
    active instanceof HTMLElement &&
    contentSlot.contains(active) &&
    (active.tagName === "INPUT" || active.tagName === "SELECT" || active.tagName === "TEXTAREA");
  const hasDirtyField = contentSlot.querySelector('[data-dirty="true"]') !== null;
  const hasOpenDialog = document.querySelector("dialog[open]") !== null;
  const hasOpenContextPanel = contentSlot.querySelector('[data-context-panel="1"]:not([hidden])') !== null;
  const hasActiveSlots =
    contentSlot.querySelector('[data-slot-group="1"][aria-busy="true"]') !== null ||
    (ctx.view === "access" && contentSlot.querySelector('[data-slot-group="1"]') !== null);
  return editingForm || hasDirtyField || hasOpenDialog || hasOpenContextPanel || hasActiveSlots;
}
