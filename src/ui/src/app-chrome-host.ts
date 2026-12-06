/** Chrome rendering and settings/preferences loaders extracted from `main.ts`. */

import { api, errMsg } from "./app-actions";
import * as appOps from "./app-ops";
import { loadAssetsStateOp, loadSchemaBackupsOp } from "./asset-ops";
import { renderSidebar, renderTopbar, type ThemePref, type ViewId } from "./chrome";
import { commanderApi } from "./commander-api";
import type { TransferProtocolChoice } from "./commander-types";
import { setTimezonePref } from "./dom";
import { hydrateCustomLocalesFromMap, setLocale } from "./i18n";
import { applyLayoutWidth, applySidebarMode, parseThemePref, saveStoredCommanderClassicTab } from "./layout-prefs";
import { loadRdpStateOp } from "./rdp-ops";
import type { CommandSnippet, LiveServerSnapshot, ServerProfile, TransferTemplate } from "./types";
import type { UiExtensionHost } from "./ui-extensions";
import type { RouterContext } from "./view-context";
import { openHelpModal } from "./views/help-panel";
import { hydrateTransfersList, mountTransferDock } from "./views/transfer-dock";

export interface ChromeRenderHost {
  ctx: RouterContext;
  sidebar: HTMLElement;
  topbar: HTMLElement;
  dockSlot?: HTMLElement;
  snap: LiveServerSnapshot | null;
  runtimeMode: "desktop" | "browser";
  resolvedTheme: "dark" | "light";
  sidebarNarrow?: boolean;
  sidebarDrawerOpen?: boolean;
  sidebarRailVisual?: boolean;
  serverNavOpen: boolean;
  paused: boolean;
  ops: appOps.OpsHost;
  extHost?: UiExtensionHost;
  onNavigate: (view: ViewId, serverId?: string) => void;
  onSelectServer: (id: string) => void;
  onToggleServerNav: () => void;
  onToggleSidebar?: () => void;
  onAddServer?: () => void;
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
    sidebarMode: ctx.sidebarMode,
    sidebarNarrow: host.sidebarNarrow,
    sidebarDrawerOpen: host.sidebarDrawerOpen,
    sidebarRailVisual: host.sidebarRailVisual,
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
    onToggleSidebar: host.onToggleSidebar,
    onAddServer: () => {
      if (host.onAddServer) host.onAddServer();
      else void appOps.openAddServerModal(host.ops);
    },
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
  if (host.dockSlot) {
    renderAppTransferDock(host.dockSlot, ctx, host.onFlash);
  }
}

export function renderAppTransferDock(
  dockSlot: HTMLElement,
  ctx: RouterContext,
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void,
): void {
  mountTransferDock(dockSlot, ctx, {
    onChanged: () => renderAppTransferDock(dockSlot, ctx, onFlash),
    onFlash,
  });
}

export function buildTerminalTransferHooks(
  ctx: RouterContext,
  onOpenInCommander: (serverId: string, remoteDir: string) => void,
) {
  const findSnap = (sid: string) =>
    ctx.detail?.snapshot.profile.id === sid ? ctx.detail.snapshot : ctx.fleet.find((s) => s.profile.id === sid);
  return {
    canUpload: (sid: string) => {
      const snap = findSnap(sid);
      return Boolean(snap && snap.connection.state === "connected" && snap.profile.access.interactiveShell);
    },
    hasShellPermission: (sid: string) => Boolean(findSnap(sid)?.profile.access.interactiveShell),
    getDefaultRemoteDir: (sid: string) => findSnap(sid)?.profile.sshOptions?.defaultRemoteDir,
    getServerProtocol: (sid: string): TransferProtocolChoice | undefined =>
      ctx.serverTransferProtocols[sid] as TransferProtocolChoice | undefined,
    onOpenInCommander,
  };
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
    if (typeof ui.value.commanderClassicTab === "boolean") {
      ctx.commanderClassicTab = ui.value.commanderClassicTab;
      saveStoredCommanderClassicTab(ui.value.commanderClassicTab);
    }
    if (ui.value.layoutWidth === "comfortable" || ui.value.layoutWidth === "wide" || ui.value.layoutWidth === "full") {
      ctx.layoutWidth = ui.value.layoutWidth;
      applyLayoutWidth(ui.value.layoutWidth);
    }
    if (ui.value.sidebarMode === "pinned" || ui.value.sidebarMode === "collapsed") {
      ctx.sidebarMode = ui.value.sidebarMode;
      applySidebarMode(ui.value.sidebarMode);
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
  onSnippets: (snippets: CommandSnippet[], templates?: TransferTemplate[]) => void,
): Promise<void> {
  const [snips, tpls, thresh, tags, tuns, ids, authModes, transferProtos, transfers, trSettings] = await Promise.allSettled([
    api.listSnippets(),
    api.listTransferTemplates(),
    api.getThresholds(),
    api.listTags(),
    api.listTunnels(),
    api.listIdentityProfiles(),
    api.getServerAuthModes(),
    api.getServerTransferProtocols(),
    commanderApi.listTransfers(),
    commanderApi.getTransferSettings(),
    loadRdpStateOp(ctx),
    loadAssetsStateOp(ctx),
  ]);
  const loadedSnips = snips.status === "fulfilled" ? snips.value : null;
  const loadedTpls = tpls.status === "fulfilled" && Array.isArray(tpls.value) ? tpls.value : undefined;
  if (loadedSnips || loadedTpls) onSnippets(loadedSnips ?? [], loadedTpls);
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
  if (transfers.status === "fulfilled" && Array.isArray(transfers.value)) {
    hydrateTransfersList(ctx, transfers.value);
  }
  if (trSettings.status === "fulfilled" && trSettings.value && typeof trSettings.value === "object") {
    ctx.commanderState.transferSettings = trSettings.value;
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
