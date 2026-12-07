import { api, buildPaletteItems, errMsg } from "./app-actions";
import { loadAssetsStateOp } from "./asset-ops";
import { commanderApi } from "./commander-api";
import { handleTransferProgress, isActiveTransferStatus } from "./commander-ops";
import type { TransferInfo } from "./commander-types";
import { rehydrateLiveLogOp, stopOrphanedLogStreams, type DetachedPaneInfo } from "./detached-pane";
import { openCommandPalette } from "./palette";
import { launchRdpProfileOp, loadRdpStateOp } from "./rdp-ops";
import { detectLocalOnlyTransferCommand } from "./template-quoting";
import type { ProStatus, WebAccessStatus } from "./types";
import type { UiExtensionHost } from "./ui-extensions";
import { loadProExtras, type RouterContext } from "./view-router";
import type { ThemePref, ViewId } from "./chrome";
import { appendLogLines, markLogStreamClosed, syncMountedLiveLogsDom } from "./views/live-logs-panel";
import type { TerminalController } from "./views/terminal";
import { hydrateTransfersList, openTransfersCloseConfirmModal } from "./views/transfer-dock";

export interface EventBridge {
  ctx: RouterContext;
  terminalCtrl: TerminalController;
  isPaused: () => boolean;
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  renderBody: (fromBackground?: boolean) => void;
  navigate: (view: ViewId, serverId?: string) => void;
  openAddModal: () => void;
  setTheme: (theme: ThemePref) => void;
  isGlobalView?: (view: ViewId) => boolean;
  loadFleet: (fromBackground?: boolean, refreshDiscovery?: boolean, skipRender?: boolean) => Promise<void>;
  loadDetail: (id: string, fromBackground?: boolean) => Promise<void>;
  loadTunnels: () => Promise<void>;
  loadSettings: () => Promise<void>;
  reloadSnippets?: () => Promise<void>;
  hydrateTerminals?: () => Promise<void>;
  renderTransferDock?: () => void;
  extHost?: () => UiExtensionHost;
}

export function handleBackendEvent(bridge: EventBridge, event: string, payload: unknown): void {
  if (event === "web-auth-expired") {
    bridge.flash(
      "err",
      "Web access token expired or was rotated. Re-open the fresh link from SSHBay Desktop > Settings > Web access.",
    );
    return;
  }
  if (event === "terminal-output" && payload && typeof payload === "object") {
    const p = payload as { sessionId?: string; data?: string; seq?: number };
    if (p.sessionId && p.data) bridge.terminalCtrl.writeBase64(p.sessionId, p.data, p.seq);
    return;
  }
  if (event === "terminal-closed" && payload && typeof payload === "object") {
    const p = payload as { sessionId?: string; exitCode?: number | null; cleanExit?: boolean; userClosed?: boolean };
    if (p.sessionId) bridge.terminalCtrl.handleSessionClosed(p.sessionId, p);
    return;
  }
  if (event === "web-access-changed" && payload) {
    bridge.ctx.webAccess = payload as WebAccessStatus;
    if (bridge.ctx.view === "settings") bridge.renderBody();
    return;
  }
  if (event === "tunnels-changed") {
    void bridge.loadTunnels();
    return;
  }
  if (event === "assets-changed") {
    void loadAssetsStateOp(bridge.ctx).then(() => {
      if (bridge.ctx.view === "fleet") bridge.renderBody(true);
    });
    return;
  }
  if (event === "rdp-sessions-changed" || event === "rdp-profiles-changed") {
    void Promise.all([loadRdpStateOp(bridge.ctx), loadAssetsStateOp(bridge.ctx)]).then(() => {
      if (bridge.ctx.view === "fleet" || bridge.ctx.view === "network") bridge.renderBody(true);
    });
    return;
  }
  if (event === "identities-changed") {
    void api.listIdentityProfiles().then((list) => {
      bridge.ctx.identities = Array.isArray(list) ? list : [];
      if (bridge.ctx.view === "settings") bridge.renderBody();
    }).catch(() => {});
    return;
  }
  if (event === "snippets-changed") {
    if (bridge.reloadSnippets) void bridge.reloadSnippets();
    return;
  }
  if (event === "transfer-progress" && payload && typeof payload === "object") {
    const tr = payload as TransferInfo;
    handleTransferProgress(bridge.ctx.commanderState, tr);
    bridge.renderTransferDock?.();
    if (bridge.ctx.view === "files" && !isActiveTransferStatus(tr.status)) bridge.renderBody(true);
    return;
  }
  if (event === "transfers-close-requested") {
    if (bridge.ctx.runtimeMode !== "desktop") return;
    const rawCount =
      payload && typeof payload === "object" && typeof (payload as { activeCount?: unknown }).activeCount === "number"
        ? (payload as { activeCount: number }).activeCount
        : Object.values(bridge.ctx.commanderState.transfers).filter((tr) => isActiveTransferStatus(tr.status)).length;
    openTransfersCloseConfirmModal(Math.max(1, rawCount));
    return;
  }
  if (event === "detached-panes-changed" && Array.isArray(payload)) {
    const prevPanes = bridge.ctx.detachedPanes;
    const nextPanes = payload as DetachedPaneInfo[];
    bridge.ctx.detachedPanes = nextPanes;
    const removedTerms = prevPanes.filter(
      (p) => p.pane === "terminal" && !nextPanes.some((n) => n.label === p.label),
    );
    const removedLogs = prevPanes.filter(
      (p) => p.pane === "logs" && !nextPanes.some((n) => n.label === p.label),
    );
    if (removedTerms.length > 0 && bridge.hydrateTerminals) void bridge.hydrateTerminals();
    for (const pane of removedLogs) {
      if (pane.serverId === bridge.ctx.serverId) {
        void rehydrateLiveLogOp(bridge.ctx, pane.targetId).then(() => bridge.renderBody());
      } else {
        void stopOrphanedLogStreams(pane.serverId, pane.targetId);
      }
    }
    bridge.renderBody();
    return;
  }
  if (event === "log-stream-data" && payload && typeof payload === "object") {
    const p = payload as { streamId?: string; lines?: string[] };
    if (p.streamId && Array.isArray(p.lines) && appendLogLines(bridge.ctx.liveLogState, p.streamId, p.lines)) {
      if (bridge.ctx.view === "workloads" && !syncMountedLiveLogsDom(document, bridge.ctx.liveLogState)) {
        bridge.renderBody();
      }
    }
    return;
  }
  if (event === "log-stream-closed" && payload && typeof payload === "object") {
    const p = payload as { streamId?: string; reason?: string };
    if (p.streamId && markLogStreamClosed(bridge.ctx.liveLogState, p.streamId, p.reason ?? "ended")) {
      if (bridge.ctx.view === "workloads") bridge.renderBody();
    }
    return;
  }
  if (event === "pro-status-changed" && payload) {
    bridge.ctx.proStatus = payload as ProStatus;
    if (bridge.extHost) {
      bridge.ctx.uiExtensions.notifyEvent(bridge.extHost(), event, payload);
    }
    void Promise.all([bridge.loadSettings(), loadProExtras(bridge.ctx, () => bridge.renderBody())]).then(() =>
      bridge.renderBody(),
    );
    return;
  }
  if (event === "automation-state-changed") {
    window.dispatchEvent(new CustomEvent("sshbay:automation-refresh", { detail: { event, payload } }));
    if (bridge.extHost) {
      bridge.ctx.uiExtensions.notifyEvent(bridge.extHost(), event, payload);
    }
    return;
  }
  if (event === "power-locked") {
    bridge.terminalCtrl.resetBroadcast();
    bridge.ctx.rdpSessions = [];
    bridge.flash("warn", "Active SSH and RDP sessions were closed because Windows locked or suspended.");
    window.dispatchEvent(new CustomEvent("sshbay:automation-refresh", { detail: { event, payload } }));
    if (bridge.extHost) {
      bridge.ctx.uiExtensions.notifyEvent(bridge.extHost(), event, payload);
    }
    void bridge.loadFleet(false, false);
    void bridge.loadTunnels();
    void loadRdpStateOp(bridge.ctx);
    void commanderApi
      .listTransfers()
      .then((list) => {
        if (Array.isArray(list)) {
          hydrateTransfersList(bridge.ctx, list);
          bridge.renderTransferDock?.();
        }
      })
      .catch(() => {});
    return;
  }
  if (bridge.extHost) {
    bridge.ctx.uiExtensions.notifyEvent(bridge.extHost(), event, payload);
  }
  if (bridge.isPaused()) return;
  if (event === "fleet-changed" || event === "snapshot-changed" || event === "operation-changed") {
    const payloadServerId =
      payload && typeof payload === "object" && typeof (payload as { serverId?: unknown }).serverId === "string"
        ? (payload as { serverId: string }).serverId
        : null;
    const refreshDiscovery = event === "fleet-changed";
    const isGlobal = bridge.isGlobalView ? bridge.isGlobalView(bridge.ctx.view) : false;
    const needsDetail = Boolean(
      bridge.ctx.serverId && !isGlobal && (!payloadServerId || payloadServerId === bridge.ctx.serverId),
    );
    void bridge.loadFleet(true, refreshDiscovery, needsDetail).then(() => {
      if (event === "fleet-changed") {
        void Promise.allSettled([
          api.getServerAuthModes(),
          api.getServerTransferProtocols(),
          loadAssetsStateOp(bridge.ctx),
        ]).then(([modes, protos]) => {
          if (modes.status === "fulfilled" && modes.value && typeof modes.value === "object") {
            bridge.ctx.serverAuthModes = modes.value;
          }
          if (protos.status === "fulfilled" && protos.value && typeof protos.value === "object") {
            bridge.ctx.serverTransferProtocols = protos.value;
          }
          if (bridge.ctx.view === "fleet") bridge.renderBody(true);
        });
      }
      if (needsDetail && bridge.ctx.serverId) void bridge.loadDetail(bridge.ctx.serverId, true);
    });
  }
}

export function openPaletteFromBridge(bridge: EventBridge, resolvedTheme: "dark" | "light"): void {
  const snap =
    (bridge.ctx.serverId
      ? bridge.ctx.detail?.snapshot ?? bridge.ctx.fleet.find((s) => s.profile.id === bridge.ctx.serverId) ?? null
      : null);
  const snippetItems =
    bridge.ctx.view === "terminal" && bridge.terminalCtrl.hasActiveSession()
      ? bridge.terminalCtrl
          .getSnippets()
          .filter((s) => !detectLocalOnlyTransferCommand(s.command, bridge.terminalCtrl.getActiveGuardTargets()))
          .map((s) => ({
            id: `snip-${s.id}`,
            label: `Insert snippet: ${s.title}`,
            hint: s.category,
            run: () => bridge.terminalCtrl.insertSnippet(s.command),
          }))
      : [];
  openCommandPalette([
    ...buildPaletteItems(
      bridge.ctx.fleet,
      snap,
      bridge.ctx.serverTags,
      {
        navigate: (v, id) => bridge.navigate(v, id),
        addServer: () => bridge.openAddModal(),
        toggleTheme: () => bridge.setTheme(resolvedTheme === "light" ? "dark" : "light"),
        launchRdp: (profileId) => {
          void launchRdpProfileOp(
            {
              ctx: bridge.ctx,
              flash: bridge.flash,
              renderBody: () => bridge.renderBody(),
              loadTunnels: bridge.loadTunnels,
              loadFleet: () => bridge.loadFleet(),
              loadDetail: (id) => bridge.loadDetail(id),
            },
            profileId,
          );
        },
      },
      bridge.ctx.rdpProfiles,
    ),
    ...snippetItems,
    ...(bridge.extHost ? bridge.ctx.uiExtensions.paletteItems(bridge.extHost()) : []),
  ]);
}

export async function runLocalProbeOp(
  ctx: RouterContext,
  serverId: string,
  url: string,
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void,
  renderBody: () => void,
): Promise<void> {
  ctx.localProbeBusy = true;
  ctx.localProbeUrl = url;
  renderBody();
  try {
    const res = await api.runLocalProbe(serverId, url);
    if (ctx.serverId !== serverId) return;
    ctx.localProbeResult = res;
    flash(res.ok ? "ok" : "warn", `${url} -> ${res.status ?? "unreachable"} (${res.latencyMs} ms)`);
  } catch (err) {
    if (ctx.serverId !== serverId) return;
    flash("err", errMsg(err), err);
  } finally {
    if (ctx.serverId === serverId) {
      ctx.localProbeBusy = false;
      renderBody();
    }
  }
}
