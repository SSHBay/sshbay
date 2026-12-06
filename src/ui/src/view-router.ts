import { api, errMsg } from "./app-actions";
import { runLocalProbeOp } from "./app-events";
import * as appOpsExtra from "./app-ops-extra";
import { buildSettingsRouteCallbacks } from "./app-tools";
import { assetApi, loadAssetsStateOp, loadSchemaBackupsOp, promptBastionDependentRdpStrategy } from "./asset-ops";
import type { ViewId } from "./chrome";
import { findDetachedPane, renderDetachButton, renderDetachedPlaceholder } from "./detached-pane";
import type { DiagnosticJumpTarget } from "./diagnostic-cards";
import { executeDiagnosticJump } from "./diagnostic-nav";
import { el, isProductionTag } from "./dom";
import { extractErrorCode } from "./error-rules";
import { t } from "./i18n";
import { buildRdpPanelCallbacks, loadRdpStateOp } from "./rdp-ops";
import type { MetricHistoryResponse, MetricRange } from "./types";
import { bindContextualSlot, makeExtensionHost } from "./ui-extensions";
import {
  toExtraHost,
  type RouterActions,
  type RouterContext,
} from "./view-context";
import { renderAccessView } from "./views/access-settings";
import { renderAssetsWorkspaceCard } from "./views/assets-panel";
import { openEditProfileDialog } from "./views/edit-server-modal";
import { renderFilesView } from "./views/files";
import { renderFleetView } from "./views/fleet";
import { renderScheduleFirewallCard } from "./views/inspectors-panel";
import { renderNetworkView } from "./views/network";
import { renderOverviewView } from "./views/overview";
import { renderProView } from "./views/pro";
import { renderRdpWorkspaceCard } from "./views/rdp-panel";
import { renderActivityView, renderReviewView } from "./views/review-activity";
import { renderSettingsView } from "./views/settings";
import { renderSchemaBackupsSection } from "./views/settings-backups";
import { renderUpdatesView, type PackageGroup } from "./views/updates";
import { renderWorkloadsView } from "./views/workloads";

export { createInitialContext, resetServerContext, type RouterActions, type RouterContext } from "./view-context";

/** Loads rollup history for the chart; failures leave the previous chart in place (the chart is optional). */
export async function loadMetricHistory(ctx: RouterContext, serverId: string, range: MetricRange, onDone: () => void): Promise<void> {
  ctx.metricRange = range;
  ctx.metricHistoryLoading = true;
  let next: MetricHistoryResponse | null = null;
  try { next = await api.getMetricHistory(serverId, range); } catch { /* chart is optional */ }
  if (ctx.serverId !== serverId || ctx.metricRange !== range) return;
  if (next) ctx.metricHistory = next;
  ctx.metricHistoryLoading = false;
  if (ctx.view === "overview") onDone();
}

export async function loadTunnelPresets(ctx: RouterContext, onDone: () => void): Promise<void> {
  try {
    const [presets] = await Promise.all([api.listTunnelPresets(), loadRdpStateOp(ctx)]);
    ctx.tunnelPresets = Array.isArray(presets) ? presets : [];
  } catch { return; }
  if (ctx.view === "network") onDone();
}

export async function loadProExtras(ctx: RouterContext, onDone: () => void): Promise<void> {
  try {
    ctx.extensions = await api.getExtensions();
  } catch {
    ctx.extensions = [];
    ctx.proStatus = null;
    ctx.proWebhooks = [];
    return;
  }
  if (!ctx.extensions.some((e) => e.id === "sshbay-pro")) {
    ctx.proStatus = null;
    ctx.proWebhooks = [];
    return;
  }
  try {
    ctx.proStatus = await api.proGetStatus();
  } catch {
    ctx.proStatus = null;
  }
  try {
    ctx.proWebhooks = ctx.proStatus?.licensed ? await api.proListWebhooks() : [];
  } catch {
    ctx.proWebhooks = [];
  }
  if (ctx.view === "settings" || ctx.view === "overview") onDone();
}

export function renderActiveView(ctx: RouterContext, act: RouterActions): HTMLElement {
  const extHost = makeExtensionHost(ctx, act);
  const extView = ctx.uiExtensions.findView(ctx.view);
  if (extView) {
    if (!extView.isGlobal && (!ctx.detail || ctx.detail.snapshot.profile.id !== ctx.serverId)) {
      return el("div", { className: "card" }, el("div", { className: "empty-state" }, el("strong", null, "Loading server details...")));
    }
    return ctx.uiExtensions.renderView(extView, extHost);
  }
  const buildRdpCard = (scopedServerId?: string | null) =>
    renderRdpWorkspaceCard({
      profiles: ctx.rdpProfiles,
      sessions: ctx.rdpSessions,
      fleet: ctx.fleet,
      identities: ctx.identities,
      serverTags: ctx.serverTags,
      scopedServerId,
      cb: buildRdpPanelCallbacks({
        ctx,
        flash: act.flash,
        renderBody: act.renderBody,
        loadTunnels: act.loadTunnels,
        loadFleet: act.loadFleet,
        loadDetail: act.loadDetail,
      }),
    });

  if (ctx.view === "fleet") {
    return renderFleetView(
      ctx.fleet,
      ctx.discoveredHosts,
      ctx.fleetSearch,
      ctx.fleetTagFilter,
      ctx.serverTags,
      ctx.thresholds,
      (v) => { ctx.fleetSearch = v; },
      (v) => { ctx.fleetTagFilter = v; },
      {
        onSelect: (id) => act.navigate("overview", id),
        onAdd: act.openAddModal,
        onQuickImport: act.quickImportHost,
        onImportAllDiscovered: act.importAllDiscovered,
        onConnect: act.connect,
        onDisconnect: act.disconnect,
      },
      el(
        "div",
        { style: "display:flex;flex-direction:column;gap:16px;" },
        buildRdpCard(null),
        renderAssetsWorkspaceCard(ctx.assets, ctx.assetSuggestions, ctx.assetsLoadError, {
          onRefresh: async () => {
            await Promise.all([act.loadFleet(), loadRdpStateOp(ctx), loadAssetsStateOp(ctx)]);
            act.renderBody();
            // The panel shows the load error; throwing lets the caller report "saved, but not reloaded".
            if (ctx.assetsLoadError) throw new Error(ctx.assetsLoadError);
          },
          onFlash: act.flash,
        }),
      ),
    );
  }

  if (ctx.view === "pro") {
    return renderProView(
      ctx.edition,
      {
        onOpenProUrl: act.openProUrl,
        onNavigate: (v) => act.navigate(v),
      },
      ctx.uiExtensions.availabilityOverrides(),
    );
  }

  if (ctx.view === "settings") {
    return renderSettingsView(
      ctx.webAccess,
      ctx.retention,
      ctx.thresholds,
      ctx.theme,
      ctx.edition,
      ctx.proStatus,
      ctx.proWebhooks,
      ctx.proLastExport,
      {
        timezone: ctx.timezone,
        locale: ctx.locale,
        identities: ctx.identities,
        clientKex: ctx.clientKex,
        preferProgramFilesOpenSsh: ctx.preferProgramFilesOpenSsh,
        updateSettings: ctx.updateSettings,
        updateResult: ctx.updateResult,
        updateChecking: ctx.updateChecking,
        updateInstalling: ctx.updateInstalling,
        lastBackupImport: ctx.lastBackupImport,
        backupBusy: ctx.backupBusy,
      },
      buildSettingsRouteCallbacks(ctx, act, () => loadProExtras(ctx, () => {})),
      [
        ...ctx.uiExtensions.settingsSections(extHost),
        renderSchemaBackupsSection(ctx.schemaBackups, ctx.schemaBackupsLoadError, {
          onRefresh: async () => {
            await loadSchemaBackupsOp(ctx);
            act.renderBody();
            if (ctx.schemaBackupsLoadError) throw new Error(ctx.schemaBackupsLoadError);
          },
          onFlash: act.flash,
        }),
      ],
    );
  }

  const detail = ctx.detail;
  if (!detail || detail.snapshot.profile.id !== ctx.serverId) {
    return el("div", { className: "card" }, el("div", { className: "empty-state" }, el("strong", null, "Loading server details...")));
  }

  const p = detail.snapshot.profile;
  const connected = detail.snapshot.connection.state === "connected";
  const renderSlot = bindContextualSlot(ctx, act);
  const onJump = (target: DiagnosticJumpTarget) => executeDiagnosticJump(target, ctx, act);

  if (ctx.view === "overview") {
    return renderOverviewView(
      detail,
      ctx.thresholds,
      (v) => act.navigate(v as ViewId),
      {
        history: ctx.metricHistory,
        range: ctx.metricRange,
        loading: ctx.metricHistoryLoading,
        retentionDays: ctx.retention?.minuteAggregateDays ?? (ctx.proStatus?.licensed ? ctx.proStatus.retentionDays : 7),
        onSelectRange: (r) => {
          ctx.metricHistory = null;
          ctx.metricRange = r;
          ctx.metricHistoryLoading = true;
          act.renderBody();
          void loadMetricHistory(ctx, p.id, r, () => act.renderBody());
        },
        onSaveNotes: async (notes) => {
          await api.setServerNotes(p.id, notes);
          await Promise.all([act.loadFleet(), act.loadDetail(p.id)]);
          act.flash("ok", "Operator notes saved.");
        },
      },
      { onJump, renderSlot },
    );
  }
  if (ctx.view === "workloads") {
    const eh = toExtraHost(ctx, act);
    const isProd = isProductionTag(ctx.serverTags[p.id]);
    const liveLogCb = {
      ...appOpsExtra.buildLiveLogCallbacks(eh, (info) => {
        void act.detachPane("logs", p.id, { targetKind: info.kind, targetId: info.targetId, runtime: info.runtime ?? undefined });
      }),
      renderSlot,
    };
    return renderWorkloadsView(detail, ctx.workloadsState, {
      onSubtab: (tab) => { ctx.workloadsState.subtab = tab; if (tab === "containers" && connected && !ctx.containerState.inventory && !ctx.containerState.loading) void appOpsExtra.loadContainersOp(eh, p.id); else act.renderBody(); },
      onFilter: (f) => { ctx.workloadsState.filter = f; },
      onSearch: (s) => { ctx.workloadsState.search = s; },
      onLoadLogs: (item) => { void act.loadLogs(p.id, item); },
      onFollowWorkload: (item) => { void appOpsExtra.startLiveLogOp(eh, p.id, item.kind === "container" ? "container" : "systemd", item.id, item.kind === "container" ? "docker" : undefined); },
      onPreviewRestart: (item) => { void act.previewAction(p, "serviceRestart", [item.id]); },
      onOpenAccess: () => act.navigate("access"),
      renderSlot,
      containerState: ctx.containerState, containerCb: { ...appOpsExtra.buildContainerCallbacks(eh, p.id, p.generation), isProd },
      liveLogState: ctx.liveLogState, liveLogCb,
    });
  }
  if (ctx.view === "updates") {
    return renderUpdatesView(detail, ctx.updatesState, {
      onGroup: (g: PackageGroup) => { ctx.updatesState.group = g; act.renderBody(); },
      onSelection: (next) => { ctx.updatesState.selected = next; act.renderBody(); },
      onRefreshInventory: () => {
        void api.refreshServer(p.id, { metrics: false, workloads: false, updates: true })
          .then(() => act.flash("ok", "Re-reading APT cache..."))
          .catch((err) => act.flash("err", errMsg(err), err));
      },
      onPreviewRefresh: () => { void act.previewAction(p, "aptRefresh", []); },
      onPreviewPackages: (targets) => { void act.previewAction(p, "packageUpdate", targets); },
      onOpenAccess: () => act.navigate("access"),
      renderSlot,
    });
  }
  if (ctx.view === "network") {
    const detachedNet = findDetachedPane(ctx.detachedPanes, "network", p.id);
    if (detachedNet) {
      return renderDetachedPlaceholder(
        detachedNet,
        () => { void act.focusDetachedPane(detachedNet.label); },
        () => { void act.dockDetachedPane(detachedNet.label); },
      );
    }
    const isProd = isProductionTag(ctx.serverTags[p.id]);
    const popOutNet = renderDetachButton("Pop out Network & Tunnels", () => { void act.detachPane("network", p.id); });
    const schedCard = renderScheduleFirewallCard(
      connected,
      ctx.scheduleFirewall,
      ctx.scheduleLoading,
      ctx.scheduleTab,
      (tab) => { ctx.scheduleTab = tab; act.renderBody(); },
      () => {
        ctx.scheduleLoading = true;
        act.renderBody();
        void api.getSystemScheduleFirewall(p.id)
          .then((rep) => { if (ctx.serverId === p.id) ctx.scheduleFirewall = rep; })
          .catch((err) => act.flash("err", errMsg(err), err))
          .finally(() => { if (ctx.serverId === p.id) { ctx.scheduleLoading = false; act.renderBody(); } });
      },
    );
    return renderNetworkView(connected, p.access.interactiveShell, ctx.hostDiag, ctx.diagLoading, ctx.tunnels.filter((t) => t.serverId === p.id), ctx.tunnelPresets.filter((t) => t.serverId === p.id), ctx.processState, {
      onRefreshDiag: () => { void act.loadDiagnostics(p.id); },
      onSavePreset: async (lp, rh, rp, label, mode) => {
        try {
          const saved = await api.saveTunnelPreset(p.id, lp, rh, rp, label, mode);
          act.flash("ok", `Saved tunnel preset "${saved.label}".`);
          await loadTunnelPresets(ctx, () => act.renderBody());
        } catch (err) { act.flash("err", errMsg(err), err); throw err; }
      },
      onDeletePreset: async (pid) => {
        try {
          await api.deleteTunnelPreset(pid);
          act.flash("ok", "Tunnel preset deleted.");
          await loadTunnelPresets(ctx, () => act.renderBody());
        } catch (err) { act.flash("err", errMsg(err), err); throw err; }
      },
      onStartTunnel: async (lp, rh, rp, label, mode) => {
        try {
          await api.startTunnel(p.id, lp, rh, rp, label, mode);
          act.flash("ok", mode === "dynamic" ? `SOCKS5 proxy active on 127.0.0.1:${lp}.` : `Tunnel started on 127.0.0.1:${lp}.`);
          await act.loadTunnels();
        } catch (err) { act.flash("err", errMsg(err), err); throw err; }
      },
      onStopTunnel: async (tid) => {
        try {
          await api.stopTunnel(tid);
          act.flash("ok", "SSH tunnel stopped.");
          await act.loadTunnels();
        } catch (err) { act.flash("err", errMsg(err), err); }
      },
    }, { ...appOpsExtra.buildProcessCallbacks(toExtraHost(ctx, act), p.id, p.generation), isProd }, popOutNet, schedCard, buildRdpCard(p.id), { serverId: p.id, onJump, renderSlot });
  }
  if (ctx.view === "files") {
    const detachedFiles = findDetachedPane(ctx.detachedPanes, "files", p.id);
    if (detachedFiles) {
      return renderDetachedPlaceholder(
        detachedFiles,
        () => { void act.focusDetachedPane(detachedFiles.label); },
        () => { void act.dockDetachedPane(detachedFiles.label); },
      );
    }
    const popOutFiles = renderDetachButton("Pop out SSHBay Commander", () => { void act.detachPane("files", p.id); });
    return renderFilesView({
      serverId: p.id,
      connected,
      interactiveShell: p.access.interactiveShell,
      isProd: isProductionTag(ctx.serverTags[p.id]),
      defaultRemoteDir: p.sshOptions?.defaultRemoteDir,
      state: ctx.commanderState,
      render: act.renderBody,
      flash: act.flash,
      quickDownload: (path) => act.downloadRemoteFile(p.id, path),
    }, popOutFiles);
  }
  if (ctx.view === "review") {
    return renderReviewView(
      ctx.plans.get(p.id) ?? null,
      ctx.busy,
      (pl) => { void act.cancelPlan(pl); },
      (pl) => { void act.approvePlan(pl); },
      isProductionTag(ctx.serverTags[p.id]),
    );
  }
  if (ctx.view === "activity") {
    return renderActivityView(detail.operations);
  }
  return renderAccessView(
    {
      detail,
      tag: ctx.serverTags[p.id] ?? "",
      accessDraft: ctx.accessDraft,
      helper: ctx.helperStatus,
      helperLoading: ctx.helperLoading,
      helperBusy: ctx.helperBusy,
      helperSelected: ctx.helperSelected,
      helperAllowSshdPqKex: ctx.helperAllowSshdPqKex,
      helperResult: ctx.helperResult,
      checks: ctx.checks,
      localProbeResult: ctx.localProbeResult,
      localProbeUrl: ctx.localProbeUrl,
      localProbeBusy: ctx.localProbeBusy,
      sshAgentReport: ctx.sshAgentReport,
      sshAgentLoading: ctx.sshAgentLoading,
      authMode: ctx.serverAuthModes[p.id],
      runtimeMode: ctx.runtimeMode,
    },
    {
      onInspectSshAgent: () => {
        ctx.sshAgentLoading = true;
        act.renderBody();
        void api.inspectSshAgentKeys()
          .then((rep) => { ctx.sshAgentReport = rep; })
          .catch((err) => act.flash("err", errMsg(err), err))
          .finally(() => { ctx.sshAgentLoading = false; act.renderBody(); });
      },
      onEditProfile: (prof) =>
        openEditProfileDialog(
          prof,
          ctx.discoveredHosts.map((d) => d.alias),
          async (name, alias, direct, notes, sshOptions, authMode, transferProtocol) => {
            await api.editServer(prof, name, alias, direct, notes, sshOptions);
            await Promise.all([
              api.setServerAuthMode(prof.id, authMode),
              api.setServerTransferProtocol(prof.id, transferProtocol),
            ]);
            ctx.serverAuthModes[prof.id] = authMode;
            ctx.serverTransferProtocols[prof.id] = transferProtocol;
            act.flash("ok", `Updated profile for ${name}.`);
            await Promise.all([act.loadFleet(), loadAssetsStateOp(ctx)]);
            if (ctx.serverId) await act.loadDetail(ctx.serverId);
          },
          ctx.identities,
          ctx.serverAuthModes[prof.id] ?? "auto",
          ctx.serverTransferProtocols[prof.id] ?? "autoSftp",
        ),
      onSetTag: async (sid, tag) => {
        try {
          ctx.serverTags = await api.setTag(sid, tag);
          act.flash("ok", tag ? `Tagged as ${tag}.` : "Cleared environment tag.");
          act.render();
        } catch (err) { act.flash("err", errMsg(err), err); }
      },
      onDeleteServer: async (prof) => {
        try {
          await api.deleteServer(prof);
          act.flash("ok", t("fleet.serverRemovedOk", { name: prof.displayName }));
          act.onServerDeleted();
          await Promise.all([act.loadFleet(), loadAssetsStateOp(ctx)]);
        } catch (err) {
          if (extractErrorCode(err) === "bastionHasDependentRdp") {
            const choice = await promptBastionDependentRdpStrategy(prof.displayName, errMsg(err));
            if (!choice) return;
            try {
              await assetApi.deleteServerWithStrategy(prof, choice);
              act.flash("ok", t("fleet.serverRemovedOk", { name: prof.displayName }));
              act.onServerDeleted();
              await Promise.all([act.loadFleet(), loadRdpStateOp(ctx), loadAssetsStateOp(ctx)]);
            } catch (err2) {
              act.flash("err", errMsg(err2), err2);
            }
            return;
          }
          act.flash("err", errMsg(err), err);
        }
      },
      onAccessDraft: (draft) => { ctx.accessDraft = draft; },
      onSaveAccess: async (prof, access) => {
        try {
          await api.setAccess(prof, access);
          ctx.accessDraft = null;
          ctx.plans.delete(prof.id);
          act.flash("ok", "Permissions updated.");
          await Promise.all([act.loadFleet(), act.loadDetail(prof.id), act.loadAccessExtras(prof.id, false)]);
        } catch (err) { act.flash("err", errMsg(err), err); }
      },
      onHelperToggle: (unit) => {
        ctx.helperSelected = ctx.helperSelected.includes(unit)
          ? ctx.helperSelected.filter((u) => u !== unit)
          : [...ctx.helperSelected, unit];
        act.renderBody();
      },
      onHelperSelectAll: (units) => { ctx.helperSelected = [...units]; act.renderBody(); },
      onHelperToggleSshdPqKex: (allow) => { ctx.helperAllowSshdPqKex = allow; act.renderBody(); },
      onHelperRefresh: () => { if (ctx.serverId) void act.loadAccessExtras(ctx.serverId, true); },
      onHelperInstall: () => { void act.installHelper(p); },
      onPreviewSshdPqKex: () => { void act.previewAction(p, "configureSshdPqKex", []); },
      onAddCheck: async (name, url, st) => { ctx.checks = await api.addCheck(p.id, name, url, st); act.renderBody(); },
      onRemoveCheck: async (eid) => {
        try { ctx.checks = await api.removeCheck(p.id, eid); act.renderBody(); }
        catch (err) { act.flash("err", errMsg(err), err); }
      },
      onRunChecks: async () => {
        try { ctx.checks = await api.runChecks(p.id); act.renderBody(); } catch (err) { act.flash("err", errMsg(err), err); }
      },
      onRunLocalProbe: (url) => runLocalProbeOp(ctx, p.id, url, act.flash, act.renderBody),
      onSaveRecovery: async (recovery) => {
        ctx.checks = await api.saveRecovery(p.id, recovery);
        act.flash("ok", "Recovery attestations updated.");
        act.renderBody();
      },
      onJump,
    },
  );
}
