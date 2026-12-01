import { api, errMsg } from "./app-actions";
import { runLocalProbeOp } from "./app-events";
import * as appOpsExtra from "./app-ops-extra";
import * as appTools from "./app-tools";
import type { ViewId } from "./chrome";
import { findDetachedPane, renderDetachButton, renderDetachedPlaceholder } from "./detached-pane";
import { el, isProductionTag } from "./dom";
import { buildRdpPanelCallbacks, loadRdpStateOp } from "./rdp-ops";
import type { LiveServerSnapshot, MetricHistoryResponse, MetricRange } from "./types";
import { makeExtensionHost } from "./ui-extensions";
import {
  toExtraHost,
  type RouterActions,
  type RouterContext,
} from "./view-context";
import { renderAccessView } from "./views/access-settings";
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
    ctx.proWebhooks = ctx.proStatus.licensed ? await api.proListWebhooks() : [];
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
      buildRdpCard(null),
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
    const toolsHost: appTools.ToolsHost = {
      ctx,
      flash: act.flash,
      render: act.render,
      renderBody: act.renderBody,
      loadFleet: act.loadFleet,
      loadSettings: act.loadSettings,
      loadWorkspacePrefs: act.loadWorkspacePrefs,
    };
    return renderSettingsView(
      ctx.webAccess, ctx.retention, ctx.thresholds, ctx.theme, ctx.edition, ctx.proStatus, ctx.proWebhooks, ctx.proLastExport,
      { timezone: ctx.timezone, locale: ctx.locale, identities: ctx.identities, clientKex: ctx.clientKex, preferProgramFilesOpenSsh: ctx.preferProgramFilesOpenSsh, updateSettings: ctx.updateSettings, updateResult: ctx.updateResult, updateChecking: ctx.updateChecking, updateInstalling: ctx.updateInstalling, lastBackupImport: ctx.lastBackupImport, backupBusy: ctx.backupBusy },
      {
        onToggleWebAccess: async (enabled, port) => {
          try {
            ctx.webAccess = await api.setWebAccess(enabled, port);
            act.flash("ok", enabled ? `Web access enabled on 127.0.0.1:${ctx.webAccess.activePort}.` : "Web access turned off.");
            act.render();
          } catch (err) {
            act.flash("err", errMsg(err), err);
            await act.loadSettings();
            act.render();
          }
        },
        onRotateToken: async () => {
          try {
            ctx.webAccess = await api.rotateWebToken();
            act.flash("ok", "Web access token rotated. Existing browser tabs must re-open the new link.");
            act.renderBody();
          } catch (err) { act.flash("err", errMsg(err), err); }
        },
        onOpenInBrowser: async () => {
          try { await api.openWebInBrowser(); } catch (err) { act.flash("err", errMsg(err), err); }
        },
        onThemeChange: (t) => act.setTheme(t),
        onTimezoneChange: (tz) => appTools.setTimezoneOp(toolsHost, tz),
        onLocaleChange: (loc) => appTools.setLocaleOp(toolsHost, loc), onImportLocale: (txt) => appTools.importCustomLocaleOp(toolsHost, txt),
        onTogglePreferProgramFilesOpenSsh: (en) => appTools.togglePreferProgramFilesOpenSshOp(toolsHost, en),
        onToggleAutoUpdate: (en) => appTools.toggleAutoUpdateOp(toolsHost, en),
        onCheckUpdate: () => appTools.checkUpdateOp(toolsHost),
        onInstallUpdate: () => appTools.installUpdateOp(toolsHost),
        onExportBackup: (sec) => appTools.exportWorkspaceBackupOp(toolsHost, sec),
        onImportBackup: (txt, sec, mode) => appTools.importWorkspaceBackupOp(toolsHost, txt, sec, mode),
        onSaveIdentity: (input, id) => appTools.saveIdentityOp(toolsHost, input, id),
        onDeleteIdentity: (id, name) => appTools.deleteIdentityOp(toolsHost, id, name),
        onSaveThresholds: async (next) => {
          try {
            ctx.thresholds = await api.setThresholds(next);
            act.flash("ok", `Alert thresholds saved (CPU ${ctx.thresholds.cpuPercent}% · RAM ${ctx.thresholds.memoryPercent}% · Disk ${ctx.thresholds.diskPercent}%).`);
            act.render();
          } catch (err) { act.flash("err", errMsg(err), err); }
        },
        onExplorePro: () => act.navigate("pro"),
        onOpenProUrl: act.openProUrl,
        onActivateLicense: async (key) => {
          ctx.proStatus = await api.proActivateLicense(key);
          await Promise.all([loadProExtras(ctx, () => {}), act.loadSettings()]);
          act.flash("ok", "SSHBay Pro license activated.");
          act.render();
        },
        onDeactivateLicense: async () => {
          ctx.proStatus = await api.proDeactivateLicense();
          ctx.proWebhooks = [];
          if (ctx.metricRange === "30d" || ctx.metricRange === "90d") ctx.metricRange = "1h";
          await act.loadSettings();
          act.flash("ok", "SSHBay Pro license deactivated.");
          act.render();
        },
        onAddWebhook: async (name, provider, url, chatId, secret) => {
          await api.proAddWebhook(name, provider, url, chatId, secret);
          ctx.proWebhooks = await api.proListWebhooks();
          act.flash("ok", `Added webhook "${name}".`);
          act.renderBody();
        },
        onToggleWebhook: async (id, enabled) => {
          await api.proToggleWebhook(id, enabled);
          ctx.proWebhooks = await api.proListWebhooks();
          act.renderBody();
        },
        onTestWebhook: async (id) => {
          const updated = await api.proTestWebhook(id);
          ctx.proWebhooks = ctx.proWebhooks.map((w) => (w.id === id ? updated : w));
          act.flash(updated.lastStatus === "ok" ? "ok" : "err", `Test sent to "${updated.name}" (${updated.lastDetail ?? "OK"}).`);
          act.renderBody();
        },
        onDeleteWebhook: async (id) => {
          await api.proDeleteWebhook(id);
          ctx.proWebhooks = await api.proListWebhooks();
          act.flash("ok", "Webhook removed.");
          act.renderBody();
        },
        onExportAudit: async (format) => {
          try {
            const res = await api.proExportAudit(format);
            ctx.proLastExport = res;
            appTools.triggerTextDownload(res.filename, res.content, format === "json" ? "application/json" : "text/csv");
            act.flash("ok", `Exported ${res.operationCount} operations (${res.filename}).`);
            act.renderBody();
          } catch (err) { act.flash("err", errMsg(err), err); }
        },
      },
      ctx.uiExtensions.settingsSections(extHost),
    );
  }

  const detail = ctx.detail;
  if (!detail || detail.snapshot.profile.id !== ctx.serverId) {
    return el("div", { className: "card" }, el("div", { className: "empty-state" }, el("strong", null, "Loading server details...")));
  }

  const p = detail.snapshot.profile;
  const connected = detail.snapshot.connection.state === "connected";

  if (ctx.view === "overview") {
    return renderOverviewView(detail, ctx.thresholds, (v) => act.navigate(v as ViewId), {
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
    });
  }
  if (ctx.view === "workloads") {
    const eh = toExtraHost(ctx, act);
    const isProd = isProductionTag(ctx.serverTags[p.id]);
    const liveLogCb = appOpsExtra.buildLiveLogCallbacks(eh, (info) => {
      void act.detachPane("logs", p.id, { targetKind: info.kind, targetId: info.targetId, runtime: info.runtime ?? undefined });
    });
    return renderWorkloadsView(detail, ctx.workloadsState, {
      onSubtab: (tab) => { ctx.workloadsState.subtab = tab; if (tab === "containers" && connected && !ctx.containerState.inventory && !ctx.containerState.loading) void appOpsExtra.loadContainersOp(eh, p.id); else act.renderBody(); },
      onFilter: (f) => { ctx.workloadsState.filter = f; },
      onSearch: (s) => { ctx.workloadsState.search = s; },
      onLoadLogs: (item) => { void act.loadLogs(p.id, item); },
      onFollowWorkload: (item) => { void appOpsExtra.startLiveLogOp(eh, p.id, item.kind === "container" ? "container" : "systemd", item.id, item.kind === "container" ? "docker" : undefined); },
      onPreviewRestart: (item) => { void act.previewAction(p, "serviceRestart", [item.id]); },
      onOpenAccess: () => act.navigate("access"),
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
    }, { ...appOpsExtra.buildProcessCallbacks(toExtraHost(ctx, act), p.id, p.generation), isProd }, popOutNet, schedCard, buildRdpCard(p.id));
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
      onEditProfile: (prof) => openEditProfileDialog(prof, ctx.discoveredHosts.map((d) => d.alias), async (name, alias, direct, notes, sshOptions) => {
        await api.editServer(prof, name, alias, direct, notes, sshOptions);
        act.flash("ok", `Updated profile for ${name}.`);
        await act.loadFleet();
        if (ctx.serverId) await act.loadDetail(ctx.serverId);
      }, ctx.identities),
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
          act.flash("ok", `Removed ${prof.displayName}.`);
          act.onServerDeleted();
          await act.loadFleet();
        } catch (err) { act.flash("err", errMsg(err), err); }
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
    },
  );
}
