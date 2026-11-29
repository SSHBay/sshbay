import { api, DEFAULT_THRESHOLDS, errMsg } from "./app-actions";
import * as appTools from "./app-tools";
import type { ThemePref, ViewId } from "./chrome";
import { el } from "./dom";
import { FALLBACK_EDITION_INFO } from "./pro-catalog";
import type { AddServerTab } from "./server-import";
import type {
  AlertThresholds,
  AppUpdateCheckResult,
  AppUpdateSettings,
  AuditExportResult,
  ChangePlan,
  DiscoveredSshHost,
  EditionInfo,
  ExtensionDescriptor,
  HostDiagnostics,
  LiveServerSnapshot,
  MetricHistoryResponse,
  MetricRange,
  ProductionHelperInstallResult,
  ProductionHelperStatus,
  ProStatus,
  ProWebhook,
  RemoteDirListing,
  RemoteFilePreview,
  RetentionStatus,
  ServerAccess,
  ServerChecksDoc,
  ServerDetailPayload,
  ServerImportDraft,
  ServerProfile,
  TimezonePref,
  TunnelInfo,
  TunnelPreset,
  WebAccessStatus,
  WorkloadItem,
  WorkspaceBackupImportResult,
} from "./types";
import type { TerminalSessionInfo } from "./types";
import * as appOpsExtra from "./app-ops-extra";
import { createInitialContainerState, type ContainerPanelState } from "./views/containers-panel";
import { createInitialProcessState, type ProcessPanelState } from "./views/processes-panel";
import { renderAccessView } from "./views/access-settings";
import { openEditProfileDialog } from "./views/edit-server-modal";
import { renderFilesView } from "./views/files";
import { renderFleetView } from "./views/fleet";
import { renderNetworkView } from "./views/network";
import { renderOverviewView } from "./views/overview";
import { renderActivityView, renderReviewView } from "./views/review-activity";
import { renderProView } from "./views/pro";
import { renderSettingsView } from "./views/settings";
import { renderUpdatesView, type PackageGroup, type UpdatesState } from "./views/updates";
import { renderWorkloadsView, type WorkloadsState } from "./views/workloads";

export interface RouterContext {
  view: ViewId;
  serverId: string | null;
  fleet: LiveServerSnapshot[];
  discoveredHosts: DiscoveredSshHost[];
  detail: ServerDetailPayload | null;
  plans: Map<string, ChangePlan>;
  helperStatus: ProductionHelperStatus | null;
  helperLoading: boolean;
  helperBusy: boolean;
  helperSelected: string[];
  helperResult: ProductionHelperInstallResult | null;
  accessDraft: ServerAccess | null;
  checks: ServerChecksDoc | null;
  tunnels: TunnelInfo[];
  tunnelPresets: TunnelPreset[];
  metricRange: MetricRange;
  metricHistory: MetricHistoryResponse | null;
  metricHistoryLoading: boolean;
  hostDiag: HostDiagnostics | null;
  diagLoading: boolean;
  remoteDir: RemoteDirListing | null;
  remotePreview: RemoteFilePreview | null;
  filesLoading: boolean;
  serverTags: Record<string, string>;
  thresholds: AlertThresholds;
  webAccess: WebAccessStatus | null;
  retention: RetentionStatus | null;
  fleetSearch: string;
  fleetTagFilter: string;
  workloadsState: WorkloadsState;
  updatesState: UpdatesState;
  busy: boolean;
  theme: ThemePref;
  timezone: TimezonePref;
  locale: string;
  processState: ProcessPanelState;
  containerState: ContainerPanelState;
  updateSettings: AppUpdateSettings | null;
  updateResult: AppUpdateCheckResult | null;
  updateChecking: boolean;
  updateInstalling: boolean;
  lastBackupImport: WorkspaceBackupImportResult | null;
  backupBusy: boolean;
  edition: EditionInfo;
  extensions: ExtensionDescriptor[];
  proStatus: ProStatus | null;
  proWebhooks: ProWebhook[];
  proLastExport: AuditExportResult | null;
}

export interface RouterActions {
  render: () => void;
  renderBody: () => void;
  navigate: (view: ViewId, serverId?: string) => void;
  flash: (tone: "ok" | "err" | "warn", text: string) => void;
  setTheme: (theme: ThemePref) => void;
  openProUrl: () => Promise<void>;
  openAddModal: (tab?: AddServerTab) => void;
  quickImportHost: (draft: ServerImportDraft) => Promise<void>;
  importAllDiscovered: (hosts: DiscoveredSshHost[]) => Promise<void>;
  connect: (p: ServerProfile) => void;
  disconnect: (p: ServerProfile) => void;
  loadFleet: () => Promise<void>;
  loadDetail: (id: string) => Promise<void>;
  loadSettings: () => Promise<void>;
  loadTunnels: () => Promise<void>;
  loadDiagnostics: (id: string) => Promise<void>;
  openRemoteDir: (id: string, path: string) => Promise<void>;
  openRemoteFile: (id: string, path: string) => Promise<void>;
  downloadRemoteFile: (id: string, path: string) => Promise<void>;
  loadAccessExtras: (id: string, refresh: boolean) => Promise<void>;
  loadLogs: (serverId: string, item: WorkloadItem) => Promise<void>;
  previewAction: (p: ServerProfile, kind: string, targets: string[]) => Promise<void>;
  cancelPlan: (plan: ChangePlan) => Promise<void>;
  approvePlan: (plan: ChangePlan) => Promise<void>;
  installHelper: (p: ServerProfile) => Promise<void>;
  attachTerminal: (info: TerminalSessionInfo) => void;
  onServerDeleted: () => void;
}

const toExtraHost = (ctx: RouterContext, act: RouterActions): appOpsExtra.ExtraOpsHost => ({
  ctx, flash: act.flash, renderBody: act.renderBody, navigate: act.navigate, loadDiagnostics: act.loadDiagnostics, attachTerminal: act.attachTerminal,
});

export function createInitialContext(theme: ThemePref, timezone: TimezonePref = "local", locale = "en"): RouterContext {
  return {
    view: "fleet", serverId: null, fleet: [], discoveredHosts: [], detail: null, plans: new Map<string, ChangePlan>(),
    helperStatus: null, helperLoading: false, helperBusy: false, helperSelected: [], helperResult: null,
    accessDraft: null, checks: null, tunnels: [], hostDiag: null, diagLoading: false,
    tunnelPresets: [], metricRange: "1h", metricHistory: null, metricHistoryLoading: false,
    remoteDir: null, remotePreview: null, filesLoading: false, serverTags: {},
    thresholds: { ...DEFAULT_THRESHOLDS }, webAccess: null, retention: null,
    fleetSearch: "", fleetTagFilter: "",
    workloadsState: { subtab: "all", filter: "all", search: "", openIds: new Set<string>(), logsByTarget: {} },
    updatesState: { group: "security", selected: [] }, busy: false, theme, timezone, locale,
    processState: createInitialProcessState(), containerState: createInitialContainerState(),
    updateSettings: null, updateResult: null, updateChecking: false, updateInstalling: false,
    lastBackupImport: null, backupBusy: false, edition: FALLBACK_EDITION_INFO,
    extensions: [], proStatus: null, proWebhooks: [], proLastExport: null,
  };
}

export function resetServerContext(ctx: RouterContext, serverId: string): void {
  ctx.serverId = serverId;
  ctx.detail = null; ctx.helperStatus = null; ctx.helperResult = null; ctx.accessDraft = null;
  ctx.checks = null; ctx.hostDiag = null; ctx.remoteDir = null; ctx.remotePreview = null;
  ctx.metricHistory = null; ctx.metricHistoryLoading = false;
  ctx.workloadsState = { subtab: "all", filter: "all", search: "", openIds: new Set<string>(), logsByTarget: {} };
  ctx.updatesState = { group: "security", selected: [] };
  ctx.processState = createInitialProcessState(); ctx.containerState = createInitialContainerState();
}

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
  try { ctx.tunnelPresets = await api.listTunnelPresets(); } catch { return; }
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
    );
  }

  if (ctx.view === "pro") {
    return renderProView(ctx.edition, {
      onOpenProUrl: act.openProUrl,
      onNavigate: (v) => act.navigate(v),
    });
  }

  if (ctx.view === "settings") {
    const toolsHost: appTools.ToolsHost = { ctx, flash: act.flash, render: act.render, renderBody: act.renderBody, loadFleet: act.loadFleet, loadSettings: act.loadSettings };
    return renderSettingsView(
      ctx.webAccess, ctx.retention, ctx.thresholds, ctx.theme, ctx.edition, ctx.proStatus, ctx.proWebhooks, ctx.proLastExport,
      { timezone: ctx.timezone, locale: ctx.locale, updateSettings: ctx.updateSettings, updateResult: ctx.updateResult, updateChecking: ctx.updateChecking, updateInstalling: ctx.updateInstalling, lastBackupImport: ctx.lastBackupImport, backupBusy: ctx.backupBusy },
      {
        onToggleWebAccess: async (enabled, port) => {
          try {
            ctx.webAccess = await api.setWebAccess(enabled, port);
            act.flash("ok", enabled ? `Web access enabled on 127.0.0.1:${ctx.webAccess.activePort}.` : "Web access turned off.");
            act.render();
          } catch (err) {
            act.flash("err", errMsg(err));
            await act.loadSettings();
            act.render();
          }
        },
        onRotateToken: async () => {
          try {
            ctx.webAccess = await api.rotateWebToken();
            act.flash("ok", "Web access token rotated. Existing browser tabs must re-open the new link.");
            act.renderBody();
          } catch (err) { act.flash("err", errMsg(err)); }
        },
        onOpenInBrowser: async () => {
          try { await api.openWebInBrowser(); } catch (err) { act.flash("err", errMsg(err)); }
        },
        onThemeChange: (t) => act.setTheme(t),
        onTimezoneChange: (tz) => appTools.setTimezoneOp(toolsHost, tz),
        onLocaleChange: (loc) => appTools.setLocaleOp(toolsHost, loc), onImportLocale: (txt) => appTools.importCustomLocaleOp(toolsHost, txt),
        onToggleAutoUpdate: (en) => appTools.toggleAutoUpdateOp(toolsHost, en),
        onCheckUpdate: () => appTools.checkUpdateOp(toolsHost),
        onInstallUpdate: () => appTools.installUpdateOp(toolsHost),
        onExportBackup: () => appTools.exportWorkspaceBackupOp(toolsHost),
        onImportBackup: (txt) => appTools.importWorkspaceBackupOp(toolsHost, txt),
        onSaveThresholds: async (next) => {
          try {
            ctx.thresholds = await api.setThresholds(next);
            act.flash("ok", `Alert thresholds saved (CPU ${ctx.thresholds.cpuPercent}% · RAM ${ctx.thresholds.memoryPercent}% · Disk ${ctx.thresholds.diskPercent}%).`);
            act.render();
          } catch (err) { act.flash("err", errMsg(err)); }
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
          act.flash("ok", `Test sent to "${updated.name}" (${updated.lastDetail ?? "OK"}).`);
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
          } catch (err) { act.flash("err", errMsg(err)); }
        },
      },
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
      retentionDays: ctx.retention?.minuteAggregateDays ?? (ctx.proStatus?.licensed ? 90 : 7),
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
    return renderWorkloadsView(detail, ctx.workloadsState, {
      onSubtab: (tab) => { ctx.workloadsState.subtab = tab; if (tab === "containers" && connected && !ctx.containerState.inventory && !ctx.containerState.loading) void appOpsExtra.loadContainersOp(eh, p.id); else act.renderBody(); },
      onFilter: (f) => { ctx.workloadsState.filter = f; },
      onSearch: (s) => { ctx.workloadsState.search = s; },
      onLoadLogs: (item) => { void act.loadLogs(p.id, item); },
      onPreviewRestart: (item) => { void act.previewAction(p, "serviceRestart", [item.id]); },
      onOpenAccess: () => act.navigate("access"),
      containerState: ctx.containerState, containerCb: appOpsExtra.buildContainerCallbacks(eh, p.id, p.generation),
    });
  }
  if (ctx.view === "updates") {
    return renderUpdatesView(detail, ctx.updatesState, {
      onGroup: (g: PackageGroup) => { ctx.updatesState.group = g; act.renderBody(); },
      onSelection: (next) => { ctx.updatesState.selected = next; act.renderBody(); },
      onRefreshInventory: () => {
        void api.refreshServer(p.id, { metrics: false, workloads: false, updates: true })
          .then(() => act.flash("ok", "Re-reading APT cache..."))
          .catch((err) => act.flash("err", errMsg(err)));
      },
      onPreviewRefresh: () => { void act.previewAction(p, "aptRefresh", []); },
      onPreviewPackages: (targets) => { void act.previewAction(p, "packageUpdate", targets); },
      onOpenAccess: () => act.navigate("access"),
    });
  }
  if (ctx.view === "network") {
    return renderNetworkView(connected, p.access.interactiveShell, ctx.hostDiag, ctx.diagLoading, ctx.tunnels.filter((t) => t.serverId === p.id), ctx.tunnelPresets.filter((t) => t.serverId === p.id), ctx.processState, {
      onRefreshDiag: () => { void act.loadDiagnostics(p.id); },
      onSavePreset: async (lp, rh, rp, label, mode) => {
        const saved = await api.saveTunnelPreset(p.id, lp, rh, rp, label, mode);
        act.flash("ok", `Saved tunnel preset "${saved.label}".`);
        await loadTunnelPresets(ctx, () => act.renderBody());
      },
      onDeletePreset: async (pid) => {
        await api.deleteTunnelPreset(pid);
        act.flash("ok", "Tunnel preset deleted.");
        await loadTunnelPresets(ctx, () => act.renderBody());
      },
      onStartTunnel: async (lp, rh, rp, label, mode) => {
        await api.startTunnel(p.id, lp, rh, rp, label, mode);
        act.flash("ok", mode === "dynamic" ? `SOCKS5 proxy active on 127.0.0.1:${lp}.` : `Tunnel started on 127.0.0.1:${lp}.`);
        await act.loadTunnels();
      },
      onStopTunnel: async (tid) => {
        try {
          await api.stopTunnel(tid);
          act.flash("ok", "SSH tunnel stopped.");
          await act.loadTunnels();
        } catch (err) { act.flash("err", errMsg(err)); }
      },
    }, appOpsExtra.buildProcessCallbacks(toExtraHost(ctx, act), p.id));
  }
  if (ctx.view === "files") {
    return renderFilesView(connected, ctx.remoteDir, ctx.remotePreview, ctx.filesLoading, {
      onNavigateDir: (path) => { void act.openRemoteDir(p.id, path); },
      onPreviewFile: (path) => { void act.openRemoteFile(p.id, path); },
      onDownloadFile: (path) => { void act.downloadRemoteFile(p.id, path); },
    });
  }
  if (ctx.view === "review") {
    return renderReviewView(ctx.plans.get(p.id) ?? null, ctx.busy, (pl) => { void act.cancelPlan(pl); }, (pl) => { void act.approvePlan(pl); });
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
      helperResult: ctx.helperResult,
      checks: ctx.checks,
    },
    {
      onEditProfile: (prof) => openEditProfileDialog(prof, ctx.discoveredHosts.map((d) => d.alias), async (name, alias, direct) => {
        await api.editServer(prof, name, alias, direct);
        act.flash("ok", `Updated profile for ${name}.`);
        await act.loadFleet();
        if (ctx.serverId) await act.loadDetail(ctx.serverId);
      }),
      onSetTag: async (sid, tag) => {
        try {
          ctx.serverTags = await api.setTag(sid, tag);
          act.flash("ok", tag ? `Tagged as ${tag}.` : "Cleared environment tag.");
          act.render();
        } catch (err) { act.flash("err", errMsg(err)); }
      },
      onDeleteServer: async (prof) => {
        try {
          await api.deleteServer(prof);
          act.flash("ok", `Removed ${prof.displayName}.`);
          act.onServerDeleted();
          await act.loadFleet();
        } catch (err) { act.flash("err", errMsg(err)); }
      },
      onAccessDraft: (draft) => { ctx.accessDraft = draft; },
      onSaveAccess: async (prof, access) => {
        try {
          await api.setAccess(prof, access);
          ctx.accessDraft = null;
          ctx.plans.delete(prof.id);
          act.flash("ok", "Permissions updated.");
          await Promise.all([act.loadFleet(), act.loadDetail(prof.id), act.loadAccessExtras(prof.id, false)]);
        } catch (err) { act.flash("err", errMsg(err)); }
      },
      onHelperToggle: (unit) => {
        ctx.helperSelected = ctx.helperSelected.includes(unit)
          ? ctx.helperSelected.filter((u) => u !== unit)
          : [...ctx.helperSelected, unit];
        act.renderBody();
      },
      onHelperSelectAll: (units) => { ctx.helperSelected = [...units]; act.renderBody(); },
      onHelperRefresh: () => { if (ctx.serverId) void act.loadAccessExtras(ctx.serverId, true); },
      onHelperInstall: () => { void act.installHelper(p); },
      onAddCheck: async (name, url, st) => { ctx.checks = await api.addCheck(p.id, name, url, st); act.renderBody(); },
      onRemoveCheck: async (eid) => {
        try { ctx.checks = await api.removeCheck(p.id, eid); act.renderBody(); }
        catch (err) { act.flash("err", errMsg(err)); }
      },
      onRunChecks: async () => {
        try { ctx.checks = await api.runChecks(p.id); act.renderBody(); } catch (err) { act.flash("err", errMsg(err)); }
      },
      onSaveRecovery: async (recovery) => {
        ctx.checks = await api.saveRecovery(p.id, recovery);
        act.flash("ok", "Recovery attestations updated.");
        act.renderBody();
      },
    },
  );
}
