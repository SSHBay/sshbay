import { api, DEFAULT_THRESHOLDS } from "./app-actions";
import * as appOpsExtra from "./app-ops-extra";
import type { ThemePref, ViewId } from "./chrome";
import { createInitialCommanderState, type CommanderState } from "./commander-types";
import { loadStoredCommanderClassicTab, loadStoredLayoutWidth, loadStoredSidebarMode } from "./layout-prefs";
import type { DetachedPaneInfo, DetachedPaneKind } from "./detached-pane";
import { FALLBACK_EDITION_INFO } from "./pro-catalog";
import type { AddServerTab } from "./server-import";
import { UiExtensionRegistry } from "./ui-extensions";
import type {
  AlertThresholds,
  AppUpdateCheckResult,
  AppUpdateSettings,
  AssetDuplicateSuggestion,
  AuditExportResult,
  ChangePlan,
  ClientKexCapabilities,
  DiscoveredSshHost,
  EditionInfo,
  ExtensionDescriptor,
  HostDiagnostics,
  IdentityProfile,
  LayoutWidthMode,
  LiveServerSnapshot,
  LocalProbeResult,
  ManagedAsset,
  MetricHistoryResponse,
  MetricRange,
  ProductionHelperInstallResult,
  ProductionHelperStatus,
  ProStatus,
  ProWebhook,
  RdpProfile,
  RdpSessionInfo,
  RetentionStatus,
  SchemaBackupInfo,
  ServerAccess,
  ServerChecksDoc,
  ServerDetailPayload,
  ServerImportDraft,
  ServerProfile,
  SidebarMode,
  SshAgentInspectResult,
  SshAuthMode,
  SystemScheduleFirewallReport,
  TerminalSessionInfo,
  TimezonePref,
  TransferProtocolPref,
  TunnelInfo,
  TunnelPreset,
  WebAccessStatus,
  WorkloadItem,
  WorkspaceBackupImportResult,
} from "./types";
import type { CoreFocusTarget } from "./focus-target-nav";
import { createInitialContainerState, type ContainerPanelState } from "./views/containers-panel";
import type { ScheduleInspectorTab } from "./views/inspectors-panel";
import { createInitialLiveLogState, type LiveLogState } from "./views/live-logs-panel";
import { createInitialProcessState, type ProcessPanelState } from "./views/processes-panel";
import type { UpdatesState } from "./views/updates";
import type { WorkloadsState } from "./views/workloads";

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
  helperAllowSshdPqKex: boolean;
  helperResult: ProductionHelperInstallResult | null;
  accessDraft: ServerAccess | null;
  checks: ServerChecksDoc | null;
  localProbeResult: LocalProbeResult | null;
  localProbeUrl: string | null;
  localProbeBusy: boolean;
  tunnels: TunnelInfo[];
  tunnelPresets: TunnelPreset[];
  rdpProfiles: RdpProfile[];
  rdpSessions: RdpSessionInfo[];
  assets: ManagedAsset[];
  assetSuggestions: AssetDuplicateSuggestion[];
  assetsLoadError: string | null;
  schemaBackups: SchemaBackupInfo[];
  schemaBackupsLoadError: string | null;
  rdpFormOpen: boolean;
  rdpEditingId: string | null;
  identities: IdentityProfile[];
  clientKex: ClientKexCapabilities | null;
  preferProgramFilesOpenSsh: boolean;
  terminalFontSize: number;
  metricRange: MetricRange;
  metricHistory: MetricHistoryResponse | null;
  metricHistoryLoading: boolean;
  hostDiag: HostDiagnostics | null;
  diagLoading: boolean;
  networkPortFilter: string;
  scheduleFirewall: SystemScheduleFirewallReport | null;
  scheduleLoading: boolean;
  scheduleTab: ScheduleInspectorTab;
  sshAgentReport: SshAgentInspectResult | null;
  sshAgentLoading: boolean;
  filesLoading: boolean;
  commanderState: CommanderState;
  commanderClassicTab: boolean;
  serverTags: Record<string, string>;
  serverAuthModes: Record<string, SshAuthMode>;
  serverTransferProtocols: Record<string, TransferProtocolPref>;
  runtimeMode: "desktop" | "browser";
  thresholds: AlertThresholds;
  webAccess: WebAccessStatus | null;
  retention: RetentionStatus | null;
  fleetSearch: string;
  fleetTagFilter: string;
  workloadsState: WorkloadsState;
  updatesState: UpdatesState;
  busy: boolean;
  theme: ThemePref;
  layoutWidth: LayoutWidthMode;
  sidebarMode: SidebarMode;
  timezone: TimezonePref;
  locale: string;
  processState: ProcessPanelState;
  containerState: ContainerPanelState;
  liveLogState: LiveLogState;
  updateSettings: AppUpdateSettings | null;
  updateResult: AppUpdateCheckResult | null;
  updateChecking: boolean;
  updateInstalling: boolean;
  lastBackupImport: WorkspaceBackupImportResult | null;
  backupBusy: boolean;
  edition: EditionInfo;
  extensions: ExtensionDescriptor[];
  uiExtensions: UiExtensionRegistry;
  proStatus: ProStatus | null;
  proWebhooks: ProWebhook[];
  proLastExport: AuditExportResult | null;
  detachedPanes: DetachedPaneInfo[];
}

export interface RouterActions {
  render: () => void;
  renderBody: (fromBackground?: boolean) => void;
  navigate: (view: ViewId, serverId?: string, focusTarget?: CoreFocusTarget | null) => void;
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  setTheme: (theme: ThemePref) => void;
  setLayoutWidth: (mode: LayoutWidthMode) => void;
  openProUrl: () => Promise<void>;
  openAddModal: (tab?: AddServerTab) => void;
  quickImportHost: (draft: ServerImportDraft) => Promise<void>;
  importAllDiscovered: (hosts: DiscoveredSshHost[]) => Promise<void>;
  connect: (p: ServerProfile) => void;
  disconnect: (p: ServerProfile) => void;
  loadFleet: () => Promise<void>;
  loadDetail: (id: string) => Promise<void>;
  loadSettings: () => Promise<void>;
  loadWorkspacePrefs?: () => Promise<void>;
  loadTunnels: () => Promise<void>;
  loadDiagnostics: (id: string) => Promise<void>;
  openRemoteDir: (id: string, path: string) => Promise<void>;
  downloadRemoteFile: (id: string, path: string) => Promise<void>;
  loadAccessExtras: (id: string, refresh: boolean) => Promise<void>;
  loadLogs: (serverId: string, item: WorkloadItem) => Promise<void>;
  previewAction: (p: ServerProfile, kind: string, targets: string[]) => Promise<void>;
  cancelPlan: (plan: ChangePlan) => Promise<void>;
  approvePlan: (plan: ChangePlan) => Promise<void>;
  installHelper: (p: ServerProfile) => Promise<void>;
  attachTerminal: (info: TerminalSessionInfo) => void;
  detachPane: (pane: DetachedPaneKind, serverId: string, extra?: { targetKind?: string; targetId?: string; runtime?: string }) => Promise<void>;
  focusDetachedPane: (label: string) => Promise<void>;
  dockDetachedPane: (label: string) => Promise<void>;
  onServerDeleted: () => void;
}

export const toExtraHost = (ctx: RouterContext, act: RouterActions): appOpsExtra.ExtraOpsHost => ({
  ctx,
  flash: act.flash,
  renderBody: act.renderBody,
  navigate: act.navigate,
  loadDiagnostics: act.loadDiagnostics,
  attachTerminal: act.attachTerminal,
});

export function createInitialContext(theme: ThemePref, timezone: TimezonePref = "local", locale = "en"): RouterContext {
  return {
    view: "fleet",
    serverId: null,
    fleet: [],
    discoveredHosts: [],
    detail: null,
    plans: new Map<string, ChangePlan>(),
    helperStatus: null,
    helperLoading: false,
    helperBusy: false,
    helperSelected: [],
    helperAllowSshdPqKex: false,
    helperResult: null,
    accessDraft: null,
    checks: null,
    localProbeResult: null,
    localProbeUrl: null,
    localProbeBusy: false,
    tunnels: [],
    hostDiag: null,
    diagLoading: false,
    networkPortFilter: "",
    scheduleFirewall: null,
    scheduleLoading: false,
    scheduleTab: "firewall",
    sshAgentReport: null,
    sshAgentLoading: false,
    tunnelPresets: [],
    rdpProfiles: [],
    rdpSessions: [],
    assets: [],
    assetSuggestions: [],
    assetsLoadError: null,
    schemaBackups: [],
    schemaBackupsLoadError: null,
    rdpFormOpen: false,
    rdpEditingId: null,
    identities: [],
    clientKex: null,
    preferProgramFilesOpenSsh: false,
    terminalFontSize: 14,
    metricRange: "1h",
    metricHistory: null,
    metricHistoryLoading: false,
    filesLoading: false,
    commanderState: createInitialCommanderState(),
    commanderClassicTab: loadStoredCommanderClassicTab(),
    serverTags: {},
    serverAuthModes: {},
    serverTransferProtocols: {},
    runtimeMode: "desktop",
    thresholds: { ...DEFAULT_THRESHOLDS },
    webAccess: null,
    retention: null,
    fleetSearch: "",
    fleetTagFilter: "",
    workloadsState: { subtab: "all", filter: "all", search: "", openIds: new Set<string>(), logsByTarget: {} },
    updatesState: { group: "security", selected: [], search: "" },
    busy: false,
    theme,
    layoutWidth: loadStoredLayoutWidth(),
    sidebarMode: loadStoredSidebarMode(),
    timezone,
    locale,
    processState: createInitialProcessState(),
    containerState: createInitialContainerState(),
    liveLogState: createInitialLiveLogState(),
    updateSettings: null,
    updateResult: null,
    updateChecking: false,
    updateInstalling: false,
    lastBackupImport: null,
    backupBusy: false,
    edition: FALLBACK_EDITION_INFO,
    extensions: [],
    uiExtensions: UiExtensionRegistry.empty(),
    proStatus: null,
    proWebhooks: [],
    proLastExport: null,
    detachedPanes: [],
  };
}

export function resetServerContext(ctx: RouterContext, serverId: string): void {
  const active = ctx.liveLogState.active;
  if (active && ctx.liveLogState.closedReason === null) {
    const ownedByDetached = ctx.detachedPanes.some(
      (p) => p.pane === "logs" && p.serverId === active.serverId && (!p.targetId || p.targetId === active.targetId),
    );
    if (!ownedByDetached) {
      void api.stopLogStream(active.streamId).catch(() => {});
    }
  }
  ctx.serverId = serverId;
  ctx.detail = null;
  ctx.helperStatus = null;
  ctx.helperLoading = false;
  ctx.helperBusy = false;
  ctx.helperSelected = [];
  ctx.helperAllowSshdPqKex = false;
  ctx.helperResult = null;
  ctx.accessDraft = null;
  ctx.checks = null;
  ctx.localProbeResult = null;
  ctx.localProbeUrl = null;
  ctx.localProbeBusy = false;
  ctx.hostDiag = null;
  ctx.diagLoading = false;
  ctx.networkPortFilter = "";
  ctx.scheduleFirewall = null;
  ctx.scheduleLoading = false;
  ctx.filesLoading = false;
  ctx.commanderState.inlinePreview = null;
  ctx.metricHistory = null;
  ctx.metricHistoryLoading = false;
  ctx.workloadsState = { subtab: "all", filter: "all", search: "", openIds: new Set<string>(), logsByTarget: {} };
  ctx.updatesState = { group: "security", selected: [], search: "" };
  ctx.processState = createInitialProcessState();
  ctx.containerState = createInitialContainerState();
  ctx.liveLogState = createInitialLiveLogState();
}
