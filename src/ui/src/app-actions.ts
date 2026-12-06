import { uxApi } from "./app-actions-ux";
import { SERVER_NAV, type ViewId } from "./chrome";
import type { DetachedPaneInfo, DetachedPaneKind } from "./detached-pane";
import { call } from "./ipc";
import type { PaletteItem } from "./palette";
import type {
  AlertThresholds,
  AppUpdateCheckResult,
  AppUpdateSettings,
  AuditExportResult,
  BackupSections,
  ChangeOperation,
  ChangePlan,
  ClientKexCapabilities,
  CommandSnippet,
  ContainerInspect,
  ContainerInventory,
  ContainerLogs,
  DirectSshConfig,
  DiscoveredLocalSshKey,
  DiscoveredSshHost,
  EditionInfo,
  ExtensionDescriptor,
  HostDiagnostics,
  IdentityKind,
  IdentityProfile,
  IdentityProfileInput,
  ImportServersResult,
  LiveServerSnapshot,
  LocalProbeResult,
  LogStreamInfo,
  MetricHistoryResponse,
  MetricRange,
  ProcessDetail,
  ProcessSignalResult,
  ProductionHelperInstallResult,
  ProductionHelperStatus,
  ProStatus,
  ProWebhook,
  PuttyDiscoveryResult,
  RdpProfile,
  RdpProfileInput,
  RdpSessionInfo,
  RecoveryAttestation,
  RemoteDirListing,
  RemoteFileDownloadResult,
  RemoteFilePreview,
  RetentionStatus,
  ServerAccess,
  ServerChecksDoc,
  ServerDetailPayload,
  ServerImportDraft,
  ServerProfile,
  ServerSshOptions,
  SshAddKeyResult,
  SshAgentInspectResult,
  SshAuthMode,
  SshConnectionDiagnostic,
  SystemScheduleFirewallReport,
  TerminalSessionInfo,
  TimezonePref,
  TransferProtocolPref,
  TunnelInfo,
  TunnelMode,
  TunnelPreset,
  UiPrefsPayload,
  WakeOnLanResult,
  WebAccessStatus,
  WorkloadItem,
  WorkloadLogs,
  WorkspaceBackupImportResult,
} from "./types";

export const DEFAULT_THRESHOLDS: AlertThresholds = {
  cpuPercent: 90,
  memoryPercent: 90,
  diskPercent: 85,
};

export async function copyTextSafe(text: string): Promise<boolean> {
  try {
    if (!navigator.clipboard?.writeText) return false;
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

export const api = {
  listFleet: () => call<LiveServerSnapshot[]>("list_fleet"),
  listSshAliases: () => call<string[]>("list_ssh_aliases"),
  discoverSshHosts: () => call<DiscoveredSshHost[]>("discover_ssh_hosts"),
  testSshConnection: (alias: string, direct?: DirectSshConfig | null, authMode?: SshAuthMode) =>
    call<SshConnectionDiagnostic>("test_ssh_connection", {
      alias,
      ...(direct ? { direct } : {}),
      ...(authMode ? { authMode } : {}),
    }),
  addServer: (
    displayName: string,
    alias: string,
    direct?: DirectSshConfig | null,
    tag?: string,
    interactiveShell?: boolean,
    notes?: string | null,
    sshOptions?: ServerSshOptions,
  ) =>
    call<ServerProfile>("add_server", {
      displayName,
      alias,
      ...(direct ? { direct } : {}),
      ...(tag ? { tag } : {}),
      ...(interactiveShell ? { interactiveShell: true } : {}),
      ...(notes !== undefined ? { notes } : {}),
      ...(sshOptions ? { sshOptions } : {}),
    }),
  importServers: (items: ServerImportDraft[]) => call<ImportServersResult>("import_servers", { items }),
  editServer: (
    p: ServerProfile,
    displayName: string,
    alias: string,
    direct?: DirectSshConfig | null,
    notes?: string | null,
    sshOptions?: ServerSshOptions,
  ) =>
    call<ServerProfile>("edit_server", {
      serverId: p.id,
      generation: p.generation,
      displayName,
      alias,
      ...(direct ? { direct } : {}),
      ...(notes !== undefined ? { notes } : {}),
      ...(sshOptions ? { sshOptions } : {}),
    }),
  deleteServer: (p: ServerProfile) => call("delete_server", { serverId: p.id, generation: p.generation }),
  setAccess: (p: ServerProfile, access: ServerAccess) =>
    call("set_access", { serverId: p.id, generation: p.generation, policyRevision: p.policyRevision, access }),
  connectServer: (p: ServerProfile) => call("connect_server", { serverId: p.id, generation: p.generation }),
  disconnectServer: (serverId: string) => call("disconnect_server", { serverId }),
  refreshServer: (serverId: string, opts?: { metrics?: boolean; workloads?: boolean; updates?: boolean }) =>
    call("refresh_server", { serverId, ...opts }),
  getServerDetail: (serverId: string) => call<ServerDetailPayload>("get_server_detail", { serverId }),
  readLogs: (serverId: string, item: WorkloadItem) =>
    call<WorkloadLogs>("read_workload_logs", { serverId, kind: item.kind, targetId: item.id, lines: 60 }),
  previewAction: (p: ServerProfile, kind: string, targets: string[]) =>
    call<ChangePlan>("preview_action", { serverId: p.id, generation: p.generation, kind, targets }),
  cancelAction: (plan: ChangePlan) =>
    call<ChangeOperation>("cancel_action", { serverId: plan.serverId, planId: plan.id, manifestHash: plan.manifestHash }),
  approveAction: (plan: ChangePlan) =>
    call<ChangeOperation>("approve_action", { serverId: plan.serverId, planId: plan.id, manifestHash: plan.manifestHash }),
  getHelper: (serverId: string, refresh: boolean) =>
    call<ProductionHelperStatus>("get_production_helper", { serverId, refresh }),
  installHelper: (p: ServerProfile, allowedServices: string[], allowSshdPqKex?: boolean) =>
    call<ProductionHelperInstallResult>("install_production_helper", {
      serverId: p.id,
      generation: p.generation,
      allowedServices,
      ...(allowSshdPqKex !== undefined ? { allowSshdPqKex } : {}),
    }),
  getChecks: (serverId: string) => call<ServerChecksDoc>("get_checks", { serverId }),
  addCheck: (serverId: string, name: string, url: string, expectedStatus: number) =>
    call<ServerChecksDoc>("add_check_endpoint", { serverId, name, url, expectedStatus }),
  removeCheck: (serverId: string, endpointId: string) =>
    call<ServerChecksDoc>("remove_check_endpoint", { serverId, endpointId }),
  runChecks: (serverId: string) => call<ServerChecksDoc>("run_checks", { serverId }),
  listTerminals: () => call<TerminalSessionInfo[]>("list_terminals"),
  getTerminalReplay: (sessionId: string) => call<{ sessionId: string; data: string; seq: number }>("get_terminal_replay", { sessionId }),
  openTerminal: (p: ServerProfile, cols: number, rows: number) =>
    call<TerminalSessionInfo>("open_terminal", { serverId: p.id, generation: p.generation, cols, rows }),
  writeTerminal: (sessionId: string, data: string) => call("terminal_write", { sessionId, data }),
  resizeTerminal: (sessionId: string, cols: number, rows: number) => call("terminal_resize", { sessionId, cols, rows }),
  closeTerminal: (sessionId: string) => call("close_terminal", { sessionId }),
  listDetachedPanes: () => call<DetachedPaneInfo[]>("list_detached_panes"),
  detachToolPane: (pane: DetachedPaneKind, serverId: string, extra?: { targetKind?: string; targetId?: string; runtime?: string }) =>
    call<DetachedPaneInfo>("detach_tool_pane", { pane, serverId, ...extra }),
  focusDetachedPane: (label: string) => call<{ focused: boolean }>("focus_detached_pane", { label }),
  dockToolPane: (label: string) => call<{ docked: boolean }>("dock_tool_pane", { label }),
  getWebAccess: () => call<WebAccessStatus>("get_web_access"),
  setWebAccess: (enabled: boolean, port: number) => call<WebAccessStatus>("set_web_access", { enabled, port }),
  rotateWebToken: () => call<WebAccessStatus>("rotate_web_access_token"),
  openWebInBrowser: () => call("open_web_access_in_browser"),
  getRetention: () => call<RetentionStatus>("get_retention"),
  listTunnels: (serverId?: string) => call<TunnelInfo[]>("list_tunnels", serverId ? { serverId } : {}),
  startTunnel: (serverId: string, localPort: number, remoteHost: string, remotePort: number, label: string, mode: TunnelMode = "local") =>
    call<TunnelInfo>("start_tunnel", { serverId, localPort, remoteHost, remotePort, label, mode }),
  stopTunnel: (tunnelId: string) => call("stop_tunnel", { tunnelId }),
  getMetricHistory: (serverId: string, range: MetricRange) =>
    call<MetricHistoryResponse>("get_metric_history", { serverId, range }),
  listTunnelPresets: (serverId?: string) => call<TunnelPreset[]>("list_tunnel_presets", serverId ? { serverId } : {}),
  saveTunnelPreset: (serverId: string, localPort: number, remoteHost: string, remotePort: number, label: string, mode: TunnelMode = "local") =>
    call<TunnelPreset>("save_tunnel_preset", { serverId, localPort, remoteHost, remotePort, label, mode }),
  deleteTunnelPreset: (id: string) => call("delete_tunnel_preset", { id }),
  saveRecovery: (serverId: string, recovery: RecoveryAttestation[]) =>
    call<ServerChecksDoc>("save_recovery", { serverId, recovery }),
  getHostDiagnostics: (serverId: string) => call<HostDiagnostics>("get_host_diagnostics", { serverId }),
  listRemoteDir: (serverId: string, path: string) => call<RemoteDirListing>("list_remote_dir", { serverId, path }),
  previewRemoteFile: (serverId: string, path: string) => call<RemoteFilePreview>("preview_remote_file", { serverId, path }),
  downloadRemoteFile: (serverId: string, path: string) => call<RemoteFileDownloadResult>("download_remote_file", { serverId, path }),
  setServerNotes: (serverId: string, notes: string) => call<ServerProfile>("set_server_notes", { serverId, notes }),
  setServerSshOptions: (serverId: string, options: ServerSshOptions) =>
    call<ServerProfile>("set_server_ssh_options", { serverId, ...options }),
  getServerAuthModes: () => call<Record<string, SshAuthMode>>("get_server_auth_modes"),
  setServerAuthMode: (serverId: string, authMode: SshAuthMode) =>
    call<{ serverId: string; authMode: SshAuthMode }>("set_server_auth_mode", { serverId, authMode }),
  getServerTransferProtocols: () => call<Record<string, TransferProtocolPref>>("get_server_transfer_protocols"),
  setServerTransferProtocol: (serverId: string, protocol: TransferProtocolPref) =>
    call<{ serverId: string; protocol: TransferProtocolPref }>("set_server_transfer_protocol", { serverId, protocol }),
  sendWakeOnLan: (serverId?: string, macAddress?: string) =>
    call<WakeOnLanResult>("send_wake_on_lan", { ...(serverId ? { serverId } : {}), ...(macAddress ? { macAddress } : {}) }),
  listIdentityProfiles: (kind?: IdentityKind) =>
    call<IdentityProfile[]>("list_identity_profiles", kind ? { kind } : {}),
  saveIdentityProfile: (input: IdentityProfileInput, id?: string) =>
    call<IdentityProfile>("save_identity_profile", id ? { id, ...input } : { ...input }),
  deleteIdentityProfile: (id: string) => call<{ deleted: boolean }>("delete_identity_profile", { id }),
  scanLocalSshKeys: () => call<DiscoveredLocalSshKey[]>("scan_local_ssh_keys"),
  browseSshKeyFile: () => call<{ path: string | null }>("browse_ssh_key_file"),
  sshAgentAddKey: (path: string) => call<SshAddKeyResult>("ssh_agent_add_key", { path }),
  openWindowsCredman: () => call<{ opened: boolean }>("open_windows_credman"),
  discoverPuttySessions: () => call<PuttyDiscoveryResult>("discover_putty_sessions"),
  getSshClientKexInfo: () => call<ClientKexCapabilities>("get_ssh_client_kex_info"),
  exportWorkspaceBackup: (sections?: BackupSections) =>
    call<Record<string, unknown>>("export_workspace_backup", sections ? { sections } : {}),
  importWorkspaceBackup: (payload: unknown, sections?: BackupSections, conflictMode: "skip" | "update" = "skip") =>
    call<WorkspaceBackupImportResult>("import_workspace_backup", { backup: payload, ...(sections ? { sections } : {}), conflictMode }),
  exportSnippetsCatalog: () => call<Record<string, unknown>>("export_snippets_catalog"),
  importSnippetsCatalog: (catalog: unknown, conflictMode: "skip" | "update" = "skip") =>
    call<WorkspaceBackupImportResult>("import_snippets_catalog", { catalog, conflictMode }),
  exportRdpCatalog: () => call<Record<string, unknown>>("export_rdp_catalog"),
  importRdpCatalog: (catalog: unknown, conflictMode: "skip" | "update" = "skip") =>
    call<WorkspaceBackupImportResult>("import_rdp_catalog", { catalog, conflictMode }),
  getUiPrefs: () => call<UiPrefsPayload>("get_ui_prefs"),
  setUiPrefs: (patch: Partial<UiPrefsPayload>) => call<UiPrefsPayload>("set_ui_prefs", patch),
  inspectProcess: (serverId: string, pid: number) =>
    call<ProcessDetail>("inspect_process", { serverId, pid }),
  signalProcess: (
    serverId: string,
    pid: number,
    action: "term" | "hup" | "kill" | "renice",
    niceValue?: number,
    generation?: number,
    expectedStartTime?: string,
  ) =>
    call<ProcessSignalResult>("signal_process", {
      serverId,
      pid,
      action,
      ...(niceValue !== undefined ? { niceValue } : {}),
      ...(generation !== undefined ? { generation } : {}),
      ...(expectedStartTime ? { expectedStartTime } : {}),
    }),
  listContainers: (serverId: string) => call<ContainerInventory>("list_containers", { serverId }),
  inspectContainer: (serverId: string, runtime: string, containerId: string) =>
    call<ContainerInspect>("inspect_container", { serverId, runtime, containerId }),
  readContainerLogs: (serverId: string, runtime: string, containerId: string, tail: number, timestamps: boolean) =>
    call<ContainerLogs>("read_container_logs", { serverId, runtime, containerId, tail, timestamps }),
  containerAction: (
    serverId: string,
    runtime: string,
    containerId: string,
    action: string,
    generation?: number,
  ) =>
    call("container_action", {
      serverId,
      runtime,
      containerId,
      action,
      ...(generation !== undefined ? { generation } : {}),
    }),
  runLocalProbe: (serverId: string, url: string) =>
    call<LocalProbeResult>("run_local_probe", { serverId, url }),
  openContainerExec: (serverId: string, generation: number, runtime: string, containerId: string) =>
    call<TerminalSessionInfo>("open_container_exec", { serverId, generation, runtime, containerId, cols: 110, rows: 32 }),
  listLogStreams: () => call<LogStreamInfo[]>("list_log_streams"),
  startLogStream: (serverId: string, kind: "systemd" | "container", targetId: string, runtime?: string, tail = 80) =>
    call<LogStreamInfo>("start_log_stream", { serverId, kind, targetId, ...(runtime ? { runtime } : {}), tail }),
  stopLogStream: (streamId: string) => call<{ stopped: boolean }>("stop_log_stream", { streamId }),
  composeStackAction: (
    serverId: string,
    runtime: string,
    project: string,
    action: "up" | "restart" | "down",
    workingDir?: string | null,
    generation?: number,
  ) =>
    call<{ ok: boolean; detail?: string }>("compose_stack_action", {
      serverId,
      runtime,
      project,
      action,
      ...(workingDir ? { workingDir } : {}),
      ...(generation !== undefined ? { generation } : {}),
    }),
  getSystemScheduleFirewall: (serverId: string) =>
    call<SystemScheduleFirewallReport>("get_system_schedule_firewall", { serverId }),
  inspectSshAgentKeys: () => call<SshAgentInspectResult>("inspect_ssh_agent_keys"),
  listRdpProfiles: (bastionServerId?: string) =>
    call<RdpProfile[]>("list_rdp_profiles", bastionServerId ? { bastionServerId } : {}),
  saveRdpProfile: (input: RdpProfileInput, id?: string) =>
    call<RdpProfile>("save_rdp_profile", id ? { id, ...input } : { ...input }),
  deleteRdpProfile: (id: string) => call<{ deleted: boolean }>("delete_rdp_profile", { id }),
  listRdpSessions: () => call<RdpSessionInfo[]>("list_rdp_sessions"),
  launchRdpSession: (profileId: string) => call<RdpSessionInfo>("launch_rdp_session", { profileId }),
  focusRdpSession: (sessionId: string) => call<{ focused: boolean }>("focus_rdp_session", { sessionId }),
  disconnectRdpSession: (sessionId: string) =>
    call<{ disconnected: boolean }>("disconnect_rdp_session", { sessionId }),
  getUpdateSettings: () => call<AppUpdateSettings>("get_update_settings"),
  setUpdateSettings: (autoCheckUpdates: boolean) => call<AppUpdateSettings>("set_update_settings", { autoCheckUpdates }),
  checkAppUpdate: () => call<AppUpdateCheckResult>("check_app_update"),
  installAppUpdate: () => call<{ installed: boolean; restarting?: boolean; detail?: string }>("install_app_update"),
  listSnippets: () => call<CommandSnippet[]>("list_snippets"),
  saveSnippet: (title: string, category: string, command: string) =>
    call<CommandSnippet>("save_snippet", { title, category, command }),
  deleteSnippet: (id: string) => call("delete_snippet", { id }),
  getThresholds: () => call<AlertThresholds>("get_alert_thresholds"),
  setThresholds: (t: AlertThresholds) => call<AlertThresholds>("set_alert_thresholds", { ...t }),
  listTags: () => call<Record<string, string>>("list_server_tags"),
  setTag: (serverId: string, tag: string) => call<Record<string, string>>("set_server_tag", { serverId, tag }),
  getEditionInfo: () => call<EditionInfo>("get_edition_info"),
  openExternalLink: (key: "pro") => call<{ opened: boolean; url: string }>("open_external_link", { key }),
  getExtensions: () => call<ExtensionDescriptor[]>("get_extensions"),
  proGetStatus: () => call<ProStatus>("pro_get_status"),
  proActivateLicense: (key: string) => call<ProStatus>("pro_activate_license", { key }),
  proDeactivateLicense: () => call<ProStatus>("pro_deactivate_license"),
  proListWebhooks: () => call<ProWebhook[]>("pro_list_webhooks"),
  proAddWebhook: (name: string, provider: string, url: string, chatId: string, secret: string) =>
    call<ProWebhook>("pro_add_webhook", { name, provider, url, chatId, secret }),
  proToggleWebhook: (id: string, enabled: boolean) => call("pro_toggle_webhook", { id, enabled }),
  proDeleteWebhook: (id: string) => call("pro_delete_webhook", { id }),
  proTestWebhook: (id: string) => call<ProWebhook>("pro_test_webhook", { id }),
  proExportAudit: (format: "json" | "csv", serverId?: string) =>
    call<AuditExportResult>("pro_export_audit", { format, serverId: serverId ?? null }),
  ...uxApi,
};

export function buildPaletteItems(
  fleet: LiveServerSnapshot[],
  activeServer: LiveServerSnapshot | null,
  tags: Record<string, string>,
  actions: {
    navigate: (view: ViewId, serverId?: string) => void;
    addServer: () => void;
    toggleTheme: () => void;
    launchRdp?: (profileId: string) => void;
  },
  rdpProfiles: RdpProfile[] = [],
): PaletteItem[] {
  const items: PaletteItem[] = [
    { id: "go-fleet", label: "All servers", hint: "Fleet overview", run: () => actions.navigate("fleet") },
    { id: "go-pro", label: "Explore SSHBay Pro", hint: "Edition comparison & planned Pro features", run: () => actions.navigate("pro") },
    { id: "go-settings", label: "Settings", hint: "Web access, alerts, theme", run: () => actions.navigate("settings") },
    { id: "add-server", label: "Add server", hint: "From ~/.ssh/config", run: actions.addServer },
    { id: "toggle-theme", label: "Switch dark / light theme", hint: "Appearance", run: actions.toggleTheme },
  ];

  if (activeServer) {
    for (const nav of SERVER_NAV) {
      items.push({
        id: `nav-${nav.id}`,
        label: `${activeServer.profile.displayName} → ${nav.label}`,
        hint: activeServer.profile.alias,
        run: () => actions.navigate(nav.id, activeServer.profile.id),
      });
    }
  }

  for (const s of fleet) {
    const tag = tags[s.profile.id];
    items.push({
      id: `srv-${s.profile.id}`,
      label: `Open ${s.profile.displayName}`,
      hint: [s.profile.alias, tag, s.connection.state].filter(Boolean).join(" · "),
      run: () => actions.navigate("overview", s.profile.id),
    });
  }

  if (actions.launchRdp) {
    const runLaunch = actions.launchRdp;
    for (const r of rdpProfiles) {
      const bastion = r.bastionServerId ? fleet.find((s) => s.profile.id === r.bastionServerId) : null;
      const via = bastion ? `SSH -L via ${bastion.profile.alias}` : "Direct RDP";
      items.push({
        id: `rdp-${r.id}`,
        label: `Launch RDP: ${r.name}`,
        hint: `${via} · ${r.targetHost}:${r.targetPort}`,
        run: () => runLaunch(r.id),
      });
    }
  }
  return items;
}

export function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
