export interface ExtensionDescriptor {
  id: string;
  name: string;
  version: string;
  capabilities: unknown;
}

export interface ProStatus {
  licensed: boolean;
  tier: string | null;
  email: string | null;
  licenseId: string | null;
  expiresAt: string | null;
  retentionDays: number;
  features: string[];
  statusNote?: string | null;
}

export interface ProWebhook {
  id: string;
  name: string;
  provider: "discord" | "slack" | "telegram" | "ntfy" | "generic";
  maskedUrl: string;
  chatId: string;
  hasSecret: boolean;
  enabled: boolean;
  lastStatus: string | null;
  lastSentAt: string | null;
  lastDetail: string | null;
}

export interface AuditExportResult {
  format: "json" | "csv";
  filename: string;
  content: string;
  sha256: string;
  operationCount: number;
  exportedAt: string;
}

export interface EditionInfo {
  edition: "open-source" | "pro";
  editionName: string;
  license: string;
  version: string;
  proUrl: string;
  isPlaceholderUrl: boolean;
}

export type TunnelMode = "local" | "remote" | "dynamic";

export type TimezonePref = "local" | "utc";

export interface SshConnectionDiagnostic {
  reachable: boolean;
  latencyMs: number | null;
  resolvedAccount: string | null;
  resolvedEndpoint: string | null;
  knownHostsStatus: string;
  agentAvailable: boolean;
  agentKeyCount: number;
  distroId: string | null;
  distroPretty: string | null;
  ubuntuSupported: boolean;
  detail: string;
  remediation: string | null;
}

export interface RemoteFileDownloadResult {
  remotePath: string;
  savedPath: string;
  size: number;
  sha256: string;
}

export interface WorkspaceBackupImportResult {
  serversImported: number;
  serversSkipped: number;
  snippetsImported: number;
  presetsImported: number;
  rdpProfilesImported?: number;
  strippedSecretFields: number;
}

export interface AppUpdateSettings {
  autoCheckUpdates: boolean;
  currentVersion: string;
  lastCheckedAt: string | null;
  endpoint: string;
}

export interface AppUpdateCheckResult {
  status: "up-to-date" | "available" | "unavailable";
  available: boolean;
  currentVersion: string;
  latestVersion: string | null;
  publishedAt: string | null;
  notes: string | null;
  detail: string;
}

export interface ProcessDetail {
  pid: number;
  ppid: number;
  user: string;
  state: string;
  cpuPercent: number;
  memPercent: number;
  rssKb: number;
  elapsed: string;
  command: string;
  cmdline: string;
  cgroup: string;
  sockets: string[];
  protected: boolean;
  protectedReason: string | null;
  startTime?: string | null;
}

export interface LocalProbeResult {
  url: string;
  status: number | null;
  ok: boolean;
  latencyMs: number;
  detail: string;
  bodyPreview?: string;
}

export interface ProcessSignalResult {
  pid: number;
  action: string;
  signal: string;
  detail: string;
}

export interface ContainerItem {
  id: string;
  name: string;
  runtime: "docker" | "podman" | string;
  image: string;
  state: string;
  status: string;
  ports: string;
  createdAt: string;
  composeProject: string;
}

export interface ComposeStackItem {
  name: string;
  runtime: string;
  services: number;
  running: number;
  status: string;
  workingDir?: string | null;
  externalManager?: string | null;
}

export interface LogStreamInfo {
  streamId: string;
  serverId: string;
  kind: "systemd" | "container" | string;
  targetId: string;
  runtime?: string | null;
}

export interface SystemdTimerItem {
  unit: string;
  activates: string;
  nextRun: string;
  lastRun: string;
  left: string;
}

export interface CronJobItem {
  source: string;
  schedule: string;
  user: string;
  command: string;
}

export interface FirewallRuleItem {
  index: number;
  to: string;
  action: string;
  from: string;
  comment: string;
}

export interface FirewallPosture {
  backend: string;
  status: string;
  defaultIncoming: string;
  defaultOutgoing: string;
  rules: FirewallRuleItem[];
}

export interface SystemScheduleFirewallReport {
  observedAt: string;
  timers: SystemdTimerItem[];
  cronJobs: CronJobItem[];
  firewall: FirewallPosture;
}

export interface SshAgentKeyInfo {
  keyType: string;
  fingerprint: string;
  comment: string;
}

export interface SshAgentInspectResult {
  status: "available" | "empty" | "unavailable" | string;
  detail: string;
  keys: SshAgentKeyInfo[];
}

export interface ContainerImageItem {
  id: string;
  repository: string;
  tag: string;
  size: string;
  createdSince: string;
  runtime: string;
}

export interface ContainerVolumeItem {
  name: string;
  driver: string;
  mountpoint: string;
  runtime: string;
}

export interface ContainerNetworkItem {
  id: string;
  name: string;
  driver: string;
  scope: string;
  runtime: string;
}

export interface ContainerInventory {
  observedAt: string;
  runtimes: string[];
  containers: ContainerItem[];
  stacks: ComposeStackItem[];
  images: ContainerImageItem[];
  volumes: ContainerVolumeItem[];
  networks: ContainerNetworkItem[];
}

export interface ContainerInspect {
  id: string;
  name: string;
  runtime: string;
  image: string;
  state: string;
  restartPolicy: string;
  createdAt: string;
  ports: string[];
  mounts: string[];
  networks: string[];
  env: string[];
}

export interface ContainerLogs {
  containerId: string;
  runtime: string;
  tail: number;
  timestamps: boolean;
  observedAt: string;
  lines: string[];
}

export interface RdpProfile {
  id: string;
  name: string;
  bastionServerId: string | null;
  targetHost: string;
  targetPort: number;
  localPort: number;
  username: string | null;
  domain: string | null;
  screenMode: "windowed" | "fullscreen" | string;
  width: number;
  height: number;
  adminSession: boolean;
  clipboard: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface RdpProfileInput {
  name: string;
  bastionServerId: string | null;
  targetHost: string;
  targetPort: number;
  localPort: number;
  username: string | null;
  domain: string | null;
  screenMode: "windowed" | "fullscreen";
  width: number;
  height: number;
  adminSession: boolean;
  clipboard: boolean;
}

export interface RdpSessionInfo {
  sessionId: string;
  profileId: string;
  profileName: string;
  bastionServerId: string | null;
  bastionName: string | null;
  connectAddress: string;
  targetHost: string;
  targetPort: number;
  localPort: number | null;
  tunnelId: string | null;
  pid: number | null;
  startedAt: string;
}
