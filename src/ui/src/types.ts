import type { ServerSshOptions, SshAuthMode, SshdKexPosture, TransferProtocolPref } from "./types-wave3";

export interface ServerAccess {
  view: boolean;
  guidedActions: boolean;
  interactiveShell: boolean;
}

export interface VerifiedTarget {
  hostKey: string;
  machineId: string;
  account: string;
  endpoint: string;
}

export interface DirectSshConfig {
  host: string;
  user: string;
  port: number;
  identityFile?: string | null;
  proxyJump?: string | null;
}

export interface ServerProfile {
  id: string;
  displayName: string;
  alias: string;
  generation: number;
  policyRevision: number;
  access: ServerAccess;
  target: VerifiedTarget | null;
  direct?: DirectSshConfig | null;
  notes?: string | null;
  sshOptions?: ServerSshOptions;
  authMode?: SshAuthMode;
  transferProtocol?: TransferProtocolPref;
}

export interface DiscoveredSshHost {
  alias: string;
  hostName: string | null;
  user: string | null;
  port: number | null;
  identityFile: string | null;
  proxyJump?: string | null;
  sourceFile: string;
  hostKeyStatus: "pinned" | "missing" | "hashed";
  alreadyRegistered: boolean;
  managedBySshbay?: boolean;
}

export interface ServerImportDraft {
  displayName: string;
  alias: string;
  direct?: DirectSshConfig | null;
  tag?: string;
  interactiveShell?: boolean;
  notes?: string | null;
  sshOptions?: ServerSshOptions;
  authMode?: SshAuthMode;
  transferProtocol?: TransferProtocolPref;
}

export interface ImportServersResult {
  imported: ServerProfile[];
  skipped: { alias: string; reason: string }[];
}

export interface ConnectionState {
  state: "disconnected" | "connecting" | "connected" | "unavailable";
  revision: string | null;
  hostKey: string | null;
  account: string | null;
  endpoint: string | null;
  diagnostic: string | null;
  diagnosticDetail: string | null;
}

export interface LinuxIdentity {
  machineId: string;
  bootId: string;
  account: string;
  hostname: string;
  observedAt: string;
  receivedAt: string;
  hostKey: string;
}

export interface DiskSample {
  mount: string;
  totalBytes: number;
  availableBytes: number;
  usedPercent: number;
  totalInodes: number | null;
  availableInodes: number | null;
  inodePercent: number | null;
}

export interface MetricsSample {
  identity: LinuxIdentity;
  cpuPercent: number | null;
  memoryPercent: number | null;
  diskPercent: number | null;
  uptimeSeconds: number | null;
  memoryTotalBytes: number | null;
  memoryAvailableBytes: number | null;
  load1: number | null;
  cpus: number | null;
  rebootRequired: boolean | null;
  cpuState: string;
  memoryState: string;
  diskState: string;
  uptimeState: string;
  disks: DiskSample[];
}

export interface WorkloadItem {
  id: string;
  name: string;
  kind: "systemd" | "container" | "pm2";
  owner: string;
  runtime: string;
  health: string;
  restarts: number | null;
  guidedRestart: boolean;
  detail: string;
}

export interface WorkloadsSample {
  identity: LinuxIdentity;
  systemdState: string;
  dockerState: string;
  pm2State: string;
  items: WorkloadItem[];
}

export type PackageEligibilityState =
  | "installable"
  | "phased"
  | "held"
  | "pinnedBlocked"
  | "requiresRemoval"
  | "dependencyConflict"
  | "unverified";

export interface PackageItem {
  name: string;
  installed: string;
  candidate: string | null;
  category: "security" | "ubuntu" | "vendor" | "held" | "unknown";
  origin: string;
  eligible: boolean;
  eligibilityState?: PackageEligibilityState;
  reason: string;
}

export interface UpdatesSample {
  identity: LinuxIdentity;
  state: string;
  indexUpdatedAt: string | null;
  automaticUpdates: string;
  constraints: string;
  items: PackageItem[];
}

export interface LiveServerSnapshot {
  profile: ServerProfile;
  connection: ConnectionState;
  metrics: MetricsSample | null;
  workloads: WorkloadsSample | null;
  updates: UpdatesSample | null;
  cpuHistory: (number | null)[];
  memoryHistory: (number | null)[];
  diskHistory: (number | null)[];
  errors: Record<string, string>;
}

export interface ProductionCapabilities {
  allowedServices: string[];
  aptRefresh: boolean;
  packageUpdate: boolean;
  maxPackagesPerOperation: number;
  policyHash: string;
  capabilityVersion?: number;
  features?: string[];
  allowedLocalProbes?: string[];
  sshdPqKexDropIn?: boolean;
  sshdKex?: SshdKexPosture | null;
}

export interface PackageChange {
  name: string;
  installedVersion: string | null;
  candidateVersion: string | null;
  effect: string;
  held: boolean;
  exclusions: string[];
}

export interface WorkloadChange {
  id: string;
  owner: string;
  identity: string;
  imageDigest: string | null;
  dependencies: string[];
}

export interface ChangePlan {
  id: string;
  operationId: string;
  serverId: string;
  generation: number;
  policyRevision: number;
  displayName: string;
  alias: string;
  endpoint: string;
  account: string;
  hostKey: string;
  machineId: string;
  kind: "aptRefresh" | "serviceRestart" | "packageUpdate" | "configureSshdPqKex";
  targets: string[];
  manifestHash: string;
  expiresAt: string;
  executable: boolean;
  status: string;
  blockers: string[];
  impact: string[];
  preconditions: string[];
  verification: string[];
  recovery: string;
  packages: PackageChange[];
  workload: WorkloadChange | null;
  executionDescription: string;
  adapterVersion: string;
  evidenceRevision: string;
}

export interface OperationEvent {
  status: string;
  occurredAt: string;
  detail: string;
}

export interface ChangeOperation {
  id: string;
  planId: string;
  serverId: string;
  generation: number;
  policyRevision: number;
  displayName: string;
  alias: string;
  endpoint: string;
  account: string;
  hostKey: string;
  kind: string;
  targets: string[];
  status: string;
  updatedAt: string;
  events: OperationEvent[];
}

export interface ServerDetailPayload {
  snapshot: LiveServerSnapshot;
  capabilities: ProductionCapabilities | null;
  operations: ChangeOperation[];
}

export interface WorkloadLogs {
  targetId: string;
  kind: string;
  source: string;
  truncated: boolean;
  observedAt: string;
  lines: string[];
}

export interface ProductionHelperStatus {
  installed: boolean;
  allowedServices: string[];
  candidateServices: string[];
  aptRefresh: boolean;
  packageUpdate: boolean;
  maxPackagesPerOperation: number;
  policyHash: string | null;
  distroId?: string | null;
  distroPretty?: string | null;
  ubuntuSupported?: boolean;
  setupCommand?: string;
  setupCommandPwsh?: string;
  uninstallCommand?: string;
  localBundleSha256?: string | null;
  remoteBundleSha256?: string | null;
  driftState?: "upToDate" | "updateAvailable" | "unknown" | string;
  preferProgramFilesOpenSsh?: boolean;
  sshdPqKexDropIn?: boolean;
}

export interface ProductionHelperInstallResult {
  installed: boolean;
  requiresInteractiveSudo: boolean;
  command: string | null;
  allowedServices: string[];
  detail: string;
}

export interface TerminalSessionInfo {
  sessionId: string;
  serverId: string;
  displayName: string;
  alias: string;
  account: string;
  endpoint: string;
  closeOnExit?: "always" | "cleanOnly" | "keep" | string;
  interactiveAuth?: boolean;
}

export interface HealthEndpoint {
  id: string;
  name: string;
  url: string;
  workloadId: string | null;
  expectedStatus: number;
  timeoutMs: number;
  lastOutcome: string | null;
  lastStatusCode: number | null;
  lastDurationMs: number | null;
  lastCheckedAt: string | null;
  lastDetail: string | null;
}

export interface RecoveryAttestation {
  id: string;
  workloadId: string;
  coverage: string;
  artifactReference: string;
  backupAt: string;
  restoreTestResult: "notTested" | "passed" | "failed";
}

export interface ServerChecksDoc {
  revision: number;
  endpoints: HealthEndpoint[];
  recovery: RecoveryAttestation[];
}

export interface RetentionStatus {
  rawMetricHours: number;
  minuteAggregateDays: number;
  operationDays: number;
  cleanupIntervalMinutes: number;
  state: string;
  lastCleanupAt: string | null;
  rawSamples: number;
  minuteBuckets: number;
  walReclaimed: boolean;
  permanentReplayMarkers: boolean;
}

export interface WebAccessStatus {
  enabled: boolean;
  running: boolean;
  configuredPort: number;
  activePort: number | null;
  bindAddress: string;
  url: string | null;
  token: string | null;
  connectedClients: number;
  lastError: string | null;
}

export interface TunnelInfo {
  id: string;
  serverId: string;
  displayName: string;
  alias: string;
  bindHost?: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  mode?: "local" | "remote" | "dynamic";
  label: string;
  active: boolean;
}

export interface ListeningPort {
  proto: string;
  address: string;
  port: string;
  state: string;
}

export interface ProcessStat {
  pid: number;
  user: string;
  cpuPercent: number;
  memPercent: number;
  command: string;
}

export interface ContainerStat {
  name: string;
  cpuPercent: string;
  memUsage: string;
  memPercent: string;
  netIo: string;
}

export interface HostDiagnostics {
  observedAt: string;
  firewall: string;
  sessions: string[];
  ports: ListeningPort[];
  topProcesses: ProcessStat[];
  containerStats: ContainerStat[];
}

export interface RemoteFileEntry {
  name: string;
  path: string;
  kind: "dir" | "file" | "link";
  size: number;
  mode: string;
  modifiedAt: string | null;
}

export interface RemoteDirListing {
  path: string;
  parent: string | null;
  truncated: boolean;
  entries: RemoteFileEntry[];
}

export interface RemoteFilePreview {
  path: string;
  size: number;
  truncated: boolean;
  binary: boolean;
  content: string;
}

export interface CommandSnippet {
  id: string;
  title: string;
  category: string;
  command: string;
  builtin: boolean;
}

export type MetricRange = "1h" | "24h" | "7d" | "30d" | "90d";

export interface MetricPoint {
  at: string;
  cpu: number | null;
  memory: number | null;
  disk: number | null;
  samples: number;
}

export interface MetricSeriesSummary {
  latest: number | null;
  avg: number | null;
  peak: number | null;
}

export interface MetricHistoryResponse {
  range: MetricRange;
  bucketMinutes: number;
  points: MetricPoint[];
  cpu: MetricSeriesSummary;
  memory: MetricSeriesSummary;
  disk: MetricSeriesSummary;
}

export interface TunnelPreset {
  id: string;
  serverId: string;
  label: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  mode?: "local" | "remote" | "dynamic";
}

export interface AlertThresholds {
  cpuPercent: number;
  memoryPercent: number;
  diskPercent: number;
}

export * from "./types-extra";
