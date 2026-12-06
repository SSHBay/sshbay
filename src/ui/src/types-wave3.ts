export * from "./types-assets";

export type CloseOnExitPolicy = "always" | "cleanOnly" | "keep";

export type SshAuthMode = "auto" | "publicKey" | "agent" | "password" | "keyboardInteractive";

export type TransferProtocolPref = "autoSftp" | "sftpOnly" | "legacyScp";

export type LayoutWidthMode = "comfortable" | "wide" | "full";

export type SidebarMode = "pinned" | "collapsed";

export interface ServerSshOptions {
  closeOnExit: CloseOnExitPolicy;
  keepaliveInterval: number;
  defaultRemoteDir?: string | null;
  macAddress?: string | null;
  identityProfileId?: string | null;
}

export type IdentityKind = "ssh" | "rdp";

export interface IdentityProfile {
  id: string;
  name: string;
  kind: IdentityKind;
  username: string | null;
  domain: string | null;
  identityFile: string | null;
  keyFingerprint: string | null;
  authMode: string;
  createdAt: string;
  updatedAt: string;
}

export interface IdentityProfileInput {
  name: string;
  kind: IdentityKind;
  username?: string | null;
  domain?: string | null;
  identityFile?: string | null;
  keyFingerprint?: string | null;
  authMode?: string | null;
}

export interface DiscoveredLocalSshKey {
  fileName: string;
  path: string;
  keyType: string | null;
  fingerprint: string | null;
  loadedInAgent: boolean;
}

export interface SshAddKeyResult {
  status: "loaded" | "promptOpened" | string;
  detail: string;
}

export interface PuttySessionCandidate {
  name: string;
  alias: string;
  host: string;
  user: string;
  port: number;
  keepaliveInterval: number;
  ppkNotice: boolean;
  agentFwdStripped: boolean;
}

export interface PuttySkippedSession {
  name: string;
  protocol: string;
}

export interface PuttyDiscoveryResult {
  sessions: PuttySessionCandidate[];
  skippedUnsupported: PuttySkippedSession[];
}

export interface WakeOnLanResult {
  macAddress: string;
  target: string;
  bytesSent: number;
}

export interface SshKexDiagnostic {
  status: "pqHybrid" | "classical" | "unknown" | string;
  algorithm: string | null;
  cause: "clientUnsupported" | "serverUnsupported" | "serverConfigOverride" | "unknown" | null;
  clientVersion: string | null;
  serverSshVersion: string | null;
  clientSupportsPq: boolean;
  clientPqAlgorithms: string[];
}

export interface SshdKexPosture {
  available: boolean;
  sshdVersion: string | null;
  status: "pqEnabled" | "classicalOnly" | "unknown" | string;
  reason: string | null;
  pqAlgorithms: string[];
  effectiveKex: string[];
}

export interface ClientKexCapabilities {
  clientPath: string;
  clientVersion: string | null;
  supportedKex: string[];
  pqAlgorithms: string[];
  supportsPqHybrid: boolean;
  preferProgramFiles?: boolean;
  activeSource?: string;
  programFilesVerified?: boolean;
  verificationDetail?: string;
}

export interface BackupSections {
  servers: boolean;
  identities: boolean;
  rdpProfiles: boolean;
  assets?: boolean;
  snippets: boolean;
  tunnelPresets: boolean;
  checksAndRecovery: boolean;
  commanderHotlist: boolean;
  uiAndThresholds: boolean;
}

export interface UiPrefsPayload {
  timezone: "local" | "utc";
  locale: string;
  theme?: "dark" | "light" | "system";
  themeExplicit?: boolean;
  terminalFontSize?: number;
  preferProgramFilesOpenSsh?: boolean;
  commanderClassicTab?: boolean;
  layoutWidth?: LayoutWidthMode;
  sidebarMode?: SidebarMode;
  commanderHotlist?: { label: string; path: string }[];
  customLocales?: Record<string, unknown>;
}

export type HostKeyVerificationMethod = "independent" | "tofu";

export interface HostKeyProbeResult {
  status: "unknown" | "pinned" | "mismatch" | "revoked" | string;
  endpoint: string;
  hostKeyAlias?: string | null;
  lookupHost: string;
  lookupPort: number;
  keyType: string;
  fingerprint: string;
  knownHostLine: string;
  existingFingerprints: string[];
  verificationMethod?: HostKeyVerificationMethod | string | null;
}

export interface PinHostKeyResult {
  pinned: boolean;
  fingerprint: string;
  verificationMethod: HostKeyVerificationMethod | string;
  exportedToOpenssh: boolean;
  lookupKey: string;
}

export interface RotateHostKeyResult {
  rotated: boolean;
  serverId: string;
  newGeneration: number;
  fingerprint: string;
  verificationMethod: HostKeyVerificationMethod | string;
  updatedOpensshKnownHosts: boolean;
}

export interface GeneratedSshKey {
  path: string;
  pubPath: string;
  keyType: string;
  publicKey: string;
  fingerprint: string;
}

export interface PreparedKeyAuthorization {
  keyPath: string;
  pubPath: string;
  keyType: string;
  publicKey: string;
  fingerprint: string;
  scriptPreview: string;
}

export interface AuthorizeKeyResult {
  sent: boolean;
  verified: boolean;
  fingerprint: string;
  detail: string;
}

export interface CredmanInspectResult {
  target: string;
  exists: boolean;
  username: string | null;
  wrongCredentialTypeGeneric: boolean;
  mistargetedWithPort: boolean;
  portTargetChecked: string | null;
  conflictingProfiles: string[];
  platformSupported: boolean;
}
