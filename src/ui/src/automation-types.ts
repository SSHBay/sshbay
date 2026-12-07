import { call } from "./ipc";

export type AutomationClientKind = "cli" | "mcp";

export type AutomationScope =
  | "read:inventory"
  | "read:status"
  | "read:checks"
  | "read:operations"
  | "collect:live"
  | "pro:fleet:read"
  | "pro:fleet:collect"
  | "pro:reports:export"
  | "mcp:read"
  | "mcp:propose:plan";

export interface AutomationConfig {
  enabled: boolean;
  allowProMcp: boolean;
  defaultRateLimitPerMin: number;
  maxConcurrentRequestsPerClient: number;
  auditRetentionDays: number;
  updatedAt: string;
}

export interface PendingPairingView {
  pairingId: string;
  clientKind: AutomationClientKind;
  clientSlug: string;
  label: string;
  scopes: AutomationScope[];
  requireSessionPrompt: boolean;
  expiresAt: string;
  remainingAttempts: number;
}

export interface AutomationStatus {
  enabled: boolean;
  pipeListening: boolean;
  ready: boolean;
  workstationLocked: boolean;
  shuttingDown: boolean;
  lifecycleEpoch: number;
  pipeName: string;
  activeClientCount: number;
  pendingPairing: PendingPairingView | null;
  lastError?: string | null;
  config: AutomationConfig;
}

export interface AutomationClientView {
  id: string;
  slug: string;
  label: string;
  kind: AutomationClientKind;
  scopes: AutomationScope[];
  allowedAssetIds: string[];
  allowedTags: string[];
  requireSessionPrompt: boolean;
  rateLimitPerMin: number;
  tokenFingerprint: string;
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  active: boolean;
}

export interface StartedPairing {
  pairing: PendingPairingView;
  pairingCode: string;
}

export interface IssuedScriptToken {
  client: AutomationClientView;
  token: string;
}

export interface AutomationAuditEntry {
  id: string;
  occurredAt: string;
  clientId: string | null;
  clientSlug: string | null;
  clientKind: AutomationClientKind | null;
  capability: string;
  outcome: string;
  errorCode: string | null;
  durationMs: number;
  targetSummary: string | null;
  lifecycleEpoch: number;
}

export const CLI_SCOPE_OPTIONS: AutomationScope[] = [
  "read:inventory",
  "read:status",
  "read:checks",
  "read:operations",
  "collect:live",
  "pro:fleet:read",
  "pro:fleet:collect",
  "pro:reports:export",
];

export const automationApi = {
  getStatus: () => call<AutomationStatus>("automation_get_status"),
  setConfig: (patch: {
    enabled: boolean;
    allowProMcp?: boolean;
    defaultRateLimitPerMin?: number;
    maxConcurrentRequestsPerClient?: number;
    auditRetentionDays?: number;
  }) => call<AutomationStatus>("automation_set_config", patch),
  listClients: () => call<{ clients: AutomationClientView[] }>("automation_list_clients"),
  startPairing: (args: {
    kind: AutomationClientKind;
    slug: string;
    label: string;
    scopes: AutomationScope[];
    allowedAssetIds?: string[];
    allowedTags?: string[];
    requireSessionPrompt?: boolean;
    rateLimitPerMin?: number;
  }) => call<StartedPairing>("automation_start_pairing", args),
  cancelPairing: () => call<AutomationStatus>("automation_cancel_pairing"),
  issueScriptToken: (args: {
    slug: string;
    label: string;
    scopes: AutomationScope[];
    allowedAssetIds?: string[];
    allowedTags?: string[];
    ttlMinutes?: number;
    rateLimitPerMin?: number;
  }) => call<IssuedScriptToken>("automation_issue_script_token", args),
  revokeClient: (clientId: string) => call<AutomationClientView>("automation_revoke_client", { clientId }),
  deleteClient: (clientId: string) => call<{ deleted: boolean }>("automation_delete_client", { clientId }),
  listAudit: (limit = 50) => call<{ entries: AutomationAuditEntry[] }>("automation_list_audit", { limit }),
  clearAudit: () => call<{ cleared: boolean }>("automation_clear_audit"),
  verifyUnlock: () => call<AutomationStatus>("automation_verify_unlock"),
};
