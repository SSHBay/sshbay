/** Unified Asset Model & Schema v4 Backup/Recovery TypeScript types (ADR-008). */

export type AssetOsFamily = "linux" | "windows" | "macos" | "other" | "unknown";
export type AssetOsSource = "unverified" | "user_declared" | "probe_verified" | "manual_import" | "conflicting";
export type ManagementState =
  | "managementAvailable"
  | "connectionOnly"
  | "insufficientPermissions"
  | "unsupportedPlatform"
  | "partialInventory"
  | "staleInventory"
  | "unknownSecurityStatus";

export interface AssetTransport {
  id: string;
  assetId: string;
  transportKind: "ssh" | "rdp";
  sshServerId: string | null;
  rdpProfileId: string | null;
  profileLabel: string;
  profileEndpoint: string | null;
  isPrimary: boolean;
  boundGeneration: number | null;
  boundTargetHash: string;
  capabilities: Record<string, unknown>;
  capabilitiesCheckedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ManagedAsset {
  id: string;
  displayName: string;
  osFamily: AssetOsFamily | string;
  osDistro: string | null;
  osVersion: string | null;
  osBuild: string | null;
  arch: string | null;
  osSource: AssetOsSource | string;
  osVerifiedAt: string | null;
  identityEpoch: number;
  notes: string | null;
  managementState: ManagementState | string;
  managementStateLabel?: string;
  transports: AssetTransport[];
  createdAt: string;
  updatedAt: string;
}

export interface AssetDuplicateSuggestion {
  sharedHost: string;
  assetIds: string[];
  displayNames: string[];
}

export interface SchemaBackupInfo {
  filename: string;
  kind: "preV4" | "preDowngradeV4" | string;
  sizeBytes: number;
  modifiedAt: string;
  schemaVersion: number | null;
}

export interface SchemaRestoreResult {
  restoredFrom: string;
  safetyBackup: string;
  restoredSchemaVersion: number;
  warning: string;
  exitRequired: boolean;
  postRestoreWarnings?: string[];
}
