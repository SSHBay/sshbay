/** Batch 5 TypeScript types: WP-08 Helper Console, WP-09 ADR-009 OpenSSH Sync, WP-10 Transfer Templates. */

export type HelperShellKind = "powershell" | "pwsh";
export type HelperCommandMode = "apply" | "dryRun" | "uninstallDryRun" | "uninstall";

export interface OpenSshAliasConflict {
  alias: string;
  sourceFile: string;
}

export interface OpenSshSyncStatus {
  sshDirPath: string;
  configPath: string;
  dropInPath: string;
  includePresent: boolean;
  dropInExists: boolean;
  syncedAliases: string[];
  directServerCount: number;
  externalModified: boolean;
  lastSyncedSha256: string | null;
  wslNote: string;
}

export interface OpenSshSyncPreview {
  configPath: string;
  dropInPath: string;
  needsIncludeApproval: boolean;
  externalModified: boolean;
  conflicts: OpenSshAliasConflict[];
  exportedAliases: string[];
  configDiff: string;
  dropInContent: string;
  wslNote: string;
}

export interface OpenSshSyncApplyResult {
  applied: boolean;
  exportedAliases: string[];
  includeAdded: boolean;
  backupPaths: string[];
  sha256: string;
}

export interface OpenSshSyncRemoveResult {
  removedDropIn: boolean;
  removedInclude: boolean;
  backupPath: string | null;
}

export type TemplateExecutionContext =
  | "local-pwsh"
  | "local-cmd"
  | "local-wsl"
  | "local-posix"
  | "remote-ssh";

export interface TransferTemplate {
  id: string;
  title: string;
  category: string;
  description: string;
  executionContext: TemplateExecutionContext | string;
  protocol: "autoSftp" | "sftpOnly" | "legacyScp" | string;
  direction: "upload" | "download" | "bridge" | string;
  recursive: boolean;
  preserveTimes: boolean;
  commandTemplate: string;
  variables: string[];
  builtin: boolean;
}

export interface TransferTemplateInput {
  id?: string;
  title: string;
  category?: string;
  description?: string;
  executionContext?: TemplateExecutionContext;
  protocol?: "autoSftp" | "sftpOnly" | "legacyScp";
  direction?: "upload" | "download" | "bridge";
  recursive?: boolean;
  preserveTimes?: boolean;
  commandTemplate: string;
  variables?: string[];
}
