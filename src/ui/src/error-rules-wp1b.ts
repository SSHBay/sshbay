/** "Why?" / "What to do" rules for the Unified Asset and schema v4 error codes (WP-1b, ADR-008). */

import type { ErrorActionKind } from "./error-rules";

export interface GuidanceRule {
  codes: readonly string[];
  whyKey: string;
  whatKey: string;
  actions: readonly { kind: ErrorActionKind; labelKey: string }[];
}

const OPEN_ASSETS = { kind: "open-assets", labelKey: "err.act.openAssets" } as const;
const OPEN_FLEET = { kind: "open-fleet", labelKey: "err.act.openFleet" } as const;
const OPEN_SETTINGS = { kind: "open-settings", labelKey: "err.act.openSettings" } as const;

export const WP1B_RULES: readonly GuidanceRule[] = [
  { codes: ["unsupportedPlatform"], whyKey: "err.platform.why", whatKey: "err.platform.what", actions: [OPEN_ASSETS] },
  {
    codes: ["loopbackTargetRequiresEdit"],
    whyKey: "err.wp1b.loopbackRdp.why",
    whatKey: "err.wp1b.loopbackRdp.what",
    actions: [OPEN_FLEET, { kind: "guide-tunnel", labelKey: "err.act.tunnelGuide" }],
  },
  { codes: ["staleGeneration"], whyKey: "err.wp1b.stale.why", whatKey: "err.wp1b.stale.what", actions: [OPEN_FLEET] },
  { codes: ["assetIdentityConflict"], whyKey: "err.wp1b.identity.why", whatKey: "err.wp1b.identity.what", actions: [OPEN_ASSETS] },
  { codes: ["bastionHasDependentRdp"], whyKey: "err.wp1b.bastion.why", whatKey: "err.wp1b.bastion.what", actions: [OPEN_FLEET] },
  {
    codes: ["staleCollectorFence"],
    whyKey: "err.wp1b.fence.why",
    whatKey: "err.wp1b.fence.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }, OPEN_ASSETS],
  },
  { codes: ["insufficientDiskSpace"], whyKey: "err.wp1b.disk.why", whatKey: "err.wp1b.disk.what", actions: [OPEN_SETTINGS] },
  { codes: ["diskSpaceCheckFailed"], whyKey: "err.wp1b.diskCheck.why", whatKey: "err.wp1b.diskCheck.what", actions: [] },
  { codes: ["databaseExternallyLocked"], whyKey: "err.wp1b.extLock.why", whatKey: "err.wp1b.extLock.what", actions: [] },
  { codes: ["databaseMaintenanceLocked"], whyKey: "err.wp1b.maintenance.why", whatKey: "err.wp1b.maintenance.what", actions: [] },
  { codes: ["databaseBusy"], whyKey: "err.wp1b.busy.why", whatKey: "err.wp1b.busy.what", actions: [] },
  {
    codes: ["restoreAbortedRestartRequired"],
    whyKey: "err.wp1b.restoreAborted.why",
    whatKey: "err.wp1b.restoreAborted.what",
    actions: [],
  },
  { codes: ["recoveryNotActive"], whyKey: "err.wp1b.noRecovery.why", whatKey: "err.wp1b.noRecovery.what", actions: [] },
  { codes: ["unsupportedSchemaVersion"], whyKey: "err.wp1b.newerSchema.why", whatKey: "err.wp1b.newerSchema.what", actions: [] },
  { codes: ["unmigratedSchemaVersion"], whyKey: "err.wp1b.olderSchema.why", whatKey: "err.wp1b.olderSchema.what", actions: [] },
  {
    codes: ["backupNotFound", "invalidBackupFilename"],
    whyKey: "err.wp1b.backupFile.why",
    whatKey: "err.wp1b.backupFile.what",
    actions: [OPEN_SETTINGS],
  },
  {
    codes: ["backupPathExhausted"],
    whyKey: "err.wp1b.backupName.why",
    whatKey: "err.wp1b.backupName.what",
    actions: [OPEN_SETTINGS],
  },
  { codes: ["databaseNotFound", "invalidDbPath"], whyKey: "err.wp1b.dbMissing.why", whatKey: "err.wp1b.dbMissing.what", actions: [] },
  { codes: ["aclError", "unsafeDataDir", "unsafeDataFile"], whyKey: "err.wp1b.acl.why", whatKey: "err.wp1b.acl.what", actions: [] },
  {
    codes: ["invalidAssetName", "invalidOsFamily", "invalidArch", "invalidAssetMetadata"],
    whyKey: "err.wp1b.assetField.why",
    whatKey: "err.wp1b.assetField.what",
    actions: [],
  },
  { codes: ["mergedNotesTooLong"], whyKey: "err.wp1b.mergeNotes.why", whatKey: "err.wp1b.mergeNotes.what", actions: [OPEN_ASSETS] },
  {
    codes: ["cannotSplitSingleTransport"],
    whyKey: "err.wp1b.splitSingle.why",
    whatKey: "err.wp1b.splitSingle.what",
    actions: [OPEN_ASSETS],
  },
  {
    codes: ["assetNotFound", "transportNotFound", "assetTransportNotFound"],
    whyKey: "err.wp1b.gone.why",
    whatKey: "err.wp1b.gone.what",
    actions: [OPEN_ASSETS],
  },
  {
    codes: ["invalidMerge", "invalidDependentRdpAction", "invalidDeleteMode"],
    whyKey: "err.wp1b.badRequest.why",
    whatKey: "err.wp1b.badRequest.what",
    actions: [OPEN_ASSETS],
  },
  {
    codes: ["backupAssetLimitExceeded"],
    whyKey: "err.wp1b.backupLimit.why",
    whatKey: "err.wp1b.backupLimit.what",
    actions: [OPEN_SETTINGS],
  },
  {
    codes: ["sshAuthFailed"],
    whyKey: "err.b1.sshAuthFailed.why",
    whatKey: "err.b1.sshAuthFailed.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }, { kind: "open-terminal", labelKey: "err.act.openTerminal" }],
  },
  {
    codes: ["interactiveAuthRequired"],
    whyKey: "err.b1.interactiveAuth.why",
    whatKey: "err.b1.interactiveAuth.what",
    actions: [{ kind: "open-terminal", labelKey: "err.act.openTerminal" }, { kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: ["serverPasswordDisabled"],
    whyKey: "err.b1.serverPwDisabled.why",
    whatKey: "err.b1.serverPwDisabled.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: ["passphraseKeyLocked"],
    whyKey: "err.b1.passphraseLocked.why",
    whatKey: "err.b1.passphraseLocked.what",
    actions: [{ kind: "open-access", labelKey: "err.act.openAccess" }, { kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: ["dnsResolutionFailed"],
    whyKey: "err.b1.dnsFailed.why",
    whatKey: "err.b1.dnsFailed.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: ["connectionRefused"],
    whyKey: "err.b1.connRefused.why",
    whatKey: "err.b1.connRefused.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: ["connectionTimedOut"],
    whyKey: "err.b1.connTimeout.why",
    whatKey: "err.b1.connTimeout.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: ["proxyJumpFailed"],
    whyKey: "err.b1.proxyJump.why",
    whatKey: "err.b1.proxyJump.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: ["kexNegotiationFailed"],
    whyKey: "err.b1.kexFailed.why",
    whatKey: "err.b1.kexFailed.what",
    actions: [OPEN_SETTINGS, { kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: ["hostKeyMissing"],
    whyKey: "err.b1.hkMissing.why",
    whatKey: "err.b1.hkMissing.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: ["hostKeyMismatch"],
    whyKey: "err.b1.hkMismatch.why",
    whatKey: "err.b1.hkMismatch.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: ["hostKeyRevoked"],
    whyKey: "err.b1.hkRevoked.why",
    whatKey: "err.b1.hkRevoked.what",
    actions: [{ kind: "guide-ssh", labelKey: "err.act.sshGuide" }],
  },
  {
    codes: ["pythonUnavailable"],
    whyKey: "err.b1.pythonUnavailable.why",
    whatKey: "err.b1.pythonUnavailable.what",
    actions: [{ kind: "open-terminal", labelKey: "err.act.openTerminal" }],
  },
];
