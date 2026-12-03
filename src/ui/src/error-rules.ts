/** Pure RPC error-code -> actionable "Why?" / "What to do" rule catalog (`UX-08` / `UX-09`). */

import { t } from "./i18n";
import { RpcError } from "./ipc";

export type ErrorActionKind =
  | "open-helper"
  | "guide-helper"
  | "open-access"
  | "test-ssh"
  | "guide-ssh"
  | "guide-tunnel"
  | "open-workloads"
  | "open-network"
  | "open-updates";

export interface ErrorGuidanceAction {
  kind: ErrorActionKind;
  label: string;
}

export interface ErrorGuidance {
  code: string;
  why: string;
  whatToDo: string;
  actions: ErrorGuidanceAction[];
}

interface GuidanceRule {
  codes: readonly string[];
  whyKey: string;
  whatKey: string;
  actions: readonly { kind: ErrorActionKind; labelKey: string }[];
}

const RULES: readonly GuidanceRule[] = [
  {
    codes: [
      "actionHelperUnavailable",
      "invalidActionResponse",
      "actionRejected",
      "probeNotAllowlisted",
      "helperSourcesUnavailable",
      "planBlocked",
      "planExpired",
      "manifestMismatch",
    ],
    whyKey: "err.helper.why",
    whatKey: "err.helper.what",
    actions: [
      { kind: "open-helper", labelKey: "err.act.openHelper" },
      { kind: "guide-helper", labelKey: "err.act.helperGuide" },
    ],
  },
  {
    codes: ["guidedAccessDenied", "shellDenied", "viewDenied"],
    whyKey: "err.access.why",
    whatKey: "err.access.what",
    actions: [{ kind: "open-access", labelKey: "err.act.openAccess" }],
  },
  {
    codes: [
      "remoteIdentityChanged",
      "remoteIdentityMismatch",
      "hostTrustRequired",
      "hostIdentityUnavailable",
      "identityChangedReconnectRequired",
      "configurationDrift",
    ],
    whyKey: "err.hostKey.why",
    whatKey: "err.hostKey.what",
    actions: [
      { kind: "test-ssh", labelKey: "err.act.testSsh" },
      { kind: "guide-ssh", labelKey: "err.act.sshGuide" },
    ],
  },
  {
    codes: [
      "nativeAuthenticationRequired",
      "timeout",
      "nativeReadTimeout",
      "nativeResolutionFailed",
      "invalidNativeResolution",
      "nativeReadFailed",
      "nativeClientUnavailable",
      "invalidProxyJump",
      "invalidDirectHost",
      "invalidDirectPort",
    ],
    whyKey: "err.sshAuth.why",
    whatKey: "err.sshAuth.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: [
      "portBusy",
      "portInUse",
      "invalidTunnelMode",
      "invalidPort",
      "invalidHost",
      "unsafeTunnelTarget",
      "tunnelFailed",
      "tunnelQuota",
      "duplicatePresetPort",
      "rdpLaunchFailed",
      "rdpClientUnavailable",
      "invalidRdpName",
      "invalidRdpField",
      "invalidRdpDisplay",
    ],
    whyKey: "err.tunnel.why",
    whatKey: "err.tunnel.what",
    actions: [{ kind: "guide-tunnel", labelKey: "err.act.tunnelGuide" }],
  },
  {
    codes: [
      "containerNotFound",
      "composeActionFailed",
      "containerActionFailed",
      "logStreamFailed",
    ],
    whyKey: "err.workloads.why",
    whatKey: "err.workloads.what",
    actions: [{ kind: "open-workloads", labelKey: "err.act.openWorkloads" }],
  },
  {
    codes: [
      "diagnosticsFailed",
      "inspectFailed",
      "processNotFound",
      "protectedProcess",
      "probeFailed",
    ],
    whyKey: "err.network.why",
    whatKey: "err.network.what",
    actions: [{ kind: "open-network", labelKey: "err.act.openNetwork" }],
  },
  {
    codes: [
      "planNotFound",
      "stalePackageIndex",
      "packageHoldBlocked",
      "tooManyPackages",
    ],
    whyKey: "err.updates.why",
    whatKey: "err.updates.what",
    actions: [{ kind: "open-updates", labelKey: "err.act.openUpdates" }],
  },
  {
    codes: ["unsupportedPlatform"],
    whyKey: "err.platform.why",
    whatKey: "err.platform.what",
    actions: [{ kind: "open-access", labelKey: "err.act.openAccess" }],
  },
  {
    codes: ["desktopOnlyCommand"],
    whyKey: "err.desktopOnly.why",
    whatKey: "err.desktopOnly.what",
    actions: [],
  },
  {
    codes: ["loopbackTargetRequiresEdit"],
    whyKey: "err.loopbackRdp.why",
    whatKey: "err.loopbackRdp.what",
    actions: [{ kind: "guide-tunnel", labelKey: "err.act.tunnelGuide" }],
  },
  {
    codes: [
      "unsupportedSchemaVersion",
      "unmigratedSchemaVersion",
      "databaseMaintenanceLocked",
      "databaseExternallyLocked",
      "insufficientDiskSpace",
    ],
    whyKey: "err.schemaVer.why",
    whatKey: "err.schemaVer.what",
    actions: [],
  },
  {
    codes: ["bastionHasDependentRdp", "assetIdentityConflict"],
    whyKey: "err.assetConflict.why",
    whatKey: "err.assetConflict.what",
    actions: [],
  },
  {
    codes: ["staleCollectorFence"],
    whyKey: "err.assetConflict.why",
    whatKey: "err.assetConflict.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
];

export function extractErrorCode(err: unknown): string | undefined {
  if (err instanceof RpcError && err.code) return err.code;
  if (err && typeof err === "object" && "code" in err && typeof (err as { code?: unknown }).code === "string") {
    return (err as { code: string }).code;
  }
  return undefined;
}

export function resolveGuidanceByCode(code: string | undefined): ErrorGuidance | null {
  if (!code) return null;
  for (const rule of RULES) {
    if (rule.codes.includes(code)) {
      return {
        code,
        why: t(rule.whyKey),
        whatToDo: t(rule.whatKey),
        actions: rule.actions.map((a) => ({ kind: a.kind, label: t(a.labelKey) })),
      };
    }
  }
  return null;
}
