/** Pure RPC error-code -> actionable "Why?" / "What to do" rule catalog (`UX-08` / `UX-09`). */

import { APT_BLOCKER_RULES } from "./error-rules-apt";
import { TRANSFER_RULES } from "./error-rules-transfer";
import { type GuidanceRule, WP1B_RULES } from "./error-rules-wp1b";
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
  | "open-updates"
  | "open-fleet"
  | "open-assets"
  | "open-settings"
  | "open-terminal";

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
    codes: ["desktopOnlyCommand"],
    whyKey: "err.desktopOnly.why",
    whatKey: "err.desktopOnly.what",
    actions: [],
  },
  ...WP1B_RULES,
  ...APT_BLOCKER_RULES,
  ...TRANSFER_RULES,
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
