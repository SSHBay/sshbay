/** Actionable guidance rules for SFTP/SCP file transfer and queue errors (WP-03A). */

import type { GuidanceRule } from "./error-rules-wp1b";

const OPEN_TERMINAL = { kind: "open-terminal", labelKey: "err.act.openTerminal" } as const;
const TEST_SSH = { kind: "test-ssh", labelKey: "err.act.testSsh" } as const;

export const TRANSFER_RULES: readonly GuidanceRule[] = [
  {
    codes: ["sftpSubsystemUnavailable"],
    whyKey: "err.transfer.sftpUnavailable.why",
    whatKey: "err.transfer.sftpUnavailable.what",
    actions: [OPEN_TERMINAL, TEST_SSH],
  },
  {
    codes: ["sftpBannerPollution"],
    whyKey: "err.transfer.bannerPollution.why",
    whatKey: "err.transfer.bannerPollution.what",
    actions: [OPEN_TERMINAL],
  },
  {
    codes: ["unsafeLegacyScpPath"],
    whyKey: "err.transfer.unsafeLegacyPath.why",
    whatKey: "err.transfer.unsafeLegacyPath.what",
    actions: [],
  },
  {
    codes: ["scpQuarantineViolation"],
    whyKey: "err.transfer.quarantineViolation.why",
    whatKey: "err.transfer.quarantineViolation.what",
    actions: [TEST_SSH],
  },
  {
    codes: ["transferQueueFull"],
    whyKey: "err.transfer.queueFull.why",
    whatKey: "err.transfer.queueFull.what",
    actions: [],
  },
  {
    codes: ["sessionInterrupted"],
    whyKey: "err.transfer.interrupted.why",
    whatKey: "err.transfer.interrupted.what",
    actions: [TEST_SSH],
  },
];
