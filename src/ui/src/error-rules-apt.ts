/** Actionable guidance rules and blocker-code parser for Ubuntu APT preview blockers (WP-B2). */

import type { GuidanceRule } from "./error-rules-wp1b";

const OPEN_UPDATES = { kind: "open-updates", labelKey: "err.act.openUpdates" } as const;
const OPEN_TERMINAL = { kind: "open-terminal", labelKey: "err.act.openTerminal" } as const;

const KNOWN_APT_BLOCKER_CODES = new Set([
  "noEligibleUpdate",
  "packageAlreadyCurrent",
  "packagePhased",
  "packageRequiresRemoval",
  "packagePinnedBlocked",
  "packageDependencyConflict",
  "heldPackage",
  "packageUnavailable",
  "packageStateInvalid",
  "packageManagerBusy",
  "unqualifiedTransaction",
]);

/** Extracts a structured helper blocker code from raw ChangePlan.blockers entries. */
export function extractBlockerCode(blockers: readonly string[]): string | undefined {
  for (const line of blockers) {
    const trimmed = line.trim();
    if (KNOWN_APT_BLOCKER_CODES.has(trimmed)) return trimmed;
    const match = /action profile is unavailable:\s*([A-Za-z0-9_]+)\.?$/i.exec(trimmed);
    if (match?.[1] && KNOWN_APT_BLOCKER_CODES.has(match[1])) return match[1];
  }
  for (const line of blockers) {
    const match = /action profile is unavailable:\s*([A-Za-z0-9_]+)\.?$/i.exec(line.trim());
    if (match?.[1]) return match[1];
  }
  return undefined;
}

export const APT_BLOCKER_RULES: readonly GuidanceRule[] = [
  {
    codes: ["noEligibleUpdate"],
    whyKey: "err.apt.noEligible.why",
    whatKey: "err.apt.noEligible.what",
    actions: [OPEN_UPDATES, OPEN_TERMINAL],
  },
  {
    codes: ["packageAlreadyCurrent"],
    whyKey: "err.apt.alreadyCurrent.why",
    whatKey: "err.apt.alreadyCurrent.what",
    actions: [OPEN_UPDATES],
  },
  {
    codes: ["packagePhased"],
    whyKey: "err.apt.phased.why",
    whatKey: "err.apt.phased.what",
    actions: [OPEN_UPDATES, OPEN_TERMINAL],
  },
  {
    codes: ["packageRequiresRemoval"],
    whyKey: "err.apt.removal.why",
    whatKey: "err.apt.removal.what",
    actions: [OPEN_TERMINAL, OPEN_UPDATES],
  },
  {
    codes: ["packagePinnedBlocked"],
    whyKey: "err.apt.pinned.why",
    whatKey: "err.apt.pinned.what",
    actions: [OPEN_TERMINAL, OPEN_UPDATES],
  },
  {
    codes: ["packageDependencyConflict"],
    whyKey: "err.apt.conflict.why",
    whatKey: "err.apt.conflict.what",
    actions: [OPEN_UPDATES, OPEN_TERMINAL],
  },
  {
    codes: ["heldPackage"],
    whyKey: "err.apt.held.why",
    whatKey: "err.apt.held.what",
    actions: [OPEN_UPDATES, OPEN_TERMINAL],
  },
  {
    codes: ["packageManagerBusy"],
    whyKey: "err.apt.busy.why",
    whatKey: "err.apt.busy.what",
    actions: [OPEN_UPDATES],
  },
  {
    codes: ["packageStateInvalid"],
    whyKey: "err.apt.stateInvalid.why",
    whatKey: "err.apt.stateInvalid.what",
    actions: [OPEN_TERMINAL],
  },
  {
    codes: ["packageUnavailable"],
    whyKey: "err.apt.unavailable.why",
    whatKey: "err.apt.unavailable.what",
    actions: [OPEN_UPDATES],
  },
  {
    codes: ["unqualifiedTransaction"],
    whyKey: "err.apt.unqualified.why",
    whatKey: "err.apt.unqualified.what",
    actions: [OPEN_UPDATES, OPEN_TERMINAL],
  },
];
