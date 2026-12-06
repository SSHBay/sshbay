/** Single-shot backward-compatible focus target bridge for Core/Pro navigation jumps (`PostureJumpTarget.target`). */

import type { ViewId } from "./chrome";
import { scheduleFocusById } from "./diagnostic-cards";
import type { RouterContext } from "./view-context";
import type { PackageGroup } from "./views/updates";

export type CoreFocusTargetKind = "file" | "port" | "unit" | "package" | "check";

export interface CoreFocusTarget {
  kind: CoreFocusTargetKind;
  value: string;
  filter?: string;
}

export interface SanitizedRemoteFocusPath {
  parentDir: string;
  fileName: string;
  fullPath: string;
}

interface PendingFileFocusTarget extends SanitizedRemoteFocusPath {
  token: number;
  serverId: string;
}

interface PendingPackageFocusTarget {
  token: number;
  serverId: string;
  needle: string;
}

const MAX_TARGET_LEN = 512;
const PACKAGE_GROUPS: readonly PackageGroup[] = ["security", "ubuntu", "vendor", "held", "unknown"];

let focusSeq = 0;
let pendingFileTarget: PendingFileFocusTarget | null = null;
let pendingPackageTarget: PendingPackageFocusTarget | null = null;

/** Validates a canonical absolute POSIX path and rejects `.` / `..` traversal or control chars. */
export function sanitizeRemoteFocusFilePath(raw: string): SanitizedRemoteFocusPath | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/") || trimmed.length > MAX_TARGET_LEN) return null;
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null;
  }
  const rawParts = trimmed.split("/").filter((seg) => seg.length > 0);
  for (const seg of rawParts) {
    if (seg === "." || seg === "..") return null;
  }
  if (rawParts.length === 0) {
    return { parentDir: "/", fileName: "", fullPath: "/" };
  }
  const fileName = rawParts[rawParts.length - 1] ?? "";
  const parentDir = rawParts.length === 1 ? "/" : `/${rawParts.slice(0, -1).join("/")}`;
  return { parentDir, fileName, fullPath: `/${rawParts.join("/")}` };
}

export function clearPendingCoreFocusTarget(): void {
  focusSeq += 1;
  pendingFileTarget = null;
  pendingPackageTarget = null;
}

function selectPackageGroupForNeedle(ctx: RouterContext, needle: string): boolean {
  const items = ctx.detail?.snapshot.updates?.items ?? [];
  if (items.length === 0) return false;
  const exact = items.find((p) => p.name.toLowerCase() === needle)
    ?? items.find((p) => p.name.toLowerCase().includes(needle));
  if (exact && PACKAGE_GROUPS.includes(exact.category as PackageGroup)) {
    ctx.updatesState.group = exact.category as PackageGroup;
    return true;
  }
  return false;
}

/** Applies a single-shot optional `CoreFocusTarget` during `navigate()` without mutating server state. */
export function prepareCoreFocusTarget(
  view: ViewId,
  serverId: string | null,
  focusTarget: CoreFocusTarget | null | undefined,
  ctx: RouterContext,
): void {
  clearPendingCoreFocusTarget();
  if (!focusTarget || typeof focusTarget.value !== "string") return;
  const val = focusTarget.value.trim();
  if (!val || val.length > MAX_TARGET_LEN) return;
  for (let i = 0; i < val.length; i++) {
    const code = val.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return;
  }

  if (view === "workloads" && focusTarget.kind === "unit") {
    if (val.toLowerCase() === "docker") {
      ctx.workloadsState.subtab = "containers";
      ctx.workloadsState.filter = "all";
      ctx.workloadsState.search = "";
      ctx.containerState.search = focusTarget.filter?.trim() ?? "";
      scheduleFocusById("containers-search");
    } else {
      ctx.workloadsState.subtab = "all";
      ctx.workloadsState.filter = "all";
      ctx.workloadsState.search = val;
      scheduleFocusById("workloads-search");
    }
    return;
  }

  if (view === "network" && focusTarget.kind === "port") {
    ctx.networkPortFilter = val;
    scheduleFocusById("network-port-filter");
    return;
  }

  if (view === "updates" && focusTarget.kind === "package") {
    ctx.updatesState.search = val;
    const needle = val.toLowerCase();
    const hasCurrentDetail = Boolean(serverId && ctx.detail?.snapshot.profile.id === serverId);
    if (hasCurrentDetail) {
      selectPackageGroupForNeedle(ctx, needle);
    } else if (serverId) {
      pendingPackageTarget = { token: focusSeq, serverId, needle };
    }
    scheduleFocusById("updates-search");
    return;
  }

  if (view === "access" && focusTarget.kind === "check") {
    scheduleFocusById(val.toLowerCase().includes("helper") ? "helper-setup-card" : "access-posture-card");
    return;
  }

  if (view === "files" && focusTarget.kind === "file") {
    const parsed = sanitizeRemoteFocusFilePath(val);
    if (!parsed || !serverId) return;
    pendingFileTarget = { token: focusSeq, serverId, ...parsed };
  }
}

/** Resolves a deferred package-group focus target once `loadDetail(serverId)` completes on server switch. */
export function consumePendingPackageFocusTarget(
  serverId: string,
  ctx: RouterContext,
  renderBody: () => void,
): void {
  const target = pendingPackageTarget;
  if (!target || target.serverId !== serverId || target.token !== focusSeq) return;
  pendingPackageTarget = null;
  if (ctx.view !== "updates" || ctx.serverId !== serverId) return;
  if (selectPackageGroupForNeedle(ctx, target.needle)) {
    renderBody();
  }
}

/** Runs after `initCommander(serverId)` completes so remote directory focus never races with init. */
export async function consumePendingFileFocusTarget(
  serverId: string,
  ctx: RouterContext,
  openRemoteDir: (id: string, path: string) => Promise<void>,
  renderBody: () => void,
): Promise<void> {
  const target = pendingFileTarget;
  if (!target || target.serverId !== serverId || target.token !== focusSeq) return;
  pendingFileTarget = null;
  if (ctx.view !== "files" || ctx.serverId !== serverId) return;

  const snap = ctx.detail?.snapshot.profile.id === serverId
    ? ctx.detail.snapshot
    : ctx.fleet.find((s) => s.profile.id === serverId) ?? null;
  if (!snap || snap.connection.state !== "connected" || !snap.profile.access.view) return;

  await openRemoteDir(serverId, target.parentDir);
  if (focusSeq !== target.token || ctx.serverId !== serverId || ctx.view !== "files") return;

  const rt =
    ctx.commanderState.right.tabs.find((tab) => tab.id === ctx.commanderState.right.activeTabId) ??
    ctx.commanderState.right.tabs[0];
  if (!rt || rt.error || rt.path !== target.parentDir) {
    renderBody();
    return;
  }
  ctx.commanderState.activeSide = "right";
  if (target.fileName) {
    const match = rt.entries.find(
      (entry) => entry.name === target.fileName || entry.path === target.fullPath,
    );
    if (match) rt.cursorPath = match.path;
  }
  scheduleFocusById("cmd-list-right");
  renderBody();
}

/** Filters listening socket rows using either a literal substring or the `"wildcard"` keyword. */
export function matchesNetworkPortFilter(
  port: { proto: string; address: string; port: string },
  rawFilter: string,
): boolean {
  const q = rawFilter.trim().toLowerCase();
  if (!q) return true;
  if (q === "wildcard") {
    const addr = port.address.trim().toLowerCase();
    return addr === "0.0.0.0" || addr === "::" || addr === "*" || addr === "[::]" || addr === "0.0.0.0/0";
  }
  const combined = `${port.proto} ${port.address}:${port.port} ${port.address} ${port.port}`.toLowerCase();
  return combined.includes(q);
}
