/** Multi-endpoint transfer flows, batch conflict resolution, cross-host SFTP bridge, and drops (`WP-03B`). */

import { errMsg } from "./app-actions";
import { commanderApi, fileToBase64 } from "./commander-api";
import {
  activeTab,
  type CommanderEntry,
  type CommanderState,
  type CommanderTab,
  type ConflictPolicyChoice,
  type PaneSide,
  type TransferInfo,
  type TransferProtocolChoice,
} from "./commander-types";
import { isProductionTag } from "./dom";
import { t } from "./i18n";
import { RpcError } from "./ipc";
import type { LiveServerSnapshot, ServerProfile } from "./types";
import { openMoveConfirmModal } from "./views/commander-modals";
import {
  openBridgeConfirmModal,
  openConflictResolutionModal,
  type ConflictChoiceAction,
} from "./views/commander-menus";
import { visibleEntries } from "./views/commander-pane";

export interface CommanderHost {
  serverId: string;
  connected: boolean;
  interactiveShell: boolean;
  isProd: boolean;
  defaultRemoteDir?: string | null;
  fleet?: LiveServerSnapshot[];
  serverTags?: Record<string, string>;
  serverProtocols?: Record<string, string>;
  classicTabMode?: boolean;
  onToggleClassicTabMode?: (next: boolean) => void;
  onSaveSnippet?: (title: string, category: string, command: string) => Promise<void>;
  state: CommanderState;
  render: () => void;
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  quickDownload: (remotePath: string, serverId?: string) => Promise<void>;
}

export interface ResolvedTabServer {
  serverId: string;
  profile: ServerProfile | null;
  displayName: string;
  alias: string;
  connected: boolean;
  interactiveShell: boolean;
  envTag: string;
  isProd: boolean;
  protocol?: TransferProtocolChoice | string;
}

export function getPane(state: CommanderState, side: PaneSide) {
  return side === "left" ? state.left : state.right;
}

export function otherSide(side: PaneSide): PaneSide {
  return side === "left" ? "right" : "left";
}

export function resolveTabServer(host: CommanderHost, tab: CommanderTab): ResolvedTabServer {
  const sid = tab.remoteServerId ?? host.serverId;
  const snap = host.fleet?.find((s) => s.profile.id === sid) ?? null;
  const envTag = host.serverTags?.[sid] ?? "";
  if (snap) {
    return {
      serverId: sid,
      profile: snap.profile,
      displayName: snap.profile.displayName,
      alias: snap.profile.alias,
      connected: snap.connection.state === "connected",
      interactiveShell: snap.profile.access.interactiveShell,
      envTag,
      isProd: isProductionTag(envTag),
      protocol: host.serverProtocols?.[sid],
    };
  }
  const same = sid === host.serverId;
  return {
    serverId: sid,
    profile: null,
    displayName: sid,
    alias: sid,
    connected: same ? host.connected : false,
    interactiveShell: same ? host.interactiveShell : false,
    envTag,
    isProd: same ? host.isProd : isProductionTag(envTag),
    protocol: host.serverProtocols?.[sid],
  };
}

export function endpointIdentityKey(host: CommanderHost, tab: CommanderTab): string {
  return tab.mode === "remote" ? `remote:${tab.remoteServerId ?? host.serverId}` : "local";
}

export function selectedOrCursorEntries(tab: CommanderTab): CommanderEntry[] {
  if (tab.selected.length > 0) {
    const set = new Set(tab.selected);
    return tab.entries.filter((e) => set.has(e.path));
  }
  const vis = visibleEntries(tab);
  const found = vis.find((e) => e.path === tab.cursorPath) ?? vis[0];
  return found ? [found] : [];
}

export function requireTabRemoteWrite(host: CommanderHost, tab: CommanderTab): boolean {
  const info = resolveTabServer(host, tab);
  if (!info.connected) {
    host.flash("warn", t("cmd.noConnectRemote"));
    return false;
  }
  if (!info.interactiveShell) {
    host.flash("err", "Interactive shell access is required to modify remote files.", { code: "shellDenied" });
    return false;
  }
  return true;
}

export interface BatchConflictState {
  policy: Exclude<ConflictChoiceAction, "cancel"> | null;
  cancelled: boolean;
}

export async function runWithBatchConflict<T>(
  run: (overwrite: boolean, conflictPolicy?: ConflictPolicyChoice) => Promise<T>,
  opts: {
    itemName: string;
    destPath: string;
    dstIsRemote: boolean;
    isProd: boolean;
    allowRename: boolean;
    remainingCount: number;
    batch: BatchConflictState;
    activeSide?: PaneSide;
  },
): Promise<T | null> {
  if (opts.batch.policy === "overwrite") return run(true, "overwrite");
  if (opts.batch.policy === "rename" && opts.allowRename) return run(false, "rename");
  if (opts.batch.policy === "skip") {
    try {
      return await run(false, "skip");
    } catch (err) {
      if (err instanceof RpcError && err.code === "fileExists") return null;
      throw err;
    }
  }
  try {
    return await run(false);
  } catch (err) {
    const isFileExists = err instanceof RpcError && err.code === "fileExists";
    const isDirConflict = err instanceof Error && err.message.toLowerCase().includes("directory");
    if (!isFileExists || isDirConflict) throw err;
    const choice = await openConflictResolutionModal({
      itemName: opts.itemName,
      destPath: opts.destPath,
      dstIsRemote: opts.dstIsRemote,
      isProd: opts.isProd,
      allowRename: opts.allowRename,
      remainingCount: opts.remainingCount,
      activeSide: opts.activeSide,
    });
    if (choice.action === "cancel") {
      opts.batch.cancelled = true;
      return null;
    }
    if (choice.applyToAll) opts.batch.policy = choice.action;
    if (choice.action === "skip") return null;
    if (choice.action === "rename" && opts.allowRename) return run(false, "rename");
    return run(true, "overwrite");
  }
}

function transferCompletedCleanly(tr: TransferInfo): boolean {
  const skipped = (tr.symlinksSkipped ?? 0) + (tr.filesSkipped ?? 0);
  return tr.status === "completed" && skipped === 0 && (tr.filesTotal == null || tr.filesCompleted === tr.filesTotal);
}

function flashTransferResult(
  host: CommanderHost,
  itemName: string,
  tr: TransferInfo,
  move: boolean,
  okText: string,
): boolean {
  const skipped = (tr.symlinksSkipped ?? 0) + (tr.filesSkipped ?? 0);
  const completedFiles = tr.filesCompleted ?? (skipped === 0 ? 1 : 0);
  if (move && skipped > 0) {
    host.flash("warn", t("cmd.moveSkippedKept", { name: itemName, skipped: String(skipped) }));
    return completedFiles > 0;
  }
  if (completedFiles === 0 && skipped > 0) {
    host.flash("warn", t("cmd.skippedFileNotice", { name: itemName }));
    return false;
  }
  host.flash("ok", okText);
  return true;
}

export async function runTransferEntriesFlow(
  host: CommanderHost,
  fromSide: PaneSide,
  toSide: PaneSide,
  move: boolean,
  reloadTab: (host: CommanderHost, side: PaneSide) => Promise<void>,
  explicitPaths?: string[],
): Promise<void> {
  const srcTab = activeTab(getPane(host.state, fromSide));
  const dstTab = activeTab(getPane(host.state, toSide));
  const items = explicitPaths
    ? srcTab.entries.filter((e) => explicitPaths.includes(e.path))
    : selectedOrCursorEntries(srcTab);
  if (items.length === 0) return;
  if (!dstTab.path) {
    host.flash("warn", "Open a destination directory in the opposite pane first.");
    return;
  }

  const srcSrv = resolveTabServer(host, srcTab);
  const dstSrv = resolveTabServer(host, dstTab);
  const isCrossHost = srcTab.mode === "remote" && dstTab.mode === "remote" && srcSrv.serverId !== dstSrv.serverId;

  if (dstTab.mode === "remote" && !requireTabRemoteWrite(host, dstTab)) return;
  if (move && srcTab.mode === "remote" && !requireTabRemoteWrite(host, srcTab)) return;
  if (srcTab.mode === "remote" && !srcSrv.connected) {
    host.flash("warn", t("cmd.noConnectRemote"));
    return;
  }

  let bridgeConflict: ConflictPolicyChoice = "ask";
  let preserveTimestamps = host.state.transferSettings.preserveTimestamps;

  if (isCrossHost) {
    const confirmed = await openBridgeConfirmModal({
      srcLabel: srcSrv.displayName,
      dstLabel: dstSrv.displayName,
      srcEnv: srcSrv.envTag,
      dstEnv: dstSrv.envTag,
      srcIsProd: srcSrv.isProd,
      dstIsProd: dstSrv.isProd,
      paths: items.map((e) => e.path),
      destPath: dstTab.path,
      move,
      defaultPreserveTimestamps: preserveTimestamps,
      activeSide: fromSide,
    });
    if (!confirmed.confirmed) return;
    bridgeConflict = confirmed.conflictPolicy;
    preserveTimestamps = confirmed.preserveTimestamps;
  } else if (move) {
    const confirmed = await openMoveConfirmModal({
      srcMode: srcTab.mode,
      dstMode: dstTab.mode,
      paths: items.map((e) => e.path),
      destPath: dstTab.path,
      isProd: (dstTab.mode === "remote" && dstSrv.isProd) || (srcTab.mode === "remote" && srcSrv.isProd),
      activeSide: fromSide,
    });
    if (!confirmed) return;
  }

  host.state.lastTransferSpec = {
    fromSide,
    toSide,
    move,
    paths: items.map((e) => e.path),
    srcEndpointKey: endpointIdentityKey(host, srcTab),
    dstEndpointKey: endpointIdentityKey(host, dstTab),
    destPath: dstTab.path,
  };
  const batch: BatchConflictState = {
    policy: isCrossHost && bridgeConflict !== "ask" ? bridgeConflict : null,
    cancelled: false,
  };
  let doneCount = 0;

  for (let i = 0; i < items.length; i += 1) {
    if (batch.cancelled) break;
    const item = items[i]!;
    const remaining = items.length - i;
    try {
      if (srcTab.mode === "local" && dstTab.mode === "remote") {
        const tr = await runWithBatchConflict(
          (ow, cp) => commanderApi.upload(dstSrv.serverId, item.path, dstTab.path, ow, { conflictPolicy: cp, preserveTimestamps }),
          { itemName: item.name, destPath: dstTab.path, dstIsRemote: true, isProd: dstSrv.isProd, allowRename: true, remainingCount: remaining, batch, activeSide: fromSide },
        );
        if (!tr) continue;
        if (move && transferCompletedCleanly(tr)) await commanderApi.localDelete(item.path);
        const okMsg = tr.sha256 ? `Uploaded ${item.name} (SHA-256 ${tr.sha256.slice(0, 12)}).` : `Uploaded ${item.name}.`;
        if (flashTransferResult(host, item.name, tr, move, okMsg)) doneCount += 1;
      } else if (srcTab.mode === "remote" && dstTab.mode === "local") {
        const tr = await runWithBatchConflict(
          (ow, cp) => commanderApi.download(srcSrv.serverId, item.path, dstTab.path, ow, { conflictPolicy: cp, preserveTimestamps }),
          { itemName: item.name, destPath: dstTab.path, dstIsRemote: false, isProd: false, allowRename: true, remainingCount: remaining, batch, activeSide: fromSide },
        );
        if (!tr) continue;
        if (move && transferCompletedCleanly(tr)) await commanderApi.remoteDelete(srcSrv.serverId, item.path);
        const okMsg = tr.sha256 ? `Downloaded ${item.name} to ${dstTab.path} (SHA-256 ${tr.sha256.slice(0, 12)}).` : `Downloaded ${item.name} to ${dstTab.path}.`;
        if (flashTransferResult(host, item.name, tr, move, okMsg)) doneCount += 1;
      } else if (isCrossHost) {
        const tr = await runWithBatchConflict(
          (ow, cp) => commanderApi.bridgeTransfer(srcSrv.serverId, item.path, dstSrv.serverId, dstTab.path, ow, { conflictPolicy: cp ?? bridgeConflict, preserveTimestamps }),
          { itemName: item.name, destPath: `${dstSrv.displayName}:${dstTab.path}`, dstIsRemote: true, isProd: dstSrv.isProd, allowRename: true, remainingCount: remaining, batch, activeSide: fromSide },
        );
        if (!tr) continue;
        if (move && transferCompletedCleanly(tr)) await commanderApi.remoteDelete(srcSrv.serverId, item.path);
        if (flashTransferResult(host, item.name, tr, move, t("cmd.bridgeDone", { name: item.name, dst: dstSrv.displayName }))) doneCount += 1;
      } else if (srcTab.mode === "remote" && dstTab.mode === "remote") {
        const res = await runWithBatchConflict(
          (ow) => (move ? commanderApi.remoteMove(srcSrv.serverId, item.path, dstTab.path, ow) : commanderApi.remoteCopy(srcSrv.serverId, item.path, dstTab.path, ow)),
          { itemName: item.name, destPath: dstTab.path, dstIsRemote: true, isProd: dstSrv.isProd, allowRename: false, remainingCount: remaining, batch, activeSide: fromSide },
        );
        if (!res) continue;
        doneCount += 1;
      } else {
        const res = await runWithBatchConflict(
          (ow) => (move ? commanderApi.localMove(item.path, dstTab.path, ow) : commanderApi.localCopy(item.path, dstTab.path, ow)),
          { itemName: item.name, destPath: dstTab.path, dstIsRemote: false, isProd: false, allowRename: false, remainingCount: remaining, batch, activeSide: fromSide },
        );
        if (!res) continue;
        doneCount += 1;
      }
    } catch (err) {
      host.flash("err", errMsg(err), err);
    }
  }
  if (doneCount > 0) {
    if (srcTab.mode === dstTab.mode && !isCrossHost) {
      host.flash("ok", `${move ? "Moved" : "Copied"} ${doneCount} item(s) to ${dstTab.path}.`);
    }
    await Promise.all([reloadTab(host, toSide), move ? reloadTab(host, fromSide) : Promise.resolve()]);
  }
}

export async function runDropExternalFilesFlow(
  host: CommanderHost,
  toSide: PaneSide,
  files: FileList,
  reloadTab: (host: CommanderHost, side: PaneSide) => Promise<void>,
): Promise<void> {
  const dstTab = activeTab(getPane(host.state, toSide));
  if (dstTab.mode !== "remote") { host.flash("warn", "Drop files onto a Remote pane to upload them to the server."); return; }
  if (!dstTab.path) { host.flash("warn", "Open a remote destination directory first."); return; }
  if (!requireTabRemoteWrite(host, dstTab)) return;
  const dstSrv = resolveTabServer(host, dstTab);
  const arr = Array.from(files);
  const batch: BatchConflictState = { policy: null, cancelled: false };
  let uploaded = 0;
  for (let i = 0; i < arr.length; i += 1) {
    if (batch.cancelled) break;
    const file = arr[i]!;
    try {
      const b64 = await fileToBase64(file);
      const tr = await runWithBatchConflict(
        (ow) => commanderApi.uploadBytes(dstSrv.serverId, dstTab.path, file.name, b64, ow),
        { itemName: file.name, destPath: dstTab.path, dstIsRemote: true, isProd: dstSrv.isProd, allowRename: false, remainingCount: arr.length - i, batch, activeSide: toSide },
      );
      if (!tr) continue;
      uploaded += 1;
      host.flash("ok", tr.sha256 ? `Uploaded ${file.name} via drag-and-drop (SHA-256 ${tr.sha256.slice(0, 12)}).` : `Uploaded ${file.name} via drag-and-drop.`);
    } catch (err) { host.flash("err", errMsg(err), err); }
  }
  if (uploaded > 0) await reloadTab(host, toSide);
}

export async function runDropNativePathsFlow(
  host: CommanderHost,
  toSide: PaneSide,
  paths: string[],
  reloadTab: (host: CommanderHost, side: PaneSide) => Promise<void>,
): Promise<void> {
  const dstTab = activeTab(getPane(host.state, toSide));
  if (!dstTab.path) { host.flash("warn", "Open a destination directory in this pane first."); return; }
  if (dstTab.mode === "remote" && !requireTabRemoteWrite(host, dstTab)) return;
  const dstSrv = resolveTabServer(host, dstTab);
  const batch: BatchConflictState = { policy: null, cancelled: false };
  let done = 0;
  for (let i = 0; i < paths.length; i += 1) {
    if (batch.cancelled) break;
    const rawPath = paths[i]!;
    const clean = rawPath.replace(/[\\/]+$/, "");
    const idx = Math.max(clean.lastIndexOf("/"), clean.lastIndexOf("\\"));
    const itemName = idx >= 0 ? clean.slice(idx + 1) || clean : clean;
    try {
      if (dstTab.mode === "remote") {
        const tr = await runWithBatchConflict(
          (ow, cp) => commanderApi.upload(dstSrv.serverId, rawPath, dstTab.path, ow, { conflictPolicy: cp }),
          { itemName, destPath: dstTab.path, dstIsRemote: true, isProd: dstSrv.isProd, allowRename: true, remainingCount: paths.length - i, batch, activeSide: toSide },
        );
        if (!tr) continue;
        const okMsg = tr.sha256 ? `Uploaded ${itemName} via drag-and-drop (SHA-256 ${tr.sha256.slice(0, 12)}).` : `Uploaded ${itemName} via drag-and-drop.`;
        if (flashTransferResult(host, itemName, tr, false, okMsg)) done += 1;
      } else {
        const res = await runWithBatchConflict(
          (ow) => commanderApi.localCopy(rawPath, dstTab.path, ow),
          { itemName, destPath: dstTab.path, dstIsRemote: false, isProd: false, allowRename: false, remainingCount: paths.length - i, batch, activeSide: toSide },
        );
        if (!res) continue;
        done += 1;
      }
    } catch (err) { host.flash("err", errMsg(err), err); }
  }
  if (done > 0) await reloadTab(host, toSide);
}
