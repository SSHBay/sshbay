import { errMsg } from "./app-actions";
import { commanderApi, fileToBase64 } from "./commander-api";
import {
  activeTab,
  createTab,
  saveHotlist,
  type CommanderEntry,
  type CommanderState,
  type CommanderTab,
  type PaneMode,
  type PaneSide,
  type TransferInfo,
} from "./commander-types";
import { RpcError } from "./ipc";
import { t } from "./i18n";
import {
  openDeleteConfirmModal,
  openHotlistModal,
  openMoveConfirmModal,
  openOverwriteConfirmModal,
  openPropertiesModal,
  openTextPromptModal,
  openViewerModal,
} from "./views/commander-modals";
import { visibleEntries } from "./views/commander-pane";

export interface CommanderHost {
  serverId: string;
  connected: boolean;
  interactiveShell: boolean;
  isProd: boolean;
  defaultRemoteDir?: string | null;
  state: CommanderState;
  render: () => void;
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  quickDownload: (remotePath: string) => Promise<void>;
}

export function getPane(state: CommanderState, side: PaneSide) {
  return side === "left" ? state.left : state.right;
}

export function otherSide(side: PaneSide): PaneSide {
  return side === "left" ? "right" : "left";
}

export async function loadTab(host: CommanderHost, side: PaneSide, pathOverride?: string): Promise<void> {
  const tab = activeTab(getPane(host.state, side));
  const targetPath = pathOverride !== undefined ? pathOverride : tab.path;
  tab.loading = true;
  tab.error = null;
  host.render();
  try {
    if (tab.mode === "local") {
      const listed = await commanderApi.listLocal(targetPath || undefined);
      if (listed && Array.isArray(listed.entries)) {
        tab.path = listed.path;
        tab.parent = listed.parent;
        tab.roots = listed.roots ?? [];
        tab.truncated = Boolean(listed.truncated);
        tab.entries = listed.entries;
      } else {
        tab.entries = [];
      }
    } else {
      if (!host.connected) {
        tab.entries = [];
        return;
      }
      const listed = await commanderApi.listRemote(host.serverId, targetPath || "~");
      tab.path = listed.path;
      tab.parent = listed.parent;
      tab.homeDir = listed.homeDir ?? tab.homeDir;
      tab.truncated = Boolean(listed.truncated);
      tab.entries = listed.entries;
    }
    tab.selected = [];
    tab.cursorPath = tab.entries[0]?.path ?? null;
  } catch (err) {
    if (tab.mode === "local" && err instanceof RpcError && err.code === "desktopOnlyCommand") {
      tab.entries = [];
      tab.error = "Local workstation browsing is only available in the SSHBay Desktop app. Switch this pane to Remote to browse server files.";
      return;
    }
    tab.error = errMsg(err);
    host.flash("err", errMsg(err), err);
  } finally {
    tab.loading = false;
    host.render();
  }
}

export async function initCommanderIfNeeded(host: CommanderHost): Promise<void> {
  if (host.state.initializedServerId === host.serverId) return;
  host.state.inlinePreview = null;
  const needLeft = !activeTab(host.state.left).path;
  if (host.connected) {
    host.state.initializedServerId = host.serverId;
    const startDir = host.defaultRemoteDir?.trim() || "~";
    await Promise.all([
      needLeft ? loadTab(host, "left") : Promise.resolve(),
      loadTab(host, "right", startDir),
    ]);
  } else if (needLeft) {
    await loadTab(host, "left");
  }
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

function requireRemoteWrite(host: CommanderHost): boolean {
  if (!host.interactiveShell) {
    host.flash("err", "Interactive shell access is required to modify remote files.", { code: "shellDenied" });
    return false;
  }
  return true;
}

export async function viewEntryOp(host: CommanderHost, side: PaneSide, entry?: CommanderEntry): Promise<void> {
  const tab = activeTab(getPane(host.state, side));
  const target = entry ?? selectedOrCursorEntries(tab)[0];
  if (!target) return;
  if (target.kind === "dir") {
    await loadTab(host, side, target.path);
    return;
  }
  try {
    const preview = tab.mode === "local"
      ? await commanderApi.previewLocal(target.path)
      : await commanderApi.previewRemote(host.serverId, target.path);
    host.state.inlinePreview = preview;
    openViewerModal(
      preview,
      tab.mode === "remote" ? () => { void host.quickDownload(target.path); } : undefined,
    );
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

export async function propertiesOp(host: CommanderHost, side: PaneSide): Promise<void> {
  const tab = activeTab(getPane(host.state, side));
  const target = selectedOrCursorEntries(tab)[0];
  if (!target) return;
  try {
    const stat = tab.mode === "local"
      ? await commanderApi.statLocal(target.path, false)
      : await commanderApi.statRemote(host.serverId, target.path, false);
    openPropertiesModal({
      stat,
      side: tab.mode,
      canWriteRemote: host.interactiveShell,
      isProd: host.isProd,
      onComputeSha256: () =>
        tab.mode === "local"
          ? commanderApi.statLocal(target.path, true)
          : commanderApi.statRemote(host.serverId, target.path, true),
      onApplyChmod: tab.mode === "remote"
        ? async (modeOctal) => {
            if (!requireRemoteWrite(host)) throw new Error("Interactive shell is required.");
            await commanderApi.remoteChmod(host.serverId, target.path, modeOctal);
            host.flash("ok", `Updated permissions on ${target.name} to ${modeOctal}.`);
            await loadTab(host, side);
          }
        : undefined,
    });
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

async function runWithOverwritePrompt<T>(
  run: (overwrite: boolean) => Promise<T>,
  itemName: string,
  destPath: string,
  dstIsRemote: boolean,
  isProd: boolean,
): Promise<T | null> {
  try {
    return await run(false);
  } catch (err) {
    const isFileExists = err instanceof RpcError && err.code === "fileExists";
    const isDirConflict = err instanceof Error && err.message.toLowerCase().includes("directory");
    if (!isFileExists || isDirConflict) throw err;
    const confirmed = await openOverwriteConfirmModal({ itemName, destPath, dstIsRemote, isProd });
    if (!confirmed) return null;
    return run(true);
  }
}

export async function transferEntriesOp(
  host: CommanderHost,
  fromSide: PaneSide,
  toSide: PaneSide,
  move: boolean,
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
  if ((dstTab.mode === "remote" || (move && srcTab.mode === "remote")) && !requireRemoteWrite(host)) return;

  if (move) {
    const confirmed = await openMoveConfirmModal({
      srcMode: srcTab.mode,
      dstMode: dstTab.mode,
      paths: items.map((e) => e.path),
      destPath: dstTab.path,
      isProd: host.isProd,
    });
    if (!confirmed) return;
  }

  let doneCount = 0;
  for (const item of items) {
    try {
      if (srcTab.mode === "local" && dstTab.mode === "remote") {
        const tr = await runWithOverwritePrompt(
          (ow) => commanderApi.upload(host.serverId, item.path, dstTab.path, ow),
          item.name, dstTab.path, true, host.isProd,
        );
        if (!tr) continue;
        const skipped = (tr.symlinksSkipped ?? 0) + (tr.filesSkipped ?? 0);
        const completeAll = tr.status === "completed" && skipped === 0 && (tr.filesTotal == null || tr.filesCompleted === tr.filesTotal);
        if (move && completeAll) await commanderApi.localDelete(item.path);
        else if (move && skipped > 0) host.flash("warn", t("cmd.moveSkippedKept", { name: item.name, skipped: String(skipped) }));
        doneCount += 1;
        host.flash("ok", `Uploaded ${item.name} (SHA-256 ${tr.sha256?.slice(0, 12) ?? "verified"}).`);
      } else if (srcTab.mode === "remote" && dstTab.mode === "local") {
        const tr = await runWithOverwritePrompt(
          (ow) => commanderApi.download(host.serverId, item.path, dstTab.path, ow),
          item.name, dstTab.path, false, host.isProd,
        );
        if (!tr) continue;
        const skipped = (tr.symlinksSkipped ?? 0) + (tr.filesSkipped ?? 0);
        const completeAll = tr.status === "completed" && skipped === 0 && (tr.filesTotal == null || tr.filesCompleted === tr.filesTotal);
        if (move && completeAll) await commanderApi.remoteDelete(host.serverId, item.path);
        else if (move && skipped > 0) host.flash("warn", t("cmd.moveSkippedKept", { name: item.name, skipped: String(skipped) }));
        doneCount += 1;
        host.flash("ok", `Downloaded ${item.name} to ${dstTab.path} (SHA-256 ${tr.sha256?.slice(0, 12) ?? "verified"}).`);
      } else if (srcTab.mode === "remote" && dstTab.mode === "remote") {
        const res = await runWithOverwritePrompt(
          (ow) => (move ? commanderApi.remoteMove(host.serverId, item.path, dstTab.path, ow) : commanderApi.remoteCopy(host.serverId, item.path, dstTab.path, ow)),
          item.name, dstTab.path, true, host.isProd,
        );
        if (!res) continue;
        doneCount += 1;
      } else {
        const res = await runWithOverwritePrompt(
          (ow) => (move ? commanderApi.localMove(item.path, dstTab.path, ow) : commanderApi.localCopy(item.path, dstTab.path, ow)),
          item.name, dstTab.path, false, host.isProd,
        );
        if (!res) continue;
        doneCount += 1;
      }
    } catch (err) {
      host.flash("err", errMsg(err), err);
    }
  }
  if (doneCount > 0) {
    if (srcTab.mode === dstTab.mode) {
      host.flash("ok", `${move ? "Moved" : "Copied"} ${doneCount} item(s) to ${dstTab.path}.`);
    }
    await Promise.all([loadTab(host, toSide), move ? loadTab(host, fromSide) : Promise.resolve()]);
  }
}

export async function dropExternalFilesOp(host: CommanderHost, toSide: PaneSide, files: FileList): Promise<void> {
  const dstTab = activeTab(getPane(host.state, toSide));
  if (dstTab.mode !== "remote") {
    host.flash("warn", "Drop files onto a Remote pane to upload them to the server.");
    return;
  }
  if (!dstTab.path) {
    host.flash("warn", "Open a remote destination directory first.");
    return;
  }
  if (!requireRemoteWrite(host)) return;

  let uploaded = 0;
  for (const file of Array.from(files)) {
    try {
      const b64 = await fileToBase64(file);
      const tr = await runWithOverwritePrompt(
        (ow) => commanderApi.uploadBytes(host.serverId, dstTab.path, file.name, b64, ow),
        file.name, dstTab.path, true, host.isProd,
      );
      if (!tr) continue;
      uploaded += 1;
      host.flash("ok", `Uploaded ${file.name} via drag-and-drop (SHA-256 ${tr.sha256?.slice(0, 12) ?? "verified"}).`);
    } catch (err) {
      host.flash("err", errMsg(err), err);
    }
  }
  if (uploaded > 0) await loadTab(host, toSide);
}

export async function dropNativePathsOp(host: CommanderHost, toSide: PaneSide, paths: string[]): Promise<void> {
  const dstTab = activeTab(getPane(host.state, toSide));
  if (!dstTab.path) {
    host.flash("warn", "Open a destination directory in this pane first.");
    return;
  }
  if (dstTab.mode === "remote" && !requireRemoteWrite(host)) return;
  let done = 0;
  for (const rawPath of paths) {
    const clean = rawPath.replace(/[\\/]+$/, "");
    const idx = Math.max(clean.lastIndexOf("/"), clean.lastIndexOf("\\"));
    const itemName = idx >= 0 ? clean.slice(idx + 1) || clean : clean;
    try {
      if (dstTab.mode === "remote") {
        const tr = await runWithOverwritePrompt(
          (ow) => commanderApi.upload(host.serverId, rawPath, dstTab.path, ow),
          itemName, dstTab.path, true, host.isProd,
        );
        if (!tr) continue;
        done += 1;
        host.flash("ok", `Uploaded ${itemName} via drag-and-drop (SHA-256 ${tr.sha256?.slice(0, 12) ?? "verified"}).`);
      } else {
        const res = await runWithOverwritePrompt(
          (ow) => commanderApi.localCopy(rawPath, dstTab.path, ow),
          itemName, dstTab.path, false, host.isProd,
        );
        if (!res) continue;
        done += 1;
      }
    } catch (err) {
      host.flash("err", errMsg(err), err);
    }
  }
  if (done > 0) await loadTab(host, toSide);
}

export function mkdirOp(host: CommanderHost, side: PaneSide): void {
  const tab = activeTab(getPane(host.state, side));
  if (!tab.path) return;
  if (tab.mode === "remote" && !requireRemoteWrite(host)) return;
  openTextPromptModal({
    title: `F7 New folder (${tab.mode})`,
    label: `Folder name inside ${tab.path}`,
    confirmLabel: "Create folder",
    onConfirm: async (name) => {
      if (tab.mode === "local") await commanderApi.localMkdir(tab.path, name);
      else await commanderApi.remoteMkdir(host.serverId, tab.path, name);
      host.flash("ok", `Created folder "${name}".`);
      await loadTab(host, side);
    },
  });
}

export function renameOp(host: CommanderHost, side: PaneSide): void {
  const tab = activeTab(getPane(host.state, side));
  const target = selectedOrCursorEntries(tab)[0];
  if (!target) return;
  if (tab.mode === "remote" && !requireRemoteWrite(host)) return;
  openTextPromptModal({
    title: `F2 Rename (${tab.mode})`,
    label: `New name for ${target.name}`,
    initialValue: target.name,
    confirmLabel: "Rename",
    onConfirm: async (newName) => {
      if (tab.mode === "local") await commanderApi.localRename(target.path, newName);
      else await commanderApi.remoteRename(host.serverId, target.path, newName);
      host.flash("ok", `Renamed "${target.name}" to "${newName}".`);
      await loadTab(host, side);
    },
  });
}

export function deleteOp(host: CommanderHost, side: PaneSide): void {
  const tab = activeTab(getPane(host.state, side));
  const items = selectedOrCursorEntries(tab);
  if (items.length === 0) return;
  if (tab.mode === "remote" && !requireRemoteWrite(host)) return;
  openDeleteConfirmModal({
    side: tab.mode,
    paths: items.map((e) => e.path),
    isProd: host.isProd,
    onConfirm: async () => {
      for (const item of items) {
        if (tab.mode === "local") await commanderApi.localDelete(item.path);
        else await commanderApi.remoteDelete(host.serverId, item.path);
      }
      host.flash("ok", `Deleted ${items.length} item(s).`);
      await loadTab(host, side);
    },
  });
}

export function openHotlistOp(host: CommanderHost, side: PaneSide): void {
  const tab = activeTab(getPane(host.state, side));
  openHotlistModal({
    hotlist: host.state.hotlist,
    currentSide: tab.mode,
    currentPath: tab.path,
    onJump: (bm) => {
      tab.mode = bm.side;
      void loadTab(host, side, bm.path);
    },
    onAdd: (label, bmSide, path) => {
      host.state.hotlist = [...host.state.hotlist, { id: `hl-${Date.now()}`, label, side: bmSide, path }];
      saveHotlist(host.state.hotlist);
    },
    onRemove: (id) => {
      host.state.hotlist = host.state.hotlist.filter((b) => b.id !== id);
      saveHotlist(host.state.hotlist);
    },
  });
}

export function addTabOp(host: CommanderHost, side: PaneSide): void {
  const pane = getPane(host.state, side);
  if (pane.tabs.length >= 8) return;
  const cur = activeTab(pane);
  const next = createTab(cur.mode, cur.path);
  pane.tabs = [...pane.tabs, next];
  pane.activeTabId = next.id;
  void loadTab(host, side, next.path);
}

export function closeTabOp(host: CommanderHost, side: PaneSide, tabId?: string): void {
  const pane = getPane(host.state, side);
  if (pane.tabs.length <= 1) return;
  const targetId = tabId ?? pane.activeTabId;
  pane.tabs = pane.tabs.filter((tb) => tb.id !== targetId);
  if (!pane.tabs.some((tb) => tb.id === pane.activeTabId)) {
    pane.activeTabId = pane.tabs[pane.tabs.length - 1]!.id;
  }
  host.render();
}

export function switchModeOp(host: CommanderHost, side: PaneSide, mode: PaneMode): void {
  const tab = activeTab(getPane(host.state, side));
  if (tab.mode === mode) return;
  tab.mode = mode;
  tab.path = mode === "remote" ? "~" : "";
  tab.entries = [];
  tab.selected = [];
  void loadTab(host, side);
}

const progressListeners = new Set<(ev: TransferInfo) => void>();

export function subscribeTransferProgress(fn: (ev: TransferInfo) => void): () => void {
  progressListeners.add(fn);
  return () => { progressListeners.delete(fn); };
}

export function isActiveTransferStatus(status: string): boolean {
  return status === "queued" || status === "running" || status === "verifying";
}

export function handleTransferProgress(state: CommanderState, ev: TransferInfo): void {
  state.transfers[ev.transferId] = ev;
  const keys = Object.keys(state.transfers);
  if (keys.length > 50) {
    for (const id of keys) {
      if (Object.keys(state.transfers).length <= 50) break;
      const item = state.transfers[id];
      if (item && !isActiveTransferStatus(item.status) && id !== ev.transferId) {
        delete state.transfers[id];
      }
    }
  }
  for (const fn of progressListeners) fn(ev);
}
