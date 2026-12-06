/** Commander core state, multi-endpoint navigation, CRUD, and re-exports (`WP-03B` / `WP-04`). */

import { errMsg } from "./app-actions";
import { commanderApi } from "./commander-api";
import {
  copyCliCommandOp,
  repeatLastTransferOp as repeatLastTransferFlow,
  transferOnlyDownloadOp as transferOnlyDownloadFlow,
  transferOnlyUploadOp,
} from "./commander-ops-extra";
import {
  getPane,
  otherSide,
  requireTabRemoteWrite,
  resolveTabServer,
  runDropExternalFilesFlow,
  runDropNativePathsFlow,
  runTransferEntriesFlow,
  selectedOrCursorEntries,
  type CommanderHost,
  type ResolvedTabServer,
} from "./commander-transfer-flow";
import {
  activeTab,
  createTab,
  saveHotlist,
  type CommanderEntry,
  type CommanderState,
  type PaneMode,
  type PaneSide,
  type TransferInfo,
} from "./commander-types";
import { RpcError } from "./ipc";
import {
  openDeleteConfirmModal,
  openHotlistModal,
  openPropertiesModal,
  openTextPromptModal,
  openViewerModal,
} from "./views/commander-modals";

export {
  copyCliCommandOp,
  getPane,
  otherSide,
  resolveTabServer,
  selectedOrCursorEntries,
  transferOnlyUploadOp,
  type CommanderHost,
  type ResolvedTabServer,
};

export async function loadTab(host: CommanderHost, side: PaneSide, pathOverride?: string): Promise<void> {
  const tab = activeTab(getPane(host.state, side));
  const targetPath = pathOverride !== undefined ? pathOverride : tab.path;
  tab.loading = true;
  tab.error = null;
  tab.transferOnlyMode = false;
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
      const srv = resolveTabServer(host, tab);
      if (!srv.connected) {
        tab.entries = [];
        return;
      }
      const listed = await commanderApi.listRemote(srv.serverId, targetPath || "~");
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
    const srv = tab.mode === "remote" ? resolveTabServer(host, tab) : null;
    const isTransferOnlyErr =
      tab.mode === "remote" &&
      err instanceof RpcError &&
      (err.code === "sftpSubsystemUnavailable" ||
        (srv?.protocol === "legacyScp" && (err.code === "unsupportedPlatform" || err.code === "remoteFileOpFailed")));
    if (isTransferOnlyErr) {
      tab.entries = [];
      tab.transferOnlyMode = true;
      tab.error = null;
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
  if (host.state.initializedServerId === host.serverId && host.connected) return;
  host.state.inlinePreview = null;
  const leftTab = activeTab(host.state.left);
  const rightTab = activeTab(host.state.right);
  const needLeftLocal = leftTab.mode === "local" && !leftTab.path;
  const startDir = host.defaultRemoteDir?.trim() || "~";

  for (const pane of [host.state.left, host.state.right]) {
    for (const tb of pane.tabs) {
      if (tb.mode === "remote" && tb.followActiveServer) {
        tb.remoteServerId = host.serverId;
        if (!host.connected) {
          tb.entries = [];
          tb.selected = [];
          tb.cursorPath = null;
          tb.transferOnlyMode = false;
          tb.error = null;
        }
      }
    }
  }

  if (host.connected) {
    host.state.initializedServerId = host.serverId;
    const reloadLeft = needLeftLocal || (leftTab.mode === "remote" && leftTab.followActiveServer);
    const reloadRight = rightTab.mode === "remote" && rightTab.followActiveServer;
    await Promise.all([
      reloadLeft ? loadTab(host, "left", leftTab.mode === "remote" ? startDir : undefined) : Promise.resolve(),
      reloadRight ? loadTab(host, "right", startDir) : Promise.resolve(),
    ]);
  } else {
    host.state.initializedServerId = null;
    if (needLeftLocal) await loadTab(host, "left");
    else host.render();
  }
}

export async function viewEntryOp(
  host: CommanderHost,
  side: PaneSide,
  entry?: CommanderEntry,
  openMode: "view" | "enter" = "view",
): Promise<void> {
  const tab = activeTab(getPane(host.state, side));
  const target = entry ?? selectedOrCursorEntries(tab)[0];
  if (!target) return;
  if (target.kind === "dir") {
    await loadTab(host, side, target.path);
    return;
  }
  const srv = tab.mode === "remote" ? resolveTabServer(host, tab) : null;
  try {
    const preview = tab.mode === "local"
      ? await commanderApi.previewLocal(target.path)
      : await commanderApi.previewRemote(srv!.serverId, target.path);
    openViewerModal(
      preview,
      tab.mode === "remote" ? () => { void host.quickDownload(target.path, srv?.serverId); } : undefined,
      side,
    );
  } catch (err) {
    // On Enter/double-click on a symlink pointing to a directory, navigate into it directly.
    if (openMode === "enter" && (target.kind === "link" || target.kind === "symlink") && err instanceof RpcError && err.code === "notAFile") {
      await loadTab(host, side, target.path);
      return;
    }
    host.flash("err", errMsg(err), err);
  }
}

export async function propertiesOp(host: CommanderHost, side: PaneSide): Promise<void> {
  const tab = activeTab(getPane(host.state, side));
  const target = selectedOrCursorEntries(tab)[0];
  if (!target) return;
  const srv = tab.mode === "remote" ? resolveTabServer(host, tab) : null;
  try {
    const stat = tab.mode === "local"
      ? await commanderApi.statLocal(target.path, false)
      : await commanderApi.statRemote(srv!.serverId, target.path, false);
    openPropertiesModal({
      stat,
      side: tab.mode,
      canWriteRemote: srv ? srv.interactiveShell : host.interactiveShell,
      isProd: srv ? srv.isProd : host.isProd,
      activeSide: side,
      onComputeSha256: () =>
        tab.mode === "local"
          ? commanderApi.statLocal(target.path, true)
          : commanderApi.statRemote(srv!.serverId, target.path, true),
      onApplyChmod: tab.mode === "remote" && srv
        ? async (modeOctal) => {
            if (!requireTabRemoteWrite(host, tab)) throw new Error("Interactive shell is required.");
            await commanderApi.remoteChmod(srv.serverId, target.path, modeOctal);
            host.flash("ok", `Updated permissions on ${target.name} to ${modeOctal}.`);
            await loadTab(host, side);
          }
        : undefined,
    });
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

export async function transferEntriesOp(
  host: CommanderHost,
  fromSide: PaneSide,
  toSide: PaneSide,
  move: boolean,
  explicitPaths?: string[],
): Promise<void> {
  await runTransferEntriesFlow(host, fromSide, toSide, move, (h, s) => loadTab(h, s), explicitPaths);
}

export async function dropExternalFilesOp(host: CommanderHost, toSide: PaneSide, files: FileList): Promise<void> {
  await runDropExternalFilesFlow(host, toSide, files, (h, s) => loadTab(h, s));
}

export async function dropNativePathsOp(host: CommanderHost, toSide: PaneSide, paths: string[]): Promise<void> {
  await runDropNativePathsFlow(host, toSide, paths, (h, s) => loadTab(h, s));
}

export async function repeatLastTransferOp(host: CommanderHost): Promise<void> {
  await repeatLastTransferFlow(host, (h, s) => loadTab(h, s));
}

export async function transferOnlyDownloadOp(host: CommanderHost, remoteSide: PaneSide, remotePath: string): Promise<void> {
  await transferOnlyDownloadFlow(host, remoteSide, remotePath, (h, s) => loadTab(h, s));
}

export function mkdirOp(host: CommanderHost, side: PaneSide): void {
  const tab = activeTab(getPane(host.state, side));
  if (!tab.path || tab.transferOnlyMode) return;
  if (tab.mode === "remote" && !requireTabRemoteWrite(host, tab)) return;
  const srv = tab.mode === "remote" ? resolveTabServer(host, tab) : null;
  openTextPromptModal({
    title: `F7 New folder (${tab.mode})`,
    label: `Folder name inside ${tab.path}`,
    confirmLabel: "Create folder",
    activeSide: side,
    onConfirm: async (name) => {
      if (tab.mode === "local") await commanderApi.localMkdir(tab.path, name);
      else await commanderApi.remoteMkdir(srv!.serverId, tab.path, name);
      host.flash("ok", `Created folder "${name}".`);
      await loadTab(host, side);
    },
  });
}

export function renameOp(host: CommanderHost, side: PaneSide): void {
  const tab = activeTab(getPane(host.state, side));
  const target = selectedOrCursorEntries(tab)[0];
  if (!target || tab.transferOnlyMode) return;
  if (tab.mode === "remote" && !requireTabRemoteWrite(host, tab)) return;
  const srv = tab.mode === "remote" ? resolveTabServer(host, tab) : null;
  openTextPromptModal({
    title: `F2 Rename (${tab.mode})`,
    label: `New name for ${target.name}`,
    initialValue: target.name,
    confirmLabel: "Rename",
    activeSide: side,
    onConfirm: async (newName) => {
      if (tab.mode === "local") await commanderApi.localRename(target.path, newName);
      else await commanderApi.remoteRename(srv!.serverId, target.path, newName);
      host.flash("ok", `Renamed "${target.name}" to "${newName}".`);
      await loadTab(host, side);
    },
  });
}

export function deleteOp(host: CommanderHost, side: PaneSide): void {
  const tab = activeTab(getPane(host.state, side));
  const items = selectedOrCursorEntries(tab);
  if (items.length === 0 || tab.transferOnlyMode) return;
  if (tab.mode === "remote" && !requireTabRemoteWrite(host, tab)) return;
  const srv = tab.mode === "remote" ? resolveTabServer(host, tab) : null;
  openDeleteConfirmModal({
    side: tab.mode,
    paths: items.map((e) => e.path),
    isProd: srv ? srv.isProd : host.isProd,
    activeSide: side,
    onConfirm: async () => {
      for (const item of items) {
        if (tab.mode === "local") await commanderApi.localDelete(item.path);
        else await commanderApi.remoteDelete(srv!.serverId, item.path);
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
    activeSide: side,
    onJump: (bm) => {
      tab.mode = bm.side;
      if (bm.side === "remote" && !tab.remoteServerId) tab.remoteServerId = host.serverId;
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
  const next = createTab(cur.mode, cur.path, cur.remoteServerId, false);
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
  tab.transferOnlyMode = false;
  if (mode === "remote") {
    const preferred = tab.remoteServerId
      ?? (host.connected ? host.serverId : host.fleet?.find((s) => s.connection.state === "connected")?.profile.id ?? host.serverId);
    tab.remoteServerId = preferred;
    tab.path = "~";
  } else {
    tab.path = "";
  }
  tab.entries = [];
  tab.selected = [];
  void loadTab(host, side);
}

export function switchEndpointOp(host: CommanderHost, side: PaneSide, value: string): void {
  const tab = activeTab(getPane(host.state, side));
  tab.transferOnlyMode = false;
  tab.entries = [];
  tab.selected = [];
  if (value === "local") {
    tab.mode = "local";
    tab.followActiveServer = false;
    tab.path = "";
    void loadTab(host, side);
    return;
  }
  if (value.startsWith("wsl:")) {
    tab.mode = "local";
    tab.followActiveServer = false;
    const wslPath = value.slice(4);
    tab.path = wslPath;
    void loadTab(host, side, wslPath);
    return;
  }
  if (value.startsWith("server:")) {
    const sid = value.slice(7);
    tab.mode = "remote";
    tab.remoteServerId = sid;
    tab.followActiveServer = false;
    const snap = host.fleet?.find((s) => s.profile.id === sid);
    const startDir = snap?.profile.sshOptions?.defaultRemoteDir?.trim() || "~";
    tab.path = startDir;
    void loadTab(host, side, startDir);
  }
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
