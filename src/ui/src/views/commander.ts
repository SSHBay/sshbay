import { copyTextSafe } from "../app-actions";
import { commanderApi } from "../commander-api";
import {
  addTabOp,
  closeTabOp,
  copyCliCommandOp,
  deleteOp,
  dropExternalFilesOp,
  dropNativePathsOp,
  getPane,
  isActiveTransferStatus,
  loadTab,
  mkdirOp,
  openHotlistOp,
  otherSide,
  propertiesOp,
  renameOp,
  repeatLastTransferOp,
  resolveTabServer,
  switchEndpointOp,
  switchModeOp,
  transferEntriesOp,
  transferOnlyDownloadOp,
  transferOnlyUploadOp,
  viewEntryOp,
  type CommanderHost,
} from "../commander-ops";
import { activeTab, formatShortBytes, type CommanderEntry, type PaneSide } from "../commander-types";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import { bindCommanderShortcutHost, syncCommanderActivePaneDom } from "./commander-keys";
import { openCommanderActionsModal, openShortcutsCheatSheetModal } from "./commander-menus";
import { renderCommanderPane } from "./commander-pane";
import { renderInlineHelp } from "./help-panel";

function applySort(host: CommanderHost, side: PaneSide, col: "name" | "size" | "modified"): void {
  const tb = activeTab(getPane(host.state, side));
  if (tb.sortBy === col) tb.sortAsc = !tb.sortAsc;
  else { tb.sortBy = col; tb.sortAsc = true; }
  host.render();
}

function openActionsForSide(host: CommanderHost, side: PaneSide, title: string): void {
  const srcTab = activeTab(getPane(host.state, side));
  const opp = otherSide(side);
  const oppTab = activeTab(getPane(host.state, opp));
  const srcSrv = srcTab.mode === "remote" ? resolveTabServer(host, srcTab) : null;
  const oppSrv = oppTab.mode === "remote" ? resolveTabServer(host, oppTab) : null;
  const srcLocked = (srcTab.mode === "remote" && !(srcSrv?.interactiveShell ?? host.interactiveShell)) || srcTab.transferOnlyMode;
  const oppLocked = oppTab.mode === "remote" && !(oppSrv?.interactiveShell ?? host.interactiveShell);

  openCommanderActionsModal(
    title,
    [
      { label: t("cmd.fnView"), shortcut: "F3", onRun: () => { void viewEntryOp(host, side); } },
      { label: t("cmd.fnCopy"), shortcut: "F5", disabled: oppLocked, onRun: () => { void transferEntriesOp(host, side, opp, false); } },
      { label: t("cmd.fnMove"), shortcut: "F6", disabled: srcLocked || oppLocked, onRun: () => { void transferEntriesOp(host, side, opp, true); } },
      { label: t("cmd.fnRename"), shortcut: "F2", disabled: srcLocked, onRun: () => renameOp(host, side) },
      { label: t("cmd.fnMkdir"), shortcut: "F7", disabled: srcLocked, onRun: () => mkdirOp(host, side) },
      { label: t("cmd.fnDelete"), shortcut: "F8", disabled: srcLocked, danger: true, onRun: () => deleteOp(host, side) },
      { label: t("cmd.fnProps"), shortcut: "Alt+Enter", onRun: () => { void propertiesOp(host, side); } },
      { label: t("cmd.sortByName"), shortcut: "Alt+1", onRun: () => applySort(host, side, "name") },
      { label: t("cmd.sortBySize"), shortcut: "Alt+2", onRun: () => applySort(host, side, "size") },
      { label: t("cmd.sortByModified"), shortcut: "Alt+3", onRun: () => applySort(host, side, "modified") },
      { label: t("cmd.copyScpPwsh"), onRun: () => { void copyCliCommandOp(host, "pwsh"); } },
      { label: t("cmd.copyScpPosix"), onRun: () => { void copyCliCommandOp(host, "posix"); } },
      { label: t("cmd.copySftpBatch"), onRun: () => { void copyCliCommandOp(host, "sftp"); } },
      ...(host.onSaveSnippet
        ? [{ label: t("cmd.saveAsSnippet"), onRun: () => { void copyCliCommandOp(host, "snippet"); } }]
        : []),
      { label: t("cmd.repeatLast"), disabled: !host.state.lastTransferSpec, onRun: () => { void repeatLastTransferOp(host); } },
    ],
    side,
  );
}

export function renderCommanderView(host: CommanderHost, extraActions?: HTMLElement | null): HTMLElement {
  bindCommanderShortcutHost(host);

  const activeTransfers = Object.values(host.state.transfers).filter((tr) => isActiveTransferStatus(tr.status));
  const transferBanner = activeTransfers.length > 0
    ? el(
        "section",
        { className: "card", style: "padding:12px 14px;" },
        ...activeTransfers.map((tr) => {
          const pct = tr.totalBytes > 0 ? Math.min(100, Math.round((tr.bytesTransferred / tr.totalBytes) * 100)) : 0;
          const dirLabel = tr.direction === "upload" ? t("transfer.dirUpload") : tr.direction === "bridge" ? t("transfer.dirBridge") : t("transfer.dirDownload");
          return el(
            "div",
            { style: "display:flex;flex-direction:column;gap:6px;" },
            el(
              "div",
              { className: "card-head" },
              el("strong", null, `${dirLabel}: ${tr.sourcePath} -> ${tr.destPath}`),
              el(
                "div",
                { className: "row-actions" },
                statusPill("accent", tr.status === "verifying" ? t("transfer.statusVerifying") : `${pct}% · ${formatShortBytes(tr.bytesTransferred)} / ${formatShortBytes(tr.totalBytes)}`),
                el("button", { type: "button", className: "btn danger sm", onClick: () => { void commanderApi.cancelTransfer(tr.transferId); } }, t("common.cancel")),
              ),
            ),
            el(
              "div",
              { className: "bar-track", role: "progressbar", "aria-label": `${dirLabel} ${tr.sourcePath}`, "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(pct) },
              el("div", { className: "bar-fill", style: `width:${pct}%` }),
            ),
          );
        }),
      )
    : null;

  const leftTab = activeTab(host.state.left);
  const rightTab = activeTab(host.state.right);
  const leftSrv = resolveTabServer(host, leftTab);
  const rightSrv = resolveTabServer(host, rightTab);
  const allLocalRoots = leftTab.roots.length > 0 ? leftTab.roots : rightTab.roots;
  const epCtx = {
    fleet: host.fleet ?? [],
    serverTags: host.serverTags ?? {},
    activeServerId: host.serverId,
    localRoots: allLocalRoots,
  };

  const paneCb = {
    onFocusSide: (side: PaneSide, silent = false) => {
      if (host.state.activeSide !== side) {
        host.state.activeSide = side;
        if (silent) {
          syncCommanderActivePaneDom(host);
        } else {
          host.render();
        }
      }
    },
    onSwitchMode: (side: PaneSide, mode: "local" | "remote") => switchModeOp(host, side, mode),
    onSwitchEndpoint: (side: PaneSide, val: string) => switchEndpointOp(host, side, val),
    onSelectTab: (side: PaneSide, tabId: string) => {
      getPane(host.state, side).activeTabId = tabId;
      host.state.activeSide = side;
      host.render();
    },
    onNewTab: (side: PaneSide) => addTabOp(host, side),
    onCloseTab: (side: PaneSide, tabId: string) => closeTabOp(host, side, tabId),
    onNavigate: (side: PaneSide, path: string) => { void loadTab(host, side, path); },
    onRefresh: (side: PaneSide) => { void loadTab(host, side); },
    onFilterChange: (side: PaneSide, filter: string) => { activeTab(getPane(host.state, side)).filter = filter; },
    onSortChange: (side: PaneSide, col: "name" | "size" | "modified") => applySort(host, side, col),
    onSetCursor: (side: PaneSide, path: string) => {
      activeTab(getPane(host.state, side)).cursorPath = path;
      host.render();
    },
    onToggleSelect: (side: PaneSide, path: string) => {
      const tb = activeTab(getPane(host.state, side));
      tb.selected = tb.selected.includes(path) ? tb.selected.filter((p) => p !== path) : [...tb.selected, path];
      host.render();
      document.querySelector<HTMLElement>(`[data-cmd-list="${side}"]`)?.focus({ preventScroll: true });
    },
    onOpenEntry: (side: PaneSide, entry: CommanderEntry) => { void viewEntryOp(host, side, entry, "enter"); },
    onQuickDownload: (side: PaneSide, entry: CommanderEntry) => {
      const tb = activeTab(getPane(host.state, side));
      const srv = resolveTabServer(host, tb);
      void host.quickDownload(entry.path, srv.serverId);
    },
    onOpenHotlist: (side: PaneSide) => openHotlistOp(host, side),
    onOpenContextMenu: (side: PaneSide, entry: CommanderEntry) => {
      openActionsForSide(host, side, `${t("cmd.contextMenuLabel")}: ${entry.name}`);
    },
    onDropInternal: (fromSide: PaneSide, toSide: PaneSide, paths: string[]) => {
      void transferEntriesOp(host, fromSide, toSide, false, paths);
    },
    onDropExternalFiles: (toSide: PaneSide, files: FileList) => { void dropExternalFilesOp(host, toSide, files); },
    onDropNativePaths: (toSide: PaneSide, paths: string[]) => { void dropNativePathsOp(host, toSide, paths); },
    onTransferOnlyUpload: (side: PaneSide, remoteDir: string) => { void transferOnlyUploadOp(host, side, remoteDir); },
    onTransferOnlyDownload: (side: PaneSide, remotePath: string) => { void transferOnlyDownloadOp(host, side, remotePath); },
  };

  const initialSide = host.state.activeSide;
  const activePaneTab = activeTab(getPane(host.state, initialSide));
  const oppTab = activeTab(getPane(host.state, otherSide(initialSide)));
  const activeSrv = resolveTabServer(host, activePaneTab);
  const oppSrv = resolveTabServer(host, oppTab);
  const activeRemoteLocked = activePaneTab.mode === "remote" && !activeSrv.interactiveShell;
  const oppRemoteLocked = oppTab.mode === "remote" && !oppSrv.interactiveShell;
  const activeTransferOnly = activePaneTab.transferOnlyMode;

  const remotePanes = [
    ...(leftTab.mode === "remote" ? [leftSrv] : []),
    ...(rightTab.mode === "remote" ? [rightSrv] : []),
  ];
  const anyProd = remotePanes.length > 0 ? remotePanes.some((s) => s.isProd) : false;
  const anyRemoteReadOnly = remotePanes.some((s) => !s.interactiveShell);

  // Every handler reads `host.state.activeSide` dynamically at click time (`C2`).
  const fnBar = el(
    "div",
    { className: "cmd-fn-bar", role: "toolbar", "aria-label": "Commander function keys" },
    fnBtn("F3", t("cmd.fnView"), () => { void viewEntryOp(host, host.state.activeSide); }, false),
    fnBtn("F5", t("cmd.fnCopy"), () => { const s = host.state.activeSide; void transferEntriesOp(host, s, otherSide(s), false); }, oppRemoteLocked),
    fnBtn("F6", t("cmd.fnMove"), () => { const s = host.state.activeSide; void transferEntriesOp(host, s, otherSide(s), true); }, activeRemoteLocked || oppRemoteLocked || activeTransferOnly),
    fnBtn("F7", t("cmd.fnMkdir"), () => mkdirOp(host, host.state.activeSide), activeRemoteLocked || activeTransferOnly),
    fnBtn("F8", t("cmd.fnDelete"), () => deleteOp(host, host.state.activeSide), activeRemoteLocked || activeTransferOnly),
    fnBtn("F2", t("cmd.fnRename"), () => renameOp(host, host.state.activeSide), activeRemoteLocked || activeTransferOnly),
    fnBtn("Alt+Enter", t("cmd.fnProps"), () => { void propertiesOp(host, host.state.activeSide); }, false),
    fnBtn("Ctrl+D", t("cmd.fnHotlist"), () => openHotlistOp(host, host.state.activeSide), false),
    fnBtn("F9", t("cmd.fnSwitchPane"), () => { host.state.activeSide = otherSide(host.state.activeSide); host.render(); }, false),
  );

  const preview = host.state.inlinePreview;
  const copyLbl = el("span", null, "Copy text");
  const previewCard = preview
    ? el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "card-head" },
          el("div", null, el("h3", null, preview.path), el("div", { className: "muted" }, `${formatShortBytes(preview.size)}${preview.truncated ? ` (${t("cmd.viewerTruncated")})` : ""}`)),
          el(
            "div",
            { className: "row-actions" },
            !preview.binary
              ? el("button", { type: "button", className: "btn sm", onClick: () => { void copyTextSafe(preview.content).then((ok) => { if (ok) copyLbl.textContent = t("common.copied"); }); } }, icon("copy", 13), copyLbl)
              : null,
            el("button", { type: "button", className: "btn ghost sm", onClick: () => { host.state.inlinePreview = null; host.render(); } }, t("common.close")),
          ),
        ),
        preview.binary
          ? el("pre", { className: "log-box", style: "max-height:260px;" }, preview.hexPreview)
          : el("pre", { className: "log-box", style: "max-height:260px;" }, preview.content || "(Empty file)"),
      )
    : null;

  const grid = el(
    "div",
    { className: "cmd-grid", tabIndex: 0, "aria-label": "Dual-pane file list" },
    renderCommanderPane("left", host.state.left, initialSide === "left", leftSrv.connected, leftSrv.interactiveShell, epCtx, paneCb),
    renderCommanderPane("right", host.state.right, initialSide === "right", rightSrv.connected, rightSrv.interactiveShell, epCtx, paneCb),
  );

  const classicBtn = host.onToggleClassicTabMode
    ? el(
        "button",
        {
          type: "button",
          className: host.classicTabMode ? "btn sm primary" : "btn ghost sm",
          "aria-pressed": host.classicTabMode ? "true" : "false",
          "data-focus-key": "cmd-kb-mode",
          title: t("cmd.kbModeTitle"),
          onClick: () => host.onToggleClassicTabMode!(!host.classicTabMode),
        },
        host.classicTabMode ? t("cmd.kbModeClassic") : t("cmd.kbModeDefault"),
      )
    : null;

  return el(
    "div",
    { className: "main-inner cmd-workspace", style: "max-width:1440px;" },
    el(
      "section",
      { className: anyProd ? "card env-prod" : "card", style: "padding:12px 16px;" },
      el(
        "div",
        { className: "card-head" },
        el("div", null, el("h2", null, t("files.commanderTitle")), el("div", { className: "muted" }, t("cmd.subtitle"))),
        el(
          "div",
          { className: "row-actions" },
          anyProd ? statusPill("warn", t("topbar.prodBadge")) : null,
          remotePanes.length > 0 ? statusPill(anyRemoteReadOnly ? "warn" : "ok", anyRemoteReadOnly ? t("cmd.modeRo") : t("cmd.modeRw")) : null,
          el("button", { type: "button", className: "btn sm", onClick: () => openActionsForSide(host, host.state.activeSide, t("cmd.actionsMenu")) }, t("cmd.actionsMenu")),
          classicBtn,
          el("button", { type: "button", className: "btn ghost sm", onClick: () => openShortcutsCheatSheetModal(host.state.activeSide) }, t("cmd.shortcutsBtn")),
          extraActions ?? null,
        ),
      ),
      anyRemoteReadOnly ? el("div", { className: "banner warn", role: "note" }, t("cmd.roBanner")) : null,
      host.classicTabMode ? el("div", { className: "banner", role: "note" }, t("cmd.kbClassicHint")) : null,
    ),
    renderInlineHelp("files"),
    transferBanner,
    grid,
    fnBar,
    previewCard,
  );
}

function fnBtn(key: string, label: string, onClick: () => void, disabled: boolean): HTMLButtonElement {
  return el(
    "button",
    { type: "button", className: "btn sm cmd-fn-btn", "data-fn-key": key, disabled, onClick },
    el("kbd", { className: "cmd-kbd" }, key),
    el("span", null, label),
  );
}
