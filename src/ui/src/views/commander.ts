import { copyTextSafe } from "../app-actions";
import { commanderApi } from "../commander-api";
import {
  addTabOp,
  closeTabOp,
  deleteOp,
  dropExternalFilesOp,
  getPane,
  loadTab,
  mkdirOp,
  openHotlistOp,
  otherSide,
  propertiesOp,
  renameOp,
  switchModeOp,
  transferEntriesOp,
  viewEntryOp,
  type CommanderHost,
} from "../commander-ops";
import { activeTab, formatShortBytes } from "../commander-types";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import { renderCommanderPane, visibleEntries } from "./commander-pane";
import { renderInlineHelp } from "./help-panel";

let activeKeydownHandler: ((ev: KeyboardEvent) => void) | null = null;

function bindCommanderKeys(host: CommanderHost): void {
  if (activeKeydownHandler) {
    window.removeEventListener("keydown", activeKeydownHandler);
    activeKeydownHandler = null;
  }
  const handler = (ev: KeyboardEvent) => {
    if (!document.querySelector(".cmd-workspace")) {
      window.removeEventListener("keydown", handler);
      if (activeKeydownHandler === handler) activeKeydownHandler = null;
      return;
    }
    if (document.querySelector("dialog[open]")) return;
    const tgt = ev.target as HTMLElement | null;
    if (tgt && (tgt.tagName === "INPUT" || tgt.tagName === "TEXTAREA" || tgt.tagName === "SELECT")) return;

    const side = host.state.activeSide;
    const tab = activeTab(getPane(host.state, side));
    const vis = visibleEntries(tab);

    if (ev.key === "Tab") {
      ev.preventDefault();
      host.state.activeSide = otherSide(side);
      host.render();
      return;
    }
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "t") {
      ev.preventDefault();
      addTabOp(host, side);
      return;
    }
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "w") {
      ev.preventDefault();
      closeTabOp(host, side);
      return;
    }
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "d") {
      ev.preventDefault();
      openHotlistOp(host, side);
      return;
    }
    if (ev.altKey && ev.key === "Enter") {
      ev.preventDefault();
      void propertiesOp(host, side);
      return;
    }
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      if (vis.length === 0) return;
      ev.preventDefault();
      const idx = Math.max(0, vis.findIndex((e) => e.path === tab.cursorPath));
      const next = ev.key === "ArrowDown" ? Math.min(vis.length - 1, idx + 1) : Math.max(0, idx - 1);
      tab.cursorPath = vis[next]!.path;
      host.render();
      return;
    }
    if (ev.key === " " || ev.key === "Insert") {
      if (!tab.cursorPath) return;
      ev.preventDefault();
      tab.selected = tab.selected.includes(tab.cursorPath)
        ? tab.selected.filter((p) => p !== tab.cursorPath)
        : [...tab.selected, tab.cursorPath];
      host.render();
      return;
    }
    if (ev.key === "Enter" && !ev.altKey && !ev.ctrlKey) {
      const entry = vis.find((e) => e.path === tab.cursorPath);
      if (entry) {
        ev.preventDefault();
        void viewEntryOp(host, side, entry);
      }
      return;
    }
    if (ev.key === "Backspace" && tab.parent) {
      ev.preventDefault();
      void loadTab(host, side, tab.parent);
      return;
    }
    if (ev.key === "F3") { ev.preventDefault(); void viewEntryOp(host, side); return; }
    if (ev.key === "F2" || (ev.shiftKey && ev.key === "F6")) { ev.preventDefault(); renameOp(host, side); return; }
    if (ev.key === "F5") { ev.preventDefault(); void transferEntriesOp(host, side, otherSide(side), false); return; }
    if (ev.key === "F6") { ev.preventDefault(); void transferEntriesOp(host, side, otherSide(side), true); return; }
    if (ev.key === "F7") { ev.preventDefault(); mkdirOp(host, side); return; }
    if (ev.key === "F8") { ev.preventDefault(); deleteOp(host, side); return; }
  };
  activeKeydownHandler = handler;
  window.addEventListener("keydown", handler);
}

export function renderCommanderView(host: CommanderHost, extraActions?: HTMLElement | null): HTMLElement {
  bindCommanderKeys(host);

  const activeTransfers = Object.values(host.state.transfers);
  const transferBanner = activeTransfers.length > 0
    ? el(
        "section",
        { className: "card", style: "padding:12px 14px;" },
        ...activeTransfers.map((tr) => {
          const pct = tr.totalBytes > 0 ? Math.min(100, Math.round((tr.bytesTransferred / tr.totalBytes) * 100)) : 0;
          return el(
            "div",
            { style: "display:flex;flex-direction:column;gap:6px;" },
            el(
              "div",
              { className: "card-head" },
              el("strong", null, `${tr.direction === "upload" ? "Uploading" : "Downloading"} ${tr.sourcePath} -> ${tr.destPath}`),
              el(
                "div",
                { className: "row-actions" },
                statusPill("accent", tr.status === "verifying" ? "Verifying SHA-256..." : `${pct}% · ${formatShortBytes(tr.bytesTransferred)} / ${formatShortBytes(tr.totalBytes)}`),
                el("button", { type: "button", className: "btn danger sm", onClick: () => { void commanderApi.cancelTransfer(tr.transferId); } }, t("common.cancel")),
              ),
            ),
            el("div", { className: "bar-track" }, el("div", { className: "bar-fill", style: `width:${pct}%` })),
          );
        }),
      )
    : null;

  const paneCb = {
    onFocusSide: (side: "left" | "right") => {
      if (host.state.activeSide !== side) { host.state.activeSide = side; host.render(); }
    },
    onSwitchMode: (side: "left" | "right", mode: "local" | "remote") => switchModeOp(host, side, mode),
    onSelectTab: (side: "left" | "right", tabId: string) => {
      getPane(host.state, side).activeTabId = tabId;
      host.state.activeSide = side;
      host.render();
    },
    onNewTab: (side: "left" | "right") => addTabOp(host, side),
    onCloseTab: (side: "left" | "right", tabId: string) => closeTabOp(host, side, tabId),
    onNavigate: (side: "left" | "right", path: string) => { void loadTab(host, side, path); },
    onRefresh: (side: "left" | "right") => { void loadTab(host, side); },
    onFilterChange: (side: "left" | "right", filter: string) => {
      activeTab(getPane(host.state, side)).filter = filter;
      host.render();
    },
    onSortChange: (side: "left" | "right", col: "name" | "size" | "modified") => {
      const tb = activeTab(getPane(host.state, side));
      if (tb.sortBy === col) tb.sortAsc = !tb.sortAsc;
      else { tb.sortBy = col; tb.sortAsc = true; }
      host.render();
    },
    onSetCursor: (side: "left" | "right", path: string) => {
      activeTab(getPane(host.state, side)).cursorPath = path;
      host.render();
    },
    onToggleSelect: (side: "left" | "right", path: string) => {
      const tb = activeTab(getPane(host.state, side));
      tb.selected = tb.selected.includes(path) ? tb.selected.filter((p) => p !== path) : [...tb.selected, path];
      host.render();
    },
    onOpenEntry: (side: "left" | "right", entry: import("../commander-types").CommanderEntry) => {
      void viewEntryOp(host, side, entry);
    },
    onQuickDownload: (entry: import("../commander-types").CommanderEntry) => {
      void host.quickDownload(entry.path);
    },
    onOpenHotlist: (side: "left" | "right") => openHotlistOp(host, side),
    onDropInternal: (fromSide: "left" | "right", toSide: "left" | "right", paths: string[]) => {
      void transferEntriesOp(host, fromSide, toSide, false, paths);
    },
    onDropExternalFiles: (toSide: "left" | "right", files: FileList) => {
      void dropExternalFilesOp(host, toSide, files);
    },
  };

  const activeSide = host.state.activeSide;
  const activePaneTab = activeTab(getPane(host.state, activeSide));
  const oppTab = activeTab(getPane(host.state, otherSide(activeSide)));
  const remoteWriteLocked = !host.interactiveShell;

  const fnBar = el(
    "div",
    { className: "cmd-fn-bar", role: "toolbar", "aria-label": "Commander function keys" },
    fnBtn("F3", "View", () => { void viewEntryOp(host, activeSide); }, false),
    fnBtn("F5", "Copy", () => { void transferEntriesOp(host, activeSide, otherSide(activeSide), false); }, oppTab.mode === "remote" && remoteWriteLocked),
    fnBtn("F6", "Move", () => { void transferEntriesOp(host, activeSide, otherSide(activeSide), true); }, (activePaneTab.mode === "remote" || oppTab.mode === "remote") && remoteWriteLocked),
    fnBtn("F7", "Mkdir", () => mkdirOp(host, activeSide), activePaneTab.mode === "remote" && remoteWriteLocked),
    fnBtn("F8", "Delete", () => deleteOp(host, activeSide), activePaneTab.mode === "remote" && remoteWriteLocked),
    fnBtn("F2", "Rename", () => renameOp(host, activeSide), activePaneTab.mode === "remote" && remoteWriteLocked),
    fnBtn("Alt+Enter", "Properties", () => { void propertiesOp(host, activeSide); }, false),
    fnBtn("Ctrl+D", "Hotlist", () => openHotlistOp(host, activeSide), false),
    fnBtn("Tab", "Switch pane", () => { host.state.activeSide = otherSide(activeSide); host.render(); }, false),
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
          el("div", null, el("h3", null, preview.path), el("div", { className: "muted" }, `${formatShortBytes(preview.size)}${preview.truncated ? " (truncated to 128 KiB)" : ""}`)),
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

  return el(
    "div",
    { className: "main-inner cmd-workspace", style: "max-width:1440px;" },
    el(
      "section",
      { className: host.isProd ? "card env-prod" : "card", style: "padding:12px 16px;" },
      el(
        "div",
        { className: "card-head" },
        el(
          "div",
          null,
          el("h2", null, t("files.commanderTitle")),
          el("div", { className: "muted" }, "Dual-pane Local <-> Remote and Remote <-> Remote manager over pinned native OpenSSH with SHA-256 verification and drag-and-drop."),
        ),
        el(
          "div",
          { className: "row-actions" },
          host.isProd ? statusPill("warn", t("topbar.prodBadge")) : null,
          statusPill(host.interactiveShell ? "ok" : "warn", host.interactiveShell ? "Read/Write (Interactive shell)" : "Read-Only (View)"),
          extraActions ?? null,
        ),
      ),
      remoteWriteLocked
        ? el("div", { className: "banner warn", role: "note" }, "Read-only mode: browsing, F3 Viewer, and downloads work under View. Enable Interactive shell in Access & checks for uploads (F5), move (F6), mkdir (F7), delete (F8), and chmod.")
        : null,
    ),
    renderInlineHelp("files"),
    transferBanner,
    el(
      "div",
      { className: "cmd-grid" },
      renderCommanderPane("left", host.state.left, activeSide === "left", host.connected, host.interactiveShell, paneCb),
      renderCommanderPane("right", host.state.right, activeSide === "right", host.connected, host.interactiveShell, paneCb),
    ),
    fnBar,
    previewCard,
  );
}

function fnBtn(key: string, label: string, onClick: () => void, disabled: boolean): HTMLButtonElement {
  return el(
    "button",
    { type: "button", className: "btn sm cmd-fn-btn", disabled, onClick },
    el("kbd", { className: "cmd-kbd" }, key),
    el("span", null, label),
  );
}
