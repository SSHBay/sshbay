/** Commander keyboard architecture (`WP-04` / `Decision 3A`: single-tab-stop default + Classic Tab Mode). */

import {
  addTabOp,
  closeTabOp,
  deleteOp,
  getPane,
  loadTab,
  mkdirOp,
  openHotlistOp,
  otherSide,
  propertiesOp,
  renameOp,
  resolveTabServer,
  transferEntriesOp,
  viewEntryOp,
  type CommanderHost,
} from "../commander-ops";
import { activeTab, type PaneSide } from "../commander-types";
import { t } from "../i18n";
import { registerShortcutHandler, type ShortcutContext } from "../shortcuts";
import { openShortcutsCheatSheetModal } from "./commander-menus";
import { visibleEntries } from "./commander-pane";

let currentHost: CommanderHost | null = null;
let uninstallShortcut: (() => void) | null = null;

/** Keeps active-pane chrome and Function Bar disabled states aligned when `activeSide` changes without full re-render (`C2`). */
export function syncCommanderActivePaneDom(host: CommanderHost): void {
  const side = host.state.activeSide;
  for (const pane of document.querySelectorAll<HTMLElement>(".cmd-pane")) {
    pane.classList.toggle("cmd-pane-active", pane.getAttribute("data-pane-side") === side);
  }
  const activeTabObj = activeTab(getPane(host.state, side));
  const oppTabObj = activeTab(getPane(host.state, otherSide(side)));
  const activeSrv = resolveTabServer(host, activeTabObj);
  const oppSrv = resolveTabServer(host, oppTabObj);
  const activeLocked = activeTabObj.mode === "remote" && !activeSrv.interactiveShell;
  const oppLocked = oppTabObj.mode === "remote" && !oppSrv.interactiveShell;
  const activeTransferOnly = activeTabObj.transferOnlyMode;

  const states: Record<string, boolean> = {
    F5: oppLocked,
    F6: activeLocked || oppLocked || activeTransferOnly,
    F7: activeLocked || activeTransferOnly,
    F8: activeLocked || activeTransferOnly,
    F2: activeLocked || activeTransferOnly,
  };
  for (const btn of document.querySelectorAll<HTMLButtonElement>(".cmd-fn-bar button[data-fn-key]")) {
    const key = btn.getAttribute("data-fn-key");
    if (key && key in states) btn.disabled = Boolean(states[key]);
  }
}

export function focusListSide(host: CommanderHost, side: PaneSide): void {
  host.state.activeSide = side;
  syncCommanderActivePaneDom(host);
  document.querySelector<HTMLElement>(`[data-cmd-list="${side}"]`)?.focus();
}

function scrollCursorIntoView(side: PaneSide): void {
  const row = document.querySelector<HTMLElement>(`[data-pane-side="${side}"] .cmd-row-cursor`);
  if (row && typeof row.scrollIntoView === "function") row.scrollIntoView({ block: "nearest" });
}

function firstRightHeaderControl(): HTMLElement | null {
  return document.querySelector<HTMLElement>('[data-pane-side="right"] .tab-btn:not(:disabled)');
}

function firstEnabledFnButton(): HTMLButtonElement | null {
  return document.querySelector<HTMLButtonElement>(".cmd-fn-bar button:not(:disabled)");
}

function handleTabNavigation(host: CommanderHost, ev: KeyboardEvent): boolean {
  const target = ev.target instanceof HTMLElement ? ev.target : null;
  if (!target) return false;
  const classic = Boolean(host.classicTabMode);

  // Symmetric boundary routing in Default Mode (`C3`):
  // Left header -> Right header -> Left list -> Right list -> Function Bar (zero skipped controls, zero traps).
  if (!classic) {
    const leftFilter = document.querySelector<HTMLElement>('[data-cmd-filter="left"]');
    const rightFilter = document.querySelector<HTMLElement>('[data-cmd-filter="right"]');
    const rightHead = firstRightHeaderControl();

    if (target === leftFilter && !ev.shiftKey && rightHead) {
      ev.preventDefault();
      rightHead.focus();
      return true;
    }
    if (target === rightHead && ev.shiftKey && leftFilter) {
      ev.preventDefault();
      leftFilter.focus();
      return true;
    }
    if (target === rightFilter && !ev.shiftKey) {
      ev.preventDefault();
      focusListSide(host, "left");
      return true;
    }
  }

  // Only intercept Tab when focus is directly on `[data-cmd-list]` (never on Transfer-Only child inputs/buttons).
  const listSide = target.getAttribute("data-cmd-list") as PaneSide | null;
  if (listSide === "left") {
    if (!ev.shiftKey) {
      ev.preventDefault();
      focusListSide(host, "right");
      return true;
    }
    if (classic) {
      ev.preventDefault();
      focusListSide(host, "right");
      return true;
    }
    const rightFilter = document.querySelector<HTMLElement>('[data-cmd-filter="right"]');
    if (rightFilter) {
      ev.preventDefault();
      rightFilter.focus();
      return true;
    }
    return false;
  }
  if (listSide === "right") {
    if (!ev.shiftKey) {
      ev.preventDefault();
      if (classic) focusListSide(host, "left");
      else firstEnabledFnButton()?.focus();
      return true;
    }
    ev.preventDefault();
    focusListSide(host, "left");
    return true;
  }

  if (!classic && ev.shiftKey && target.closest(".cmd-fn-bar")) {
    const firstFn = firstEnabledFnButton();
    if (firstFn === target) {
      ev.preventDefault();
      focusListSide(host, "right");
      return true;
    }
  }
  return false;
}

function sortActivePane(host: CommanderHost, col: "name" | "size" | "modified"): void {
  const tb = activeTab(getPane(host.state, host.state.activeSide));
  if (tb.sortBy === col) tb.sortAsc = !tb.sortAsc;
  else { tb.sortBy = col; tb.sortAsc = true; }
  host.render();
}

export function handleCommanderShortcut(host: CommanderHost, ev: KeyboardEvent, ctx: ShortcutContext): boolean {
  if (!document.querySelector(".cmd-workspace")) return false;
  if (ctx.inDialog || ctx.inPopover || ctx.inTerminal) return false;

  const mod = ev.ctrlKey || ev.metaKey;
  const classic = Boolean(host.classicTabMode);
  const tgt = ev.target instanceof HTMLElement ? ev.target : null;

  // Classic Tab Mode below-grid / landmark exit (`Ctrl+F6`) jumps to Function Bar so forward Tab reaches below-grid controls.
  if (classic && mod && ev.key === "F6") {
    ev.preventDefault();
    const fnBtn = firstEnabledFnButton();
    const kbBtn = document.querySelector<HTMLElement>('[data-focus-key="cmd-kb-mode"]');
    const dest = tgt?.closest(".cmd-fn-bar") ? (kbBtn ?? fnBtn) : (fnBtn ?? kbBtn ?? document.getElementById("main"));
    dest?.focus();
    host.flash("ok", t("cmd.kbClassicExited"));
    return true;
  }

  // Allow Left/Right quick-filter boundary Tab routing in Default Mode even though `<input>` is a typing target.
  if (ev.key === "Tab" && (!ctx.inTypingTarget || tgt?.hasAttribute("data-cmd-filter"))) {
    return handleTabNavigation(host, ev);
  }
  if (ctx.inTypingTarget) return false;

  const side = host.state.activeSide;
  const tab = activeTab(getPane(host.state, side));
  const vis = visibleEntries(tab);

  if (ev.key === "Escape") {
    if (host.state.inlinePreview) {
      ev.preventDefault();
      host.state.inlinePreview = null;
      host.render();
      return true;
    }
    if (tab.filter) {
      ev.preventDefault();
      tab.filter = "";
      host.render();
      return true;
    }
    if (classic && tgt?.hasAttribute("data-cmd-list")) {
      ev.preventDefault();
      const exitTarget = document.querySelector<HTMLElement>('[data-focus-key="cmd-kb-mode"]') ?? firstEnabledFnButton() ?? document.getElementById("main");
      exitTarget?.focus();
      host.flash("ok", t("cmd.kbClassicExited"));
      return true;
    }
    return false;
  }

  if (ev.key === "F9" || (ev.altKey && (ev.key === "ArrowLeft" || ev.key === "ArrowRight"))) {
    ev.preventDefault();
    const nextSide: PaneSide = ev.key === "ArrowLeft" ? "left" : ev.key === "ArrowRight" ? "right" : otherSide(side);
    focusListSide(host, nextSide);
    return true;
  }
  if (mod && ev.key.toLowerCase() === "t") { ev.preventDefault(); addTabOp(host, side); return true; }
  if (mod && ev.key.toLowerCase() === "w") { ev.preventDefault(); closeTabOp(host, side); return true; }
  if (mod && ev.key.toLowerCase() === "d") { ev.preventDefault(); openHotlistOp(host, side); return true; }
  if (mod && ev.key.toLowerCase() === "r") { ev.preventDefault(); void loadTab(host, side); return true; }
  if (mod && ev.key.toLowerCase() === "f") {
    ev.preventDefault();
    const filterEl = document.querySelector<HTMLInputElement>(`[data-cmd-filter="${side}"]`);
    filterEl?.focus();
    filterEl?.select();
    return true;
  }
  if (mod && ev.key.toLowerCase() === "l") {
    ev.preventDefault();
    const pathEl = document.querySelector<HTMLInputElement>(`[data-pane-side="${side}"] .cmd-path-input`);
    pathEl?.focus();
    pathEl?.select();
    return true;
  }
  if (ev.altKey && ev.key.toLowerCase() === "e") {
    ev.preventDefault();
    const epEl = document.querySelector<HTMLElement>(`[data-pane-side="${side}"] [data-cmd-endpoint]`)
      ?? document.querySelector<HTMLElement>(`[data-pane-side="${side}"] .tab-btn`);
    epEl?.focus();
    return true;
  }
  if (ev.altKey && (ev.key === "1" || ev.key === "2" || ev.key === "3")) {
    ev.preventDefault();
    sortActivePane(host, ev.key === "1" ? "name" : ev.key === "2" ? "size" : "modified");
    return true;
  }
  if (mod && ev.key.toLowerCase() === "a") {
    if (vis.length === 0) return false;
    ev.preventDefault();
    tab.selected = vis.map((e) => e.path);
    host.render();
    return true;
  }
  if (ev.altKey && ev.key === "Enter") { ev.preventDefault(); void propertiesOp(host, side); return true; }
  if (ev.key === "?") { ev.preventDefault(); openShortcutsCheatSheetModal(side); return true; }

  // Scope list-cursor navigation and item activation strictly to `.cmd-grid` non-control targets (`C3.4`).
  const onNativeControl = Boolean(tgt?.closest("button, a, summary, [role='button'], input, select, textarea"));
  const inGrid = Boolean(tgt?.closest(".cmd-grid"));

  if (inGrid && !onNativeControl) {
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp" || ev.key === "Home" || ev.key === "End" || ev.key === "PageDown" || ev.key === "PageUp") {
      if (vis.length === 0) return false;
      ev.preventDefault();
      const idx = Math.max(0, vis.findIndex((e) => e.path === tab.cursorPath));
      let next = idx;
      if (ev.key === "ArrowDown") next = Math.min(vis.length - 1, idx + 1);
      else if (ev.key === "ArrowUp") next = Math.max(0, idx - 1);
      else if (ev.key === "Home") next = 0;
      else if (ev.key === "End") next = vis.length - 1;
      else if (ev.key === "PageDown") next = Math.min(vis.length - 1, idx + 10);
      else if (ev.key === "PageUp") next = Math.max(0, idx - 10);
      tab.cursorPath = vis[next]!.path;
      host.render();
      scrollCursorIntoView(side);
      const sr = document.querySelector<HTMLElement>(`[data-cmd-sr-status="${side}"]`);
      if (sr) sr.textContent = `${vis[next]!.name}${tab.selected.length > 0 ? `, ${tab.selected.length} selected` : ""}`;
      return true;
    }
    if (ev.key === " " || ev.key === "Insert") {
      const curPath = tab.cursorPath ?? vis[0]?.path ?? null;
      if (!curPath) return false;
      ev.preventDefault();
      tab.cursorPath = curPath;
      tab.selected = tab.selected.includes(curPath)
        ? tab.selected.filter((p) => p !== curPath)
        : [...tab.selected, curPath];
      if (ev.key === "Insert") {
        const idx = vis.findIndex((e) => e.path === curPath);
        if (idx >= 0 && idx + 1 < vis.length) tab.cursorPath = vis[idx + 1]!.path;
      }
      host.render();
      scrollCursorIntoView(side);
      const curEntry = vis.find((e) => e.path === tab.cursorPath);
      const sr = document.querySelector<HTMLElement>(`[data-cmd-sr-status="${side}"]`);
      if (sr && curEntry) sr.textContent = `${curEntry.name}, ${tab.selected.length} selected`;
      return true;
    }
    if (ev.key === "Enter" && !ev.altKey && !mod) {
      const entry = vis.find((e) => e.path === tab.cursorPath) ?? vis[0];
      if (entry) { ev.preventDefault(); void viewEntryOp(host, side, entry, "enter"); return true; }
      return false;
    }
    if (ev.key === "Backspace" && tab.parent) {
      ev.preventDefault();
      void loadTab(host, side, tab.parent);
      return true;
    }
  }

  if (ev.key === "F2" || (ev.shiftKey && ev.key === "F6")) { ev.preventDefault(); renameOp(host, side); return true; }
  if (ev.key === "F3") { ev.preventDefault(); void viewEntryOp(host, side, undefined, "view"); return true; }
  if (ev.key === "F4") { ev.preventDefault(); host.flash("ok", t("cmd.f4Notice")); return true; }
  if (ev.key === "F5") { ev.preventDefault(); void transferEntriesOp(host, side, otherSide(side), false); return true; }
  if (ev.key === "F6" && !ev.shiftKey && !mod) { ev.preventDefault(); void transferEntriesOp(host, side, otherSide(side), true); return true; }
  if (ev.key === "F7") { ev.preventDefault(); mkdirOp(host, side); return true; }
  if (ev.key === "F8" || (inGrid && !onNativeControl && ev.key === "Delete")) { ev.preventDefault(); deleteOp(host, side); return true; }
  return false;
}

export function bindCommanderShortcutHost(host: CommanderHost): void {
  currentHost = host;
  if (!uninstallShortcut) {
    uninstallShortcut = registerShortcutHandler("commander", (ev, ctx) => {
      if (!currentHost) return false;
      return handleCommanderShortcut(currentHost, ev, ctx);
    });
  }
}
