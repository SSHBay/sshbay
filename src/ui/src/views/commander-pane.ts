import type { CommanderEntry, CommanderPaneState, CommanderTab, LocalRootInfo, PaneMode, PaneSide } from "../commander-types";
import { activeTab, formatShortBytes } from "../commander-types";
import { registerDropZone } from "../dnd-bridge";
import { el, formatTimestamp, icon, isProductionTag, statusPill } from "../dom";
import { t } from "../i18n";
import type { LiveServerSnapshot } from "../types";
import { renderTransferOnlyPanel } from "./commander-menus";

const paneDropDisposers = new Map<PaneSide, () => void>();

export function disposeCommanderDropZones(): void {
  for (const fn of paneDropDisposers.values()) fn();
  paneDropDisposers.clear();
}

export interface PaneEndpointContext {
  fleet: LiveServerSnapshot[];
  serverTags: Record<string, string>;
  activeServerId: string;
  localRoots: LocalRootInfo[];
}

export interface PaneCallbacks {
  onFocusSide: (side: PaneSide, silent?: boolean) => void;
  onSwitchMode: (side: PaneSide, mode: PaneMode) => void;
  onSwitchEndpoint: (side: PaneSide, value: string) => void;
  onSelectTab: (side: PaneSide, tabId: string) => void;
  onNewTab: (side: PaneSide) => void;
  onCloseTab: (side: PaneSide, tabId: string) => void;
  onNavigate: (side: PaneSide, path: string) => void;
  onRefresh: (side: PaneSide) => void;
  onFilterChange: (side: PaneSide, filter: string) => void;
  onSortChange: (side: PaneSide, col: "name" | "size" | "modified") => void;
  onSetCursor: (side: PaneSide, path: string) => void;
  onToggleSelect: (side: PaneSide, path: string) => void;
  onOpenEntry: (side: PaneSide, entry: CommanderEntry) => void;
  onQuickDownload: (side: PaneSide, entry: CommanderEntry) => void;
  onOpenHotlist: (side: PaneSide) => void;
  onOpenContextMenu: (side: PaneSide, entry: CommanderEntry) => void;
  onDropInternal: (fromSide: PaneSide, toSide: PaneSide, paths: string[]) => void;
  onDropExternalFiles: (toSide: PaneSide, files: FileList) => void;
  onDropNativePaths?: (toSide: PaneSide, paths: string[]) => void;
  onTransferOnlyUpload: (side: PaneSide, remoteDir: string) => void;
  onTransferOnlyDownload: (side: PaneSide, remotePath: string) => void;
}

export function visibleEntries(tab: CommanderTab): CommanderEntry[] {
  const q = tab.filter.trim().toLowerCase();
  const filtered = q ? tab.entries.filter((e) => e.name.toLowerCase().includes(q)) : tab.entries;
  const dirMul = tab.sortAsc ? 1 : -1;
  return [...filtered].sort((a, b) => {
    const ad = a.kind === "dir" ? 0 : 1;
    const bd = b.kind === "dir" ? 0 : 1;
    if (ad !== bd) return ad - bd;
    if (tab.sortBy === "size") return (a.size - b.size) * dirMul;
    if (tab.sortBy === "modified") return String(a.modifiedAt ?? "").localeCompare(String(b.modifiedAt ?? "")) * dirMul;
    return a.name.toLowerCase().localeCompare(b.name.toLowerCase()) * dirMul;
  });
}

function buildBreadcrumbs(mode: PaneMode, path: string): { label: string; path: string }[] {
  if (!path) return [];
  if (mode === "remote") {
    const winRemote = /^\/([A-Za-z]:)(?:\/(.*))?$/.exec(path);
    if (winRemote) {
      const driveRoot = `/${winRemote[1]}/`;
      const rest = (winRemote[2] ?? "").split("/").filter(Boolean);
      const out = [{ label: winRemote[1]!, path: driveRoot }];
      let acc = driveRoot.slice(0, -1);
      for (const part of rest) { acc += `/${part}`; out.push({ label: part, path: acc }); }
      return out;
    }
    const parts = path.split("/").filter(Boolean);
    const out = [{ label: "/", path: "/" }];
    let acc = "";
    for (const part of parts) { acc += `/${part}`; out.push({ label: part, path: acc }); }
    return out;
  }
  if (/^\\\\wsl\.localhost\\/i.test(path)) {
    const parts = path.replace(/^\\\\/, "").split(/[\\/]+/).filter(Boolean);
    if (parts.length >= 2) {
      const root = `\\\\${parts[0]}\\${parts[1]}`;
      const out = [{ label: root, path: root }];
      let acc = root;
      for (const part of parts.slice(2)) { acc += `\\${part}`; out.push({ label: part, path: acc }); }
      return out;
    }
  }
  if (/^[A-Za-z]:/.test(path)) {
    const drive = path.slice(0, 2) + "\\";
    const rest = path.slice(2).split(/[\\/]+/).filter(Boolean);
    const out = [{ label: drive, path: drive }];
    let acc = drive;
    for (const part of rest) { acc = acc.endsWith("\\") ? `${acc}${part}` : `${acc}\\${part}`; out.push({ label: part, path: acc }); }
    return out;
  }
  const parts = path.split("/").filter(Boolean);
  const out = [{ label: "/", path: "/" }];
  let acc = "";
  for (const part of parts) { acc += `/${part}`; out.push({ label: part, path: acc }); }
  return out;
}

function shortTabName(tab: CommanderTab): string {
  if (!tab.path) return tab.mode === "local" ? t("cmd.local") : "/";
  const clean = tab.path.replace(/[\\/]+$/, "");
  if (!clean) return tab.path;
  const idx = Math.max(clean.lastIndexOf("/"), clean.lastIndexOf("\\"));
  return idx >= 0 ? clean.slice(idx + 1) || clean : clean;
}

function currentEndpointValue(tab: CommanderTab, ep: PaneEndpointContext): string {
  if (tab.mode === "remote") {
    return `server:${tab.remoteServerId ?? ep.activeServerId}`;
  }
  const pathLow = tab.path.toLowerCase();
  const wslMatch = ep.localRoots.find((r) => {
    if (r.kind !== "wsl") return false;
    const rootLow = r.path.toLowerCase().replace(/\\+$/, "");
    return pathLow === rootLow || pathLow.startsWith(`${rootLow}\\`);
  });
  return wslMatch ? `wsl:${wslMatch.path}` : "local";
}

export function renderCommanderPane(
  side: PaneSide,
  pane: CommanderPaneState,
  isActive: boolean,
  connected: boolean,
  interactiveShell: boolean,
  ep: PaneEndpointContext,
  cb: PaneCallbacks,
): HTMLElement {
  const tab = activeTab(pane);

  const tabBar = el(
    "div",
    { className: "cmd-tabs", role: "group", "aria-label": `${side} pane tabs` },
    ...pane.tabs.map((tb) => {
      const active = tb.id === tab.id;
      return el(
        "div",
        { className: active ? "cmd-tab active" : "cmd-tab" },
        el(
          "button",
          { type: "button", "aria-pressed": active ? "true" : "false", className: "cmd-tab-btn", onClick: () => cb.onSelectTab(side, tb.id) },
          el("span", { className: "cmd-tab-tag" }, tb.mode === "local" ? "L" : "R"),
          shortTabName(tb),
        ),
        pane.tabs.length > 1
          ? el("button", { type: "button", className: "cmd-tab-close", "aria-label": `Close tab ${shortTabName(tb)}`, onClick: () => cb.onCloseTab(side, tb.id) }, "×")
          : null,
      );
    }),
    el("button", { type: "button", className: "btn ghost sm", title: "New tab (Ctrl+T)", "aria-label": `New tab in ${side} pane`, onClick: () => cb.onNewTab(side) }, "+"),
  );

  // Keep `Local` button first inside `.cmd-pane` so focusing `.cmd-grid` + Tab hits a BUTTON (WCAG + wave2 contract).
  const modeSwitch = el(
    "div",
    { className: "tabs", role: "group", "aria-label": `${side} pane source` },
    el("button", { type: "button", className: "tab-btn", "aria-pressed": tab.mode === "local" ? "true" : "false", onClick: () => cb.onSwitchMode(side, "local") }, t("cmd.local")),
    el("button", { type: "button", className: "tab-btn", "aria-pressed": tab.mode === "remote" ? "true" : "false", disabled: !connected && ep.fleet.every((s) => s.connection.state !== "connected"), onClick: () => cb.onSwitchMode(side, "remote") }, t("cmd.remote")),
  );

  const wslRoots = ep.localRoots.filter((r) => r.kind === "wsl");
  const curVal = currentEndpointValue(tab, ep);
  const sideLabel = t(side === "left" ? "cmd.sideLeft" : "cmd.sideRight");
  const endpointSelect = ep.fleet.length > 0 || wslRoots.length > 0
    ? el(
        "select",
        {
          className: "input sm",
          "aria-label": t("cmd.endpointLabel", { side: sideLabel }),
          "data-cmd-endpoint": "1",
          style: "max-width:210px;min-height:28px;font-size:12px;",
          onChange: (ev: Event) => {
            cb.onSwitchEndpoint(side, (ev.currentTarget as HTMLSelectElement).value);
          },
        },
        el("option", { value: "local", selected: curVal === "local" }, t("cmd.endpointLocal")),
        ...wslRoots.map((w) => el("option", { value: `wsl:${w.path}`, selected: curVal === `wsl:${w.path}` }, w.label)),
        ...ep.fleet.map((s) => {
          const val = `server:${s.profile.id}`;
          const prod = isProductionTag(ep.serverTags[s.profile.id]) ? " [Prod]" : "";
          const st = s.connection.state === "connected" ? t("cmd.endpointConnected") : t("cmd.endpointDisconnected");
          return el("option", { value: val, selected: curVal === val }, `${s.profile.displayName}${prod} (${st})`);
        }),
      )
    : null;

  const rootsRow = tab.mode === "local"
    ? tab.roots.map((r) => el("button", { type: "button", className: "btn ghost sm", onClick: () => cb.onNavigate(side, r.path) }, r.label))
    : ["/etc", "/var/log", "/home", "/opt", "/srv"].map((p) => el("button", { type: "button", className: "btn ghost sm", onClick: () => cb.onNavigate(side, p) }, p));

  const pathIn = el("input", {
    className: "input cmd-path-input",
    value: tab.path,
    "aria-label": `${side} pane path`,
    placeholder: tab.mode === "remote" ? "/etc" : "C:\\Users\\...",
  });
  const pathForm = el(
    "form",
    {
      className: "row-actions",
      style: "flex-wrap:nowrap;gap:6px;",
      onSubmit: (ev: Event) => {
        ev.preventDefault();
        if (pathIn.value.trim()) cb.onNavigate(side, pathIn.value.trim());
      },
    },
    el("button", { type: "button", className: "btn sm", disabled: !tab.parent || tab.loading, "aria-label": `Up one folder (${side})`, onClick: () => { if (tab.parent) cb.onNavigate(side, tab.parent); } }, ".."),
    pathIn,
    el("button", { type: "submit", className: "btn sm primary", disabled: tab.loading }, tab.loading ? "..." : t("files.go")),
    el("button", { type: "button", className: "icon-btn", title: "Refresh pane", "aria-label": `Refresh ${side} pane`, onClick: () => cb.onRefresh(side) }, icon("refresh", 14)),
    el("button", { type: "button", className: "icon-btn", title: t("cmd.hotlistTitle"), "aria-label": `Hotlist (${side})`, onClick: () => cb.onOpenHotlist(side) }, icon("pro", 14)),
  );

  const crumbs = buildBreadcrumbs(tab.mode, tab.path);
  const breadcrumbBar = el(
    "nav",
    { className: "cmd-breadcrumbs", "aria-label": `${side} breadcrumbs` },
    ...crumbs.flatMap((c, idx) => [
      idx > 0 ? el("span", { className: "muted", "aria-hidden": "true" }, "/") : null,
      el("button", { type: "button", className: "cmd-crumb", onClick: () => cb.onNavigate(side, c.path) }, c.label),
    ]),
  );

  const tableHost = el("div", {
    id: `cmd-list-${side}`,
    className: "table-wrap cmd-table-wrap",
    tabIndex: 0,
    role: "region",
    "aria-label": t("cmd.listLabel", { side: sideLabel }),
    "data-cmd-list": side,
    "data-focus-key": `cmd-list-${side}`,
    "data-scroll-key": `cmd-scroll-${side}`,
  });
  const footHost = el("div", { className: "cmd-pane-foot" });

  const renderRowsAndFooter = () => {
    if (tab.transferOnlyMode) {
      tableHost.replaceChildren(
        renderTransferOnlyPanel({
          side,
          defaultRemoteDir: tab.path || "/tmp",
          canWrite: interactiveShell,
          onUploadLegacy: (dir) => cb.onTransferOnlyUpload(side, dir),
          onDownloadLegacy: (rp) => cb.onTransferOnlyDownload(side, rp),
        }),
      );
      footHost.replaceChildren(el("span", { className: "muted" }, t("cmd.transferOnlyTitle")));
      return;
    }

    const entries = visibleEntries(tab);
    const selectedSet = new Set(tab.selected);
    const selectedSize = tab.entries
      .filter((e) => selectedSet.has(e.path))
      .reduce((acc, e) => acc + (e.kind === "dir" ? 0 : e.size), 0);

    const rows = entries.map((entry, idx) => {
      const isDir = entry.kind === "dir";
      const isLink = entry.kind === "link" || entry.kind === "symlink";
      const checked = selectedSet.has(entry.path);
      const isCursor = tab.cursorPath === entry.path;

      return el(
        "tr",
        {
          id: `cmd-row-${side}-${idx}`,
          "aria-selected": checked ? "true" : "false",
          className: `${isCursor ? "cmd-row-cursor" : ""} ${checked ? "cmd-row-selected" : ""}`.trim(),
          draggable: "true",
          onClick: () => {
            cb.onFocusSide(side);
            cb.onSetCursor(side, entry.path);
          },
          onDblclick: () => cb.onOpenEntry(side, entry),
          onContextmenu: (ev: MouseEvent) => {
            ev.preventDefault();
            cb.onFocusSide(side, true);
            cb.onSetCursor(side, entry.path);
            cb.onOpenContextMenu(side, entry);
          },
          onDragstart: (ev: DragEvent) => {
            const dragPaths = selectedSet.has(entry.path) && tab.selected.length > 0 ? tab.selected : [entry.path];
            ev.dataTransfer?.setData("application/x-sshbay-commander", JSON.stringify({ side, paths: dragPaths }));
            if (ev.dataTransfer) ev.dataTransfer.effectAllowed = "copy";
          },
        },
        el(
          "td",
          { style: "width:30px;padding:6px 6px;" },
          el("input", {
            type: "checkbox",
            tabIndex: -1,
            checked,
            "aria-label": `Select ${entry.name}`,
            onClick: (ev: Event) => ev.stopPropagation(),
            onChange: () => cb.onToggleSelect(side, entry.path),
          }),
        ),
        el(
          "td",
          { style: "padding:6px 8px;" },
          el(
            "span",
            { className: "row-actions", style: "gap:5px;flex-wrap:nowrap;" },
            el(
              "button",
              {
                type: "button",
                tabIndex: -1,
                className: "btn ghost sm cmd-entry-btn",
                onClick: (ev: Event) => {
                  ev.stopPropagation();
                  cb.onFocusSide(side);
                  cb.onSetCursor(side, entry.path);
                  cb.onOpenEntry(side, entry);
                },
              },
              icon(isDir ? "folder" : "file", 14),
              el("code", null, entry.name + (isDir ? "/" : isLink ? " ->" : "")),
            ),
            isLink ? statusPill("muted", "Link") : null,
          ),
        ),
        el("td", { className: "muted", style: "padding:6px 8px;white-space:nowrap;" }, isDir ? "<DIR>" : formatShortBytes(entry.size)),
        el("td", { className: "muted", style: "padding:6px 8px;white-space:nowrap;" }, el("code", null, entry.mode || "-")),
        el("td", { className: "muted", style: "padding:6px 8px;white-space:nowrap;" }, entry.modifiedAt ? formatTimestamp(entry.modifiedAt) : "-"),
        el(
          "td",
          { style: "padding:6px 6px;white-space:nowrap;" },
          tab.mode === "remote" && entry.kind === "file"
            ? el("button", {
                type: "button",
                tabIndex: -1,
                className: "btn sm",
                "aria-label": `Download ${entry.name}`,
                onClick: (ev: Event) => {
                  ev.stopPropagation();
                  cb.onQuickDownload(side, entry);
                },
              }, t("files.download"))
            : null,
        ),
      );
    });

    tableHost.replaceChildren(
      entries.length > 0
        ? el(
            "table",
            { className: "data-table cmd-table" },
            el(
              "thead",
              null,
              el(
                "tr",
                null,
                el("th", { style: "width:30px;" }, el("span", { className: "sr-only" }, "Select")),
                el("th", null, el("button", { type: "button", tabIndex: -1, className: "cmd-sort-btn", onClick: () => cb.onSortChange(side, "name") }, `${t("cmd.colName")}${tab.sortBy === "name" ? (tab.sortAsc ? " ↑" : " ↓") : ""}`)),
                el("th", null, el("button", { type: "button", tabIndex: -1, className: "cmd-sort-btn", onClick: () => cb.onSortChange(side, "size") }, `${t("cmd.colSize")}${tab.sortBy === "size" ? (tab.sortAsc ? " ↑" : " ↓") : ""}`)),
                el("th", null, t("cmd.colPerms")),
                el("th", null, el("button", { type: "button", tabIndex: -1, className: "cmd-sort-btn", onClick: () => cb.onSortChange(side, "modified") }, `${t("cmd.colModified")}${tab.sortBy === "modified" ? (tab.sortAsc ? " ↑" : " ↓") : ""}`)),
                el("th", null, el("span", { className: "sr-only" }, t("common.actions"))),
              ),
            ),
            el("tbody", null, ...rows),
          )
        : el("div", { className: "empty-state", style: "padding:24px 12px;" }, el("strong", null, tab.loading ? t("common.loading") : t("cmd.noFiles")), el("p", null, tab.mode === "remote" && !connected ? t("cmd.connectHint") : t("cmd.dropHint"))),
    );

    footHost.replaceChildren(
      el("span", { className: "muted" }, `${entries.length} item${entries.length === 1 ? "" : "s"}${tab.filter ? ` (filtered from ${tab.entries.length})` : ""}`),
      el("span", { className: "muted" }, tab.selected.length > 0 ? `${tab.selected.length} selected · ${formatShortBytes(selectedSize)}` : t("cmd.selectHint")),
      el("span", { className: "sr-only", "aria-live": "polite", "data-cmd-sr-status": side }),
    );
  };

  renderRowsAndFooter();

  const filterIn = el("input", {
    type: "search",
    className: "input",
    value: tab.filter,
    placeholder: t("cmd.filterPlaceholder"),
    "aria-label": `Filter ${side} pane`,
    "data-cmd-filter": side,
    style: "width:100%;min-height:30px;font-size:12.5px;",
    onInput: (ev: Event) => {
      const next = (ev.currentTarget as HTMLInputElement).value;
      tab.filter = next;
      cb.onFilterChange(side, next);
      renderRowsAndFooter();
    },
    onKeydown: (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        if (filterIn.value) {
          filterIn.value = "";
          tab.filter = "";
          cb.onFilterChange(side, "");
          renderRowsAndFooter();
        } else {
          tableHost.focus();
        }
      } else if (ev.key === "ArrowDown" || ev.key === "Enter") {
        ev.preventDefault();
        tableHost.focus();
      }
    },
  });

  const zoneId = `commander-${side}`;
  const paneSection = el(
    "section",
    {
      className: isActive ? "card cmd-pane cmd-pane-active" : "card cmd-pane",
      "data-pane-side": side,
      "data-pane-mode": tab.mode,
      "data-drop-zone": zoneId,
      onFocusin: () => cb.onFocusSide(side, true),
      onClick: () => cb.onFocusSide(side),
      onDragover: (ev: DragEvent) => { ev.preventDefault(); paneSection.classList.add("cmd-drop-target"); },
      onDragleave: (ev: DragEvent) => {
        if (ev.relatedTarget instanceof Node && paneSection.contains(ev.relatedTarget)) return;
        paneSection.classList.remove("cmd-drop-target");
      },
      onDrop: (ev: DragEvent) => {
        ev.preventDefault();
        paneSection.classList.remove("cmd-drop-target");
        const raw = ev.dataTransfer?.getData("application/x-sshbay-commander");
        if (raw) {
          try {
            const parsed = JSON.parse(raw) as { side?: PaneSide; paths?: string[] };
            if (parsed.side && parsed.side !== side && Array.isArray(parsed.paths) && parsed.paths.length > 0) {
              cb.onDropInternal(parsed.side, side, parsed.paths);
              return;
            }
          } catch { /* ignore */ }
        }
        if (ev.dataTransfer?.files && ev.dataTransfer.files.length > 0) {
          cb.onDropExternalFiles(side, ev.dataTransfer.files);
        }
      },
    },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        { className: "row-actions" },
        modeSwitch,
        endpointSelect,
        statusPill(tab.mode === "remote" ? (interactiveShell ? "ok" : "warn") : "muted", tab.mode === "remote" ? (interactiveShell ? t("cmd.remoteRw") : t("cmd.remoteRo")) : t("cmd.local")),
      ),
      el("div", { className: "row-actions" }, ...rootsRow),
    ),
    tabBar,
    pathForm,
    breadcrumbBar,
    filterIn,
    tab.error ? el("div", { className: "banner err", role: "alert" }, tab.error) : null,
    tab.truncated ? el("div", { className: "banner warn", role: "note" }, t("files.truncated")) : null,
    tableHost,
    footHost,
  );

  paneDropDisposers.get(side)?.();
  paneDropDisposers.set(
    side,
    registerDropZone(zoneId, {
      onHoverChange: (active) => { paneSection.classList.toggle("cmd-drop-target", active); },
      onDrop: ({ paths }) => {
        paneSection.classList.remove("cmd-drop-target");
        if (paths.length > 0) cb.onDropNativePaths?.(side, paths);
      },
    }),
  );

  return paneSection;
}
