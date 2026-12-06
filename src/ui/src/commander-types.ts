import { call } from "./ipc";

export interface LocalRootInfo {
  label: string;
  path: string;
  kind: "home" | "downloads" | "drive" | "wsl" | string;
}

export interface CommanderEntry {
  name: string;
  path: string;
  kind: "dir" | "file" | "link" | string;
  size: number;
  mode: string;
  modeOctal?: string;
  owner?: string;
  group?: string;
  modifiedAt: string | null;
  symlinkTarget?: string;
}

export interface LocalDirListing {
  path: string;
  parent: string | null;
  roots: LocalRootInfo[];
  truncated: boolean;
  entries: CommanderEntry[];
}

export interface CommanderRemoteDirListing {
  path: string;
  parent: string | null;
  homeDir?: string | null;
  truncated: boolean;
  entries: CommanderEntry[];
}

export interface CommanderFilePreview {
  path: string;
  size: number;
  truncated: boolean;
  binary: boolean;
  content: string;
  hexPreview: string;
}

export interface CommanderFileStat {
  path: string;
  name: string;
  kind: string;
  size: number;
  mode: string;
  modeOctal: string | null;
  owner: string | null;
  group: string | null;
  modifiedAt: string | null;
  symlinkTarget: string | null;
  sha256: string | null;
}

export type TransferProtocolChoice = "autoSftp" | "sftpOnly" | "modernScp" | "legacyScp";
export type ConflictPolicyChoice = "ask" | "overwrite" | "skip" | "rename";

export interface TransferCallOptions {
  protocolOverride?: TransferProtocolChoice | string;
  conflictPolicy?: ConflictPolicyChoice;
  resume?: boolean;
  preserveTimestamps?: boolean;
}

export interface TransferSettings {
  maxConcurrent: number;
  maxPerHost: number;
  bandwidthLimitKbps: number;
  preserveTimestamps: boolean;
}

export interface ConsoleScpLaunchResult {
  launched: boolean;
  externalConsole: boolean;
  pid?: number | null;
  protocolUsed: string;
  notice: string;
}

export interface TransferInfo {
  transferId: string;
  serverId: string;
  direction: "upload" | "download" | "bridge" | string;
  sourcePath: string;
  destPath: string;
  bytesTransferred: number;
  totalBytes: number;
  status: "queued" | "running" | "verifying" | "completed" | "cancelled" | "failed" | "interrupted" | string;
  sha256?: string | null;
  error?: string | null;
  errorCode?: string | null;
  protocolUsed?: string | null;
  speedBytesPerSec?: number | null;
  etaSeconds?: number | null;
  filesCompleted?: number | null;
  filesTotal?: number | null;
  symlinksSkipped?: number | null;
  filesSkipped?: number | null;
  resumable?: boolean;
  partialPath?: string | null;
  startedAt?: string | null;
  finishedAt?: string | null;
}

export interface HotlistBookmark {
  id: string;
  label: string;
  side: "local" | "remote";
  path: string;
}

export type PaneSide = "left" | "right";
export type PaneMode = "local" | "remote";

export interface CommanderTab {
  id: string;
  mode: PaneMode;
  remoteServerId: string | null;
  followActiveServer: boolean;
  transferOnlyMode: boolean;
  path: string;
  parent: string | null;
  homeDir?: string | null;
  roots: LocalRootInfo[];
  truncated: boolean;
  entries: CommanderEntry[];
  selected: string[];
  cursorPath: string | null;
  filter: string;
  sortBy: "name" | "size" | "modified";
  sortAsc: boolean;
  loading: boolean;
  error: string | null;
}

export interface LastTransferSpec {
  fromSide: PaneSide;
  toSide: PaneSide;
  move: boolean;
  paths: string[];
  srcEndpointKey: string;
  dstEndpointKey: string;
  destPath: string;
}

export interface CommanderPaneState {
  tabs: CommanderTab[];
  activeTabId: string;
}

export interface CommanderState {
  initializedServerId: string | null;
  activeSide: PaneSide;
  left: CommanderPaneState;
  right: CommanderPaneState;
  inlinePreview: CommanderFilePreview | null;
  transfers: Record<string, TransferInfo>;
  dockCollapsed: boolean;
  transferSettings: TransferSettings;
  hotlist: HotlistBookmark[];
  lastTransferSpec: LastTransferSpec | null;
}

const HOTLIST_KEY = "sshbay_commander_hotlist";

const DEFAULT_HOTLIST: HotlistBookmark[] = [
  { id: "hl-etc", label: "/etc", side: "remote", path: "/etc" },
  { id: "hl-var-log", label: "/var/log", side: "remote", path: "/var/log" },
  { id: "hl-opt", label: "/opt", side: "remote", path: "/opt" },
  { id: "hl-srv", label: "/srv", side: "remote", path: "/srv" },
];

export function loadHotlist(): HotlistBookmark[] {
  try {
    const raw = localStorage.getItem(HOTLIST_KEY);
    if (!raw) return [...DEFAULT_HOTLIST];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [...DEFAULT_HOTLIST];
    return parsed.filter(
      (b): b is HotlistBookmark =>
        Boolean(b) &&
        typeof b === "object" &&
        typeof (b as HotlistBookmark).id === "string" &&
        typeof (b as HotlistBookmark).label === "string" &&
        ((b as HotlistBookmark).side === "local" || (b as HotlistBookmark).side === "remote") &&
        typeof (b as HotlistBookmark).path === "string",
    );
  } catch {
    return [...DEFAULT_HOTLIST];
  }
}

export function saveHotlist(items: HotlistBookmark[]): void {
  const bounded = items.slice(0, 64);
  try {
    localStorage.setItem(HOTLIST_KEY, JSON.stringify(bounded));
  } catch { /* ignore storage quota */ }
  void call("set_ui_prefs", { commanderHotlist: bounded.map((b) => ({ label: b.label, path: b.path })) }).catch(() => {});
}

let tabCounter = 1;
export function createTab(
  mode: PaneMode,
  path: string,
  remoteServerId: string | null = null,
  followActiveServer = true,
): CommanderTab {
  return {
    id: `tab-${tabCounter++}`,
    mode,
    remoteServerId,
    followActiveServer,
    transferOnlyMode: false,
    path,
    parent: null,
    roots: [],
    truncated: false,
    entries: [],
    selected: [],
    cursorPath: null,
    filter: "",
    sortBy: "name",
    sortAsc: true,
    loading: false,
    error: null,
  };
}

export function createInitialCommanderState(): CommanderState {
  const leftTab = createTab("local", "", null, false);
  const rightTab = createTab("remote", "~", null, true);
  return {
    initializedServerId: null,
    activeSide: "right",
    left: { tabs: [leftTab], activeTabId: leftTab.id },
    right: { tabs: [rightTab], activeTabId: rightTab.id },
    inlinePreview: null,
    transfers: {},
    dockCollapsed: false,
    transferSettings: {
      maxConcurrent: 4,
      maxPerHost: 2,
      bandwidthLimitKbps: 0,
      preserveTimestamps: false,
    },
    hotlist: loadHotlist(),
    lastTransferSpec: null,
  };
}

export function activeTab(pane: CommanderPaneState): CommanderTab {
  return pane.tabs.find((t) => t.id === pane.activeTabId) ?? pane.tabs[0]!;
}

export function formatShortBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 ** 3) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
}
