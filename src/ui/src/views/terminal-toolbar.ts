import type { Terminal } from "@xterm/xterm";
import { renderDetachButton } from "../detached-pane";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import type { LiveServerSnapshot, TerminalSessionInfo } from "../types";

export interface SearchStripHandle {
  element: HTMLElement;
  toggle: () => void;
  close: () => void;
}

export function isTerminalSearchShortcut(ev: KeyboardEvent): boolean {
  return (ev.ctrlKey || ev.metaKey) && ev.shiftKey && !ev.altKey && (ev.code === "KeyF" || ev.key.toLowerCase() === "f");
}

export function isPaletteShortcut(ev: KeyboardEvent): boolean {
  return (ev.ctrlKey || ev.metaKey) && !ev.shiftKey && !ev.altKey && (ev.code === "KeyK" || ev.key.toLowerCase() === "k");
}

interface TermMatch {
  line: number;
  col: number;
}

export function exportTerminalTranscript(term: Terminal, alias: string): void {
  const buf = term.buffer.active;
  const lines: string[] = [];
  for (let i = 0; i < buf.length; i++) {
    const line = buf.getLine(i);
    if (line) lines.push(line.translateToString(true));
  }
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  const safeAlias = alias.replace(/[^A-Za-z0-9._-]+/g, "_") || "terminal";
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const blob = new Blob([lines.join("\n") + "\n"], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${safeAlias}-${stamp}.log.txt`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function createSearchStrip(getTarget: () => Terminal | null): SearchStripHandle {
  const countLabel = el("span", { className: "muted" }, "0 matches");
  const queryIn = el("input", {
    type: "search",
    className: "input",
    placeholder: "Find in terminal scrollback...",
    "aria-label": "Find in terminal scrollback",
    style: "flex:1;min-width:180px;",
  });

  let matches: TermMatch[] = [];
  let cursor = -1;

  const findMatches = (term: Terminal, raw: string): TermMatch[] => {
    const q = raw.toLowerCase();
    if (!q) return [];
    const found: TermMatch[] = [];
    const buf = term.buffer.active;
    for (let y = 0; y < buf.length; y++) {
      const text = buf.getLine(y)?.translateToString(true);
      if (!text) continue;
      const lower = text.toLowerCase();
      let idx = lower.indexOf(q);
      while (idx !== -1) {
        found.push({ line: y, col: idx });
        idx = lower.indexOf(q, idx + Math.max(1, q.length));
      }
    }
    return found;
  };

  const jump = (delta: number): void => {
    const term = getTarget();
    const query = queryIn.value;
    if (!term || !query) {
      matches = [];
      cursor = -1;
      countLabel.textContent = "0 matches";
      return;
    }
    matches = findMatches(term, query);
    if (matches.length === 0) {
      cursor = -1;
      term.clearSelection();
      countLabel.textContent = "0 matches";
      return;
    }
    cursor = cursor < 0
      ? (delta < 0 ? matches.length - 1 : 0)
      : (cursor + delta + matches.length) % matches.length;
    const hit = matches[cursor]!;
    term.scrollToLine(Math.max(0, hit.line - 4));
    term.select(hit.col, hit.line, query.length);
    countLabel.textContent = `${cursor + 1} / ${matches.length}`;
  };

  queryIn.addEventListener("input", () => { cursor = -1; jump(0); });
  queryIn.addEventListener("keydown", (ev: KeyboardEvent) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      jump(ev.shiftKey ? -1 : 1);
    } else if (ev.key === "Escape") {
      ev.preventDefault();
      close();
    }
  });

  const strip = el(
    "div",
    { className: "terminal-search-bar", role: "search", "aria-label": "Search terminal scrollback", hidden: true },
    queryIn,
    countLabel,
    el("button", { type: "button", className: "btn sm", onClick: () => jump(-1) }, "Prev"),
    el("button", { type: "button", className: "btn sm", onClick: () => jump(1) }, "Next"),
    el("button", { type: "button", className: "btn ghost sm", onClick: () => close() }, "Close"),
  );

  function close(): void {
    strip.hidden = true;
    getTarget()?.focus();
  }

  function toggle(): void {
    strip.hidden = !strip.hidden;
    if (!strip.hidden) {
      queryIn.focus();
      queryIn.select();
    } else {
      getTarget()?.focus();
    }
  }

  return { element: strip, toggle, close };
}

export interface SequencedChunk {
  data: string;
  seq?: number;
}

/** Coordinates 64-KiB terminal replay snapshots with live sequenced output events (HIGH-06 / REM-03). */
export class TerminalReplayGate {
  private readonly replaying = new Set<string>();
  private readonly queue = new Map<string, SequencedChunk[]>();
  private readonly lastSeq = new Map<string, number>();

  begin(sessionId: string, initialQueued: SequencedChunk[] = []): void {
    this.replaying.add(sessionId);
    this.queue.set(sessionId, [...initialQueued]);
  }

  isReplaying(sessionId: string): boolean {
    return this.replaying.has(sessionId);
  }

  /** Accepts live output; returns false if buffered during replay or dropped as duplicate/stale. */
  acceptLive(sessionId: string, data: string, seq?: number): boolean {
    if (this.replaying.has(sessionId)) {
      const q = this.queue.get(sessionId) ?? [];
      if (q.length < 256) {
        q.push({ data, seq });
        this.queue.set(sessionId, q);
      }
      return false;
    }
    if (seq !== undefined) {
      const prev = this.lastSeq.get(sessionId) ?? 0;
      if (seq <= prev) return false;
      this.lastSeq.set(sessionId, seq);
    }
    return true;
  }

  /** Finishes replay and returns ordered chunks to write: `[replayData?, ...newerLiveChunks]`. */
  finish(sessionId: string, replayData: string, replaySeq: number): string[] {
    this.replaying.delete(sessionId);
    const out: string[] = [];
    const prev = this.lastSeq.get(sessionId) ?? 0;
    const effectiveSeq = Math.max(prev, replaySeq);
    if (replayData) out.push(replayData);
    this.lastSeq.set(sessionId, effectiveSeq);
    const queued = this.queue.get(sessionId) ?? [];
    this.queue.delete(sessionId);
    for (const item of queued) {
      if (item.seq !== undefined) {
        const cur = this.lastSeq.get(sessionId) ?? 0;
        if (item.seq <= cur) continue;
        this.lastSeq.set(sessionId, item.seq);
      }
      out.push(item.data);
    }
    return out;
  }

  clear(sessionId: string): void {
    this.replaying.delete(sessionId);
    this.queue.delete(sessionId);
    this.lastSeq.delete(sessionId);
  }
}

export function renderTerminalHeaderCard(
  snap: LiveServerSnapshot,
  busy: boolean,
  isProd: boolean,
  handlers: {
    onEnableShell: () => void;
    onOpenAccess: () => void;
    onOpenTerminal: () => Promise<TerminalSessionInfo | null>;
    onAttached: (info: TerminalSessionInfo) => void;
    onDetach?: () => void;
  },
): HTMLElement {
  const shellEnabled = snap.profile.access.interactiveShell;
  const canOpen = snap.profile.access.view && shellEnabled;
  const notice = !shellEnabled
    ? `Interactive shell is disabled for ${snap.profile.displayName}. Enable it right here or manage permissions in Access & checks.`
    : snap.connection.state !== "connected"
      ? t("term.openDisconnectedHint")
      : "Interactive shells inherit the actual permissions and sudo rules of your SSH account.";

  const actionEl = !shellEnabled
    ? el(
        "div",
        { className: "row-actions" },
        el(
          "button",
          { type: "button", className: "btn primary", disabled: busy, onClick: handlers.onEnableShell },
          icon("terminal", 15),
          busy ? "Enabling..." : t("terminal.enableShell"),
        ),
        el(
          "button",
          { type: "button", className: "btn", disabled: busy, onClick: handlers.onOpenAccess },
          "Access & checks",
        ),
      )
    : el(
        "button",
        {
          type: "button",
          className: "btn primary",
          disabled: !canOpen || busy,
          onClick: async () => {
            const info = await handlers.onOpenTerminal();
            if (info) handlers.onAttached(info);
          },
        },
        icon("terminal", 15),
        busy ? "Opening..." : `Open SSH terminal for ${snap.profile.displayName}`,
      );

  const popOutBtn = handlers.onDetach
    ? renderDetachButton(`Pop out Terminal for ${snap.profile.displayName}`, handlers.onDetach)
    : null;

  return el(
    "section",
    { className: isProd ? "card env-prod" : "card" },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("div", { className: "row-actions" }, el("h2", null, t("terminal.title")), isProd ? statusPill("warn", t("topbar.prodBadge")) : null),
        el("div", { className: "muted" }, notice),
      ),
      el("div", { className: "row-actions" }, actionEl, popOutBtn),
    ),
  );
}

/** Builds toolbar buttons (Search, Export, Authorize Key, Split, Broadcast) and broadcast warning banner. */
export function renderTerminalToolsAndBroadcast(opts: {
  toolsSlot: HTMLElement;
  broadcastSlot: HTMLElement;
  mountedCount: number;
  isSplit: boolean;
  broadcastMode: boolean;
  interactiveSplitBlocked: boolean;
  hasProd: boolean;
  canAuthorizeKey: boolean;
  onSearch: () => void;
  onExportLog: () => void;
  onAuthorizeKey: () => void;
  onToggleSplit: () => void;
  onToggleBroadcast: () => void;
  onResetBroadcast: () => void;
}): void {
  const btns: HTMLElement[] = [
    el("button", { type: "button", className: "btn sm", onClick: opts.onSearch }, icon("search", 13), t("terminal.search")),
    el("button", { type: "button", className: "btn sm", onClick: opts.onExportLog }, t("terminal.exportLog")),
  ];
  if (opts.canAuthorizeKey) {
    btns.push(
      el("button", { type: "button", className: "btn sm", onClick: opts.onAuthorizeKey }, icon("key", 13), t("term.authorizeKeyBtn")),
    );
  }
  btns.push(
    el(
      "button",
      {
        type: "button",
        className: "btn sm",
        disabled: opts.mountedCount < 2,
        "aria-pressed": opts.isSplit ? "true" : "false",
        onClick: opts.onToggleSplit,
      },
      opts.isSplit ? t("terminal.singlePane") : t("terminal.splitView"),
    ),
  );
  if (opts.isSplit) {
    btns.push(
      el(
        "button",
        {
          type: "button",
          className: opts.broadcastMode ? "btn danger sm" : "btn sm",
          disabled: opts.interactiveSplitBlocked,
          "aria-pressed": opts.broadcastMode ? "true" : "false",
          onClick: opts.onToggleBroadcast,
        },
        opts.broadcastMode ? t("term.broadcastOn") : t("term.broadcastOff"),
      ),
    );
  }
  opts.toolsSlot.append(...btns);
  if (opts.interactiveSplitBlocked) {
    opts.broadcastSlot.appendChild(
      el("div", { className: "banner warn", role: "status" }, t("term.broadcastBlockedInteractive")),
    );
  } else if (opts.isSplit && opts.broadcastMode) {
    opts.broadcastSlot.appendChild(
      el(
        "div",
        { className: "broadcast-banner", role: opts.hasProd ? "alert" : "status" },
        el("strong", null, opts.hasProd ? t("term.broadcastProdWarn") : t("term.broadcastWarn")),
        el("button", { type: "button", className: "btn sm", onClick: opts.onResetBroadcast }, t("term.broadcastTurnOff")),
      ),
    );
  }
}

/** Collects active (+ broadcast secondary) aliases, endpoints, and direct hosts for the Hard Wrong-Shell Guard. */
export function collectTerminalGuardTargets(
  sessions: Array<TerminalSessionInfo | undefined>,
  fleet: LiveServerSnapshot[],
): string[] {
  const out: string[] = [];
  for (const info of sessions) {
    if (!info) continue;
    if (info.alias) out.push(info.alias);
    if (info.endpoint) out.push(info.endpoint);
    const prof = fleet.find((f) => f.profile.id === info.serverId)?.profile;
    if (prof?.direct?.host) {
      out.push(prof.direct.host);
      out.push(`${prof.direct.user}@${prof.direct.host}`);
    }
  }
  return out;
}

/** Syncs session tab buttons and pane visibility for single-pane and split-pane terminal modes. */
export function renderTerminalSessionTabs(
  tabsSlot: HTMLElement,
  entries: Iterable<[string, { info: TerminalSessionInfo; shell: HTMLElement; exited: boolean }]>,
  activeId: string | null,
  isSplit: boolean,
  secondaryId: string | null,
  onSelect: (sessionId: string) => void,
): void {
  let idx = 1;
  for (const [id, entry] of entries) {
    const active = id === activeId;
    entry.shell.hidden = !(active || (isSplit && id === secondaryId));
    const suffix = `${entry.info.interactiveAuth ? ` (${t("term.interactiveBadge")})` : ""}${entry.exited ? " (exited)" : ""}`;
    tabsSlot.appendChild(
      el(
        "button",
        {
          type: "button",
          className: "tab-btn",
          "aria-pressed": active ? "true" : "false",
          onClick: () => onSelect(id),
        },
        `${entry.info.displayName} / ${entry.info.alias} #${idx++}${suffix}`,
      ),
    );
  }
}
