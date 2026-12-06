import "@xterm/xterm/css/xterm.css";
import type { TransferProtocolChoice } from "../commander-types";
import { el, isProductionTag } from "../dom";
import { t } from "../i18n";
import { detectLocalOnlyTransferCommand } from "../template-quoting";
import type { CommandSnippet, LiveServerSnapshot, TerminalSessionInfo, TransferTemplate } from "../types";
import { renderInlineHelp } from "./help-panel";
import { clearTerminalOsc7, installGlobalDropGuard, recordTerminalOutputOsc7 } from "./terminal-drop";
import { createMountedTerminal, writeRawBase64, type MountedTerminal } from "./terminal-pane";
import { renderTerminalSnippets, type SnippetDraftState } from "./terminal-snippets";
import { createInitialTransferTemplatesState, renderTransferTemplatesCard } from "./terminal-templates";
import {
  collectTerminalGuardTargets,
  createSearchStrip,
  exportTerminalTranscript,
  renderTerminalHeaderCard,
  renderTerminalSessionTabs,
  renderTerminalToolsAndBroadcast,
  TerminalReplayGate,
  type SequencedChunk,
} from "./terminal-toolbar";

export interface TerminalControllerCallbacks {
  onOpen: (cols: number, rows: number) => Promise<TerminalSessionInfo | null>;
  onWrite: (sessionId: string, data: string) => void;
  onResize: (sessionId: string, cols: number, rows: number) => void;
  onClose: (sessionId: string) => void;
  onSaveSnippet: (title: string, category: string, command: string) => Promise<void>;
  onUpdateSnippet?: (id: string, title: string, category: string, command: string) => Promise<void>;
  onDeleteSnippet: (id: string) => Promise<void>;
  onReloadTemplates?: () => Promise<void>;
  onExportSnippets?: () => Promise<void>;
  onImportSnippets?: (jsonText: string) => Promise<void>;
  onFontSizeChange?: (size: number) => void;
  onEnableShell: () => Promise<void>;
  onOpenAccess: () => void;
  onAuthorizeKey?: (session: TerminalSessionInfo) => void;
  onOpenInCommander?: (serverId: string, remoteDir: string) => void;
  getDefaultRemoteDir?: (serverId: string) => string | null | undefined;
  getServerProtocol?: (serverId: string) => TransferProtocolChoice | undefined;
  hasShellPermission?: (serverId: string) => boolean;
  isDesktop?: () => boolean;
  onDetach?: () => void;
  onFlash?: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  canUpload?: (serverId: string) => boolean;
}

/** Persistent xterm.js controller so terminal buffers survive view switches cleanly. */
export class TerminalController {
  private readonly mounted = new Map<string, MountedTerminal>();
  private readonly pendingOutput = new Map<string, SequencedChunk[]>();
  private readonly replayGate = new TerminalReplayGate();
  private readonly earlyClosed = new Set<string>();
  private serverTags: Record<string, string> = {};
  private activeId: string | null = null;
  private secondId: string | null = null;
  private splitMode = false;
  private broadcastMode = false;
  private fontSize = 14;
  private refitTimer: number | null = null;
  private snippets: CommandSnippet[] = [];
  private templates: TransferTemplate[] = [];
  private fleet: LiveServerSnapshot[] = [];
  private syncedAliases = new Set<string>();
  private readonly snippetDraft: SnippetDraftState = { title: "", category: "", command: "" };
  private readonly tplState = createInitialTransferTemplatesState();
  private readonly container = el("div", { className: "main-inner terminal-workspace" });
  private readonly headerSlot = el("div", null);
  private readonly tabsSlot = el("div", { className: "tabs" });
  private readonly toolsSlot = el("div", { className: "row-actions" });
  private readonly broadcastSlot = el("div", null);
  private readonly searchStrip = createSearchStrip(() => (this.activeId ? this.mounted.get(this.activeId)?.term ?? null : null));
  private readonly stageSlot = el("div", null);
  private readonly snippetsSlot = el("div", null);
  private readonly templatesSlot = el("div", null);
  private readonly helpSlot = el("div", null, renderInlineHelp("terminal"));
  private readonly emptySlot = el(
    "div",
    { className: "card" },
    el("div", { className: "empty-state" }, el("strong", null, "No active SSH terminal"), el("p", null, "Open an interactive native OpenSSH session above. Sessions stay open while you inspect other views.")),
  );

  constructor(private readonly cb: TerminalControllerCallbacks) {
    installGlobalDropGuard();
    this.container.append(this.headerSlot, this.tabsSlot, this.toolsSlot, this.broadcastSlot, this.searchStrip.element, this.stageSlot, this.emptySlot, this.snippetsSlot, this.templatesSlot, this.helpSlot);
  }

  setFontSize(size: number): void {
    this.fontSize = Math.max(10, Math.min(24, Math.round(size)));
  }

  setServerTags(tags: Record<string, string>): void {
    this.serverTags = tags;
    for (const entry of this.mounted.values()) {
      entry.shell.classList.toggle("env-prod", isProductionTag(tags[entry.info.serverId]));
    }
  }

  element(): HTMLElement {
    return this.container;
  }

  toggleSearch(): void {
    if (this.activeId) this.searchStrip.toggle();
  }

  updateHeader(snap: LiveServerSnapshot | null, busy: boolean, isProd = false): void {
    this.headerSlot.replaceChildren();
    if (!snap) return;
    this.headerSlot.appendChild(
      renderTerminalHeaderCard(snap, busy, isProd, {
        onEnableShell: () => { void this.cb.onEnableShell(); },
        onOpenAccess: () => { this.cb.onOpenAccess(); },
        onOpenTerminal: () => this.cb.onOpen(110, 32),
        onAttached: (info) => this.attach(info),
        onDetach: this.cb.onDetach,
      }),
    );
  }

  attach(info: TerminalSessionInfo): void {
    if (this.mounted.has(info.sessionId)) {
      this.select(info.sessionId);
      return;
    }
    const { entry, doFit } = createMountedTerminal(info, {
      isProd: (sid) => isProductionTag(this.serverTags[sid]),
      canUpload: (sid) => (this.cb.canUpload ? this.cb.canUpload(sid) : true),
      hasShellPermission: this.cb.hasShellPermission,
      isDesktop: this.cb.isDesktop,
      getDefaultRemoteDir: this.cb.getDefaultRemoteDir,
      getServerProtocol: this.cb.getServerProtocol,
      onAuthorizeKey: this.cb.onAuthorizeKey,
      onOpenInCommander: this.cb.onOpenInCommander,
      initialFontSize: this.fontSize,
      onFontSizeChange: (sz) => { this.fontSize = sz; this.cb.onFontSizeChange?.(sz); },
      onFlash: (tone, msg, err) => { this.cb.onFlash?.(tone, msg, err); },
      onWrite: (sid, data) => this.dispatchWrite(sid, data),
      onResize: (sid, cols, rows) => this.cb.onResize(sid, cols, rows),
      onClose: (sid) => this.cb.onClose(sid),
      onPointerFocusPane: (sid) => {
        if (this.splitMode && this.activeId !== sid) {
          this.secondId = this.activeId;
          this.activeId = sid;
          this.syncVisibility();
        }
      },
      onExitOtherFullscreen: (exceptId) => this.exitAllFullscreen(exceptId),
      searchStripEl: this.searchStrip.element,
      containerEl: this.container,
      stageSlotEl: this.stageSlot,
    });

    this.mounted.set(info.sessionId, entry);
    const queued = this.pendingOutput.get(info.sessionId);
    if (queued) {
      this.pendingOutput.delete(info.sessionId);
      for (const item of queued) this.writeBase64(info.sessionId, item.data, item.seq);
    }
    if (this.earlyClosed.delete(info.sessionId)) {
      this.remove(info.sessionId);
      return;
    }
    this.select(info.sessionId);
    requestAnimationFrame(() => {
      doFit();
      entry.term.focus();
    });
  }

  beginReplay(sessionId: string): void {
    const pending = this.pendingOutput.get(sessionId) ?? [];
    this.pendingOutput.delete(sessionId);
    this.replayGate.begin(sessionId, pending);
  }

  applyReplay(sessionId: string, base64: string, seq: number): void {
    const chunks = this.replayGate.finish(sessionId, base64, seq);
    const entry = this.mounted.get(sessionId);
    if (!entry) return;
    for (const chunk of chunks) {
      recordTerminalOutputOsc7(sessionId, chunk);
      writeRawBase64(entry, chunk);
    }
  }

  writeBase64(sessionId: string, base64: string, seq?: number): void {
    if (this.replayGate.isReplaying(sessionId)) {
      this.replayGate.acceptLive(sessionId, base64, seq);
      return;
    }
    const entry = this.mounted.get(sessionId);
    if (!entry) {
      const list = this.pendingOutput.get(sessionId) ?? [];
      if (list.length < 64) {
        list.push({ data: base64, seq });
        this.pendingOutput.set(sessionId, list);
      }
      return;
    }
    if (!this.replayGate.acceptLive(sessionId, base64, seq)) return;
    recordTerminalOutputOsc7(sessionId, base64);
    writeRawBase64(entry, base64);
  }

  handleSessionClosed(
    sessionId: string,
    opts?: { exitCode?: number | null; cleanExit?: boolean; userClosed?: boolean },
  ): void {
    const entry = this.mounted.get(sessionId);
    if (!entry || opts?.userClosed) {
      this.remove(sessionId);
      return;
    }
    const policy = entry.info.closeOnExit ?? "always";
    if (policy === "always" || (policy === "cleanOnly" && opts?.cleanExit === true)) {
      this.remove(sessionId);
      return;
    }
    entry.exited = true;
    const codeStr = opts?.exitCode === null || opts?.exitCode === undefined ? "?" : String(opts.exitCode);
    entry.term.write(`\r\n\x1b[33m[${t("term.exitedKept", { code: codeStr })}]\x1b[0m\r\n`);
    this.syncVisibility();
  }

  remove(sessionId: string): void {
    this.replayGate.clear(sessionId);
    const entry = this.mounted.get(sessionId);
    if (!entry) {
      this.pendingOutput.delete(sessionId);
      if (this.earlyClosed.size > 64) this.earlyClosed.clear();
      this.earlyClosed.add(sessionId);
      return;
    }
    if (entry.fullscreen) {
      this.container.insertBefore(this.searchStrip.element, this.stageSlot);
    }
    entry.disposeDrop();
    clearTerminalOsc7(sessionId);
    entry.observer.disconnect();
    entry.term.dispose();
    entry.shell.remove();
    this.mounted.delete(sessionId);
    if (this.activeId === sessionId) {
      const next = this.mounted.keys().next().value ?? null;
      this.activeId = next;
    }
    this.broadcastMode = false;
    this.syncVisibility();
  }

  resetBroadcast(): void {
    if (!this.broadcastMode) return;
    this.broadcastMode = false;
    this.syncVisibility();
  }

  closeAllLocal(): void {
    this.broadcastMode = false;
    for (const id of Array.from(this.mounted.keys())) {
      this.remove(id);
    }
  }

  hasSession(sessionId: string): boolean { return this.mounted.has(sessionId); }
  hasActiveSession(): boolean { return Boolean(this.activeId && this.mounted.has(this.activeId)); }
  getSnippets(): CommandSnippet[] { return this.snippets; }
  getActiveAlias(): string | null { return this.activeId ? this.mounted.get(this.activeId)?.info.alias ?? null : null; }
  insertSnippet(command: string): void { this.sendSnippet(command, false); }

  private fitAndNotifyVisible(): void {
    for (const entry of this.mounted.values()) {
      if (entry.shell.hidden) continue;
      try {
        entry.fit.fit();
        this.cb.onResize(entry.info.sessionId, entry.term.cols, entry.term.rows);
      } catch { /* ignore hidden/detached canvas errors */ }
    }
  }

  scheduleRefit(delayMs = 80): void {
    if (this.mounted.size === 0 || this.container.hidden) return;
    if (this.refitTimer !== null) window.clearTimeout(this.refitTimer);
    this.refitTimer = window.setTimeout(() => {
      this.refitTimer = null;
      this.fitAndNotifyVisible();
    }, delayMs);
  }

  onShow(): void {
    this.syncVisibility();
    if (this.mounted.size > 0) {
      requestAnimationFrame(() => {
        this.fitAndNotifyVisible();
        const active = this.activeId ? this.mounted.get(this.activeId) : null;
        if (active && this.searchStrip.element.hidden) active.term.focus();
      });
    }
  }

  private exitAllFullscreen(exceptSessionId?: string): void {
    for (const [id, entry] of this.mounted) {
      if (!entry.fullscreen || id === exceptSessionId) continue;
      entry.fullscreen = false;
      entry.shell.classList.remove("fullscreen");
      entry.fsBtn.setAttribute("aria-pressed", "false");
      entry.fsBtn.textContent = t("terminal.fullscreen");
      this.container.insertBefore(this.searchStrip.element, this.stageSlot);
    }
  }

  private select(sessionId: string): void {
    this.exitAllFullscreen(sessionId);
    if (this.splitMode && this.activeId && this.activeId !== sessionId) {
      this.secondId = this.activeId;
    }
    this.activeId = sessionId;
    this.syncVisibility();
    const entry = this.mounted.get(sessionId);
    if (entry) {
      requestAnimationFrame(() => {
        try { entry.fit.fit(); } catch { /* ignore */ }
        entry.term.focus();
      });
    }
  }

  updateSnippets(snippets: CommandSnippet[]): void { this.snippets = snippets; this.renderSnippets(); }

  updateTemplates(templates: TransferTemplate[], fleet?: LiveServerSnapshot[], syncedAliases?: Set<string>): void {
    this.templates = templates;
    if (fleet) this.fleet = fleet;
    if (syncedAliases) this.syncedAliases = syncedAliases;
    this.renderTemplates();
  }

  updateFleetContext(fleet: LiveServerSnapshot[], syncedAliases: Iterable<string>): void {
    this.fleet = fleet;
    this.syncedAliases = new Set(syncedAliases);
    this.renderTemplates();
  }

  getActiveGuardTargets(): string[] {
    const [primary, secondary] = this.visibleSplitIds();
    return collectTerminalGuardTargets(
      [
        primary ? this.mounted.get(primary)?.info : undefined,
        this.splitMode && this.broadcastMode && secondary ? this.mounted.get(secondary)?.info : undefined,
      ],
      this.fleet,
    );
  }

  private renderSnippets(): void {
    this.snippetsSlot.replaceChildren(
      renderTerminalSnippets(this.snippets, Boolean(this.activeId), this.snippetDraft, {
        onSend: (cmd, execute) => this.sendSnippet(cmd, execute),
        onSave: (title, cat, cmd) => this.cb.onSaveSnippet(title, cat, cmd),
        onUpdate: this.cb.onUpdateSnippet,
        onDelete: (id) => this.cb.onDeleteSnippet(id),
        onExport: this.cb.onExportSnippets,
        onImport: this.cb.onImportSnippets,
        activeServerAlias: this.getActiveAlias(),
        activeTargets: this.getActiveGuardTargets(),
      }),
    );
  }

  private renderTemplates(): void {
    if (this.templates.length === 0) { this.templatesSlot.replaceChildren(); return; }
    const activeServerId = this.activeId ? this.mounted.get(this.activeId)?.info.serverId ?? null : null;
    this.templatesSlot.replaceChildren(
      renderTransferTemplatesCard({
        templates: this.templates, fleet: this.fleet, activeServerId, syncedAliases: this.syncedAliases, state: this.tplState,
        hasSession: Boolean(this.activeId),
        activeTargets: this.getActiveGuardTargets(),
        onSend: (cmd, execute) => this.sendSnippet(cmd, execute),
        onChanged: () => this.renderTemplates(),
        onReloadTemplates: async () => { if (this.cb.onReloadTemplates) await this.cb.onReloadTemplates(); },
        onFlash: (tone, msg, err) => { this.cb.onFlash?.(tone, msg, err); },
      }),
    );
  }

  private visibleSplitIds(): [string | null, string | null] {
    if (!this.splitMode || this.mounted.size < 2 || !this.activeId) return [this.activeId, null];
    const sec = this.secondId && this.secondId !== this.activeId && this.mounted.has(this.secondId)
      ? this.secondId
      : [...this.mounted.keys()].find((k) => k !== this.activeId) ?? null;
    return [this.activeId, sec];
  }

  private hasInteractiveSplitPane(primary: string | null, secondary: string | null): boolean {
    const pAuth = Boolean(primary && this.mounted.get(primary)?.info.interactiveAuth);
    const sAuth = Boolean(secondary && this.mounted.get(secondary)?.info.interactiveAuth);
    return pAuth || sAuth;
  }

  private dispatchWrite(originSessionId: string, data: string): void {
    const [primary, secondary] = this.visibleSplitIds();
    if (
      this.broadcastMode &&
      primary &&
      secondary &&
      !this.hasInteractiveSplitPane(primary, secondary) &&
      (originSessionId === primary || originSessionId === secondary)
    ) {
      this.cb.onWrite(primary, data);
      this.cb.onWrite(secondary, data);
      return;
    }
    this.cb.onWrite(originSessionId, data);
  }

  private sendSnippet(command: string, execute: boolean): void {
    if (!this.activeId) return;
    const entry = this.mounted.get(this.activeId);
    if (!entry) return;
    const clean = command.replace(/[\r\n\t]+/g, " ").trim();
    if (!clean) return;
    if (detectLocalOnlyTransferCommand(clean, this.getActiveGuardTargets())) {
      this.cb.onFlash?.("warn", t("snippets.wrongShellHint"));
      return;
    }
    this.dispatchWrite(this.activeId, execute ? `${clean}\r` : clean);
    entry.term.focus();
  }

  private syncVisibility(): void {
    this.tabsSlot.replaceChildren();
    this.toolsSlot.replaceChildren();
    this.broadcastSlot.replaceChildren();
    if (this.mounted.size < 2) {
      this.splitMode = false;
      this.broadcastMode = false;
    }
    const [, secondaryId] = this.visibleSplitIds();
    const isSplit = Boolean(this.splitMode && secondaryId);
    const interactiveSplitBlocked = isSplit && this.hasInteractiveSplitPane(this.activeId, secondaryId);
    if (!isSplit || interactiveSplitBlocked) this.broadcastMode = false;
    this.stageSlot.classList.toggle("terminal-stage-split", isSplit);
    renderTerminalSessionTabs(this.tabsSlot, this.mounted, this.activeId, isSplit, secondaryId, (id) => this.select(id));

    if (this.mounted.size > 0 && this.activeId) {
      const cur = this.mounted.get(this.activeId);
      const sEntry = secondaryId ? this.mounted.get(secondaryId) : undefined;
      const hasProd = Boolean(
        (cur && isProductionTag(this.serverTags[cur.info.serverId])) ||
          (sEntry && isProductionTag(this.serverTags[sEntry.info.serverId])),
      );
      renderTerminalToolsAndBroadcast({
        toolsSlot: this.toolsSlot,
        broadcastSlot: this.broadcastSlot,
        mountedCount: this.mounted.size,
        isSplit,
        broadcastMode: this.broadcastMode,
        interactiveSplitBlocked,
        hasProd,
        canAuthorizeKey: Boolean(cur && !cur.exited && this.cb.onAuthorizeKey && (!this.cb.isDesktop || this.cb.isDesktop())),
        onSearch: () => this.searchStrip.toggle(),
        onExportLog: () => { if (cur) exportTerminalTranscript(cur.term, cur.info.alias); },
        onAuthorizeKey: () => { if (cur) this.cb.onAuthorizeKey?.(cur.info); },
        onToggleSplit: () => {
          this.exitAllFullscreen();
          this.splitMode = !this.splitMode;
          if (!this.splitMode) this.broadcastMode = false;
          this.syncVisibility();
          requestAnimationFrame(() => { this.fitAndNotifyVisible(); });
        },
        onToggleBroadcast: () => {
          if (interactiveSplitBlocked) return;
          this.broadcastMode = !this.broadcastMode;
          this.syncVisibility();
        },
        onResetBroadcast: () => this.resetBroadcast(),
      });
    } else {
      this.searchStrip.close();
    }

    this.emptySlot.hidden = this.mounted.size > 0;
    this.renderSnippets();
    this.renderTemplates();
  }
}
