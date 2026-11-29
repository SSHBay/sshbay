import "@xterm/xterm/css/xterm.css";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { el, icon, isProductionTag, statusPill } from "../dom";
import { renderDetachButton } from "../detached-pane";
import { t } from "../i18n";
import type { CommandSnippet, LiveServerSnapshot, TerminalSessionInfo } from "../types";
import { renderInlineHelp } from "./help-panel";
import { renderTerminalSnippets, type SnippetDraftState } from "./terminal-snippets";
import { createSearchStrip, exportTerminalTranscript } from "./terminal-toolbar";

interface MountedTerminal {
  info: TerminalSessionInfo;
  term: Terminal;
  fit: FitAddon;
  shell: HTMLElement;
  viewport: HTMLElement;
  observer: ResizeObserver;
  fontSize: number;
  fullscreen: boolean;
}

export interface TerminalControllerCallbacks {
  onOpen: (cols: number, rows: number) => Promise<TerminalSessionInfo | null>;
  onWrite: (sessionId: string, data: string) => void;
  onResize: (sessionId: string, cols: number, rows: number) => void;
  onClose: (sessionId: string) => void;
  onSaveSnippet: (title: string, category: string, command: string) => Promise<void>;
  onDeleteSnippet: (id: string) => Promise<void>;
  onEnableShell: () => Promise<void>;
  onOpenAccess: () => void;
  onDetach?: () => void;
}

/** Persistent xterm.js controller so terminal buffers survive view switches cleanly. */
export class TerminalController {
  private readonly mounted = new Map<string, MountedTerminal>();
  private readonly pendingOutput = new Map<string, string[]>();
  private readonly earlyClosed = new Set<string>();
  private serverTags: Record<string, string> = {};
  private activeId: string | null = null;
  private secondId: string | null = null;
  private splitMode = false;
  private broadcastMode = false;
  private snippets: CommandSnippet[] = [];
  private readonly snippetDraft: SnippetDraftState = { title: "", category: "Custom", command: "" };
  private readonly container = el("div", { className: "main-inner" });
  private readonly headerSlot = el("div", null);
  private readonly tabsSlot = el("div", { className: "tabs" });
  private readonly toolsSlot = el("div", { className: "row-actions" });
  private readonly broadcastSlot = el("div", null);
  private readonly searchStrip = createSearchStrip(() => (this.activeId ? this.mounted.get(this.activeId)?.term ?? null : null));
  private readonly stageSlot = el("div", null);
  private readonly snippetsSlot = el("div", null);
  private readonly helpSlot = el("div", null, renderInlineHelp("terminal"));
  private readonly emptySlot = el(
    "div",
    { className: "card" },
    el("div", { className: "empty-state" }, el("strong", null, "No active SSH terminal"), el("p", null, "Open an interactive native OpenSSH session above. Sessions stay open while you inspect other views.")),
  );

  constructor(private readonly cb: TerminalControllerCallbacks) {
    this.container.append(this.headerSlot, this.tabsSlot, this.toolsSlot, this.broadcastSlot, this.searchStrip.element, this.stageSlot, this.emptySlot, this.snippetsSlot, this.helpSlot);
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
    const shellEnabled = snap.profile.access.interactiveShell;
    const canOpen = snap.connection.state === "connected" && snap.profile.access.view && shellEnabled;
    const notice = !shellEnabled
      ? `Interactive shell is disabled for ${snap.profile.displayName}. Enable it right here or manage permissions in Access & checks.`
      : snap.connection.state !== "connected"
        ? `Connect ${snap.profile.displayName} before opening a terminal.`
        : "Interactive shells inherit the actual permissions and sudo rules of your SSH account.";

    const actionEl = !shellEnabled
      ? el(
          "div",
          { className: "row-actions" },
          el(
            "button",
            {
              type: "button",
              className: "btn primary",
              disabled: busy,
              onClick: () => { void this.cb.onEnableShell(); },
            },
            icon("terminal", 15),
            busy ? "Enabling..." : "Enable interactive shell",
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn",
              disabled: busy,
              onClick: () => { this.cb.onOpenAccess(); },
            },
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
              const info = await this.cb.onOpen(110, 32);
              if (info) this.attach(info);
            },
          },
          icon("terminal", 15),
          busy ? "Opening..." : `Open SSH terminal for ${snap.profile.displayName}`,
        );

    const popOutBtn = this.cb.onDetach
      ? renderDetachButton(`Pop out Terminal for ${snap.profile.displayName}`, this.cb.onDetach)
      : null;

    this.headerSlot.appendChild(
      el(
        "section",
        { className: isProd ? "card env-prod" : "card" },
        el(
          "div",
          { className: "card-head" },
          el("div", null, el("div", { className: "row-actions" }, el("h2", null, t("terminal.title")), isProd ? statusPill("warn", t("topbar.prodBadge")) : null), el("div", { className: "muted" }, notice)),
          el("div", { className: "row-actions" }, actionEl, popOutBtn),
        ),
      ),
    );
  }

  attach(info: TerminalSessionInfo): void {
    if (this.mounted.has(info.sessionId)) {
      this.select(info.sessionId);
      return;
    }
    const isProd = isProductionTag(this.serverTags[info.serverId]);
    const fontSize = 14;
    const term = new Terminal({
      cursorBlink: true,
      fontSize,
      fontFamily: '"Cascadia Mono", Consolas, monospace',
      theme: {
        background: "#0b1017",
        foreground: "#e5eef9",
        cursor: "#5b8cff",
        selectionBackground: "rgba(91,140,255,0.35)",
      },
      scrollback: 4000,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);

    const viewport = el("div", { className: "terminal-viewport" });
    const fontLabel = el("span", { className: "muted" }, `${fontSize} px`);
    const fsBtn = el("button", { type: "button", className: "btn sm", "aria-pressed": "false" }, t("terminal.fullscreen"));

    const termBar = el(
      "div",
      { className: "terminal-bar" },
      el(
        "div",
        { className: "row-actions" },
        statusPill("ok", `${info.displayName} (${info.alias})`),
        isProd ? statusPill("warn", t("topbar.prodBadge")) : null,
        el("code", { className: "muted" }, `${info.account}@${info.endpoint}`),
      ),
      el(
        "div",
        { className: "row-actions" },
        el("button", { type: "button", className: "btn sm", onClick: () => { this.dispatchWrite(info.sessionId, "\x03"); term.focus(); } }, "Ctrl+C"),
        el("button", { type: "button", className: "btn sm", "aria-label": "Decrease terminal font size", title: "Decrease font size", onClick: () => this.adjustFont(info.sessionId, -1, fontLabel) }, "A-"),
        fontLabel,
        el("button", { type: "button", className: "btn sm", "aria-label": "Increase terminal font size", title: "Increase font size", onClick: () => this.adjustFont(info.sessionId, 1, fontLabel) }, "A+"),
        fsBtn,
        el("button", { type: "button", className: "btn danger sm", onClick: () => this.cb.onClose(info.sessionId) }, t("terminal.closeSession")),
      ),
    );
    const shell = el("div", { className: isProd ? "terminal-shell env-prod" : "terminal-shell" }, termBar, viewport);

    this.stageSlot.appendChild(shell);
    term.open(viewport);
    term.onData((data) => this.dispatchWrite(info.sessionId, data));

    const doFit = () => {
      try {
        fit.fit();
        this.cb.onResize(info.sessionId, term.cols, term.rows);
      } catch { /* ignore hidden viewport fit */ }
    };
    const observer = new ResizeObserver(() => requestAnimationFrame(doFit));
    observer.observe(viewport);
    shell.addEventListener("pointerdown", () => {
      if (this.splitMode && this.activeId !== info.sessionId) {
        this.secondId = this.activeId;
        this.activeId = info.sessionId;
        this.syncVisibility();
      }
    });

    const entry: MountedTerminal = { info, term, fit, shell, viewport, observer, fontSize, fullscreen: false };
    fsBtn.addEventListener("click", () => {
      entry.fullscreen = !entry.fullscreen;
      shell.classList.toggle("fullscreen", entry.fullscreen);
      if (entry.fullscreen) shell.insertBefore(this.searchStrip.element, viewport);
      else this.container.insertBefore(this.searchStrip.element, this.stageSlot);
      fsBtn.setAttribute("aria-pressed", entry.fullscreen ? "true" : "false");
      fsBtn.textContent = entry.fullscreen ? t("terminal.exitFullscreen") : t("terminal.fullscreen");
      requestAnimationFrame(() => {
        doFit();
        term.focus();
      });
    });

    this.mounted.set(info.sessionId, entry);
    const queued = this.pendingOutput.get(info.sessionId);
    if (queued) {
      this.pendingOutput.delete(info.sessionId);
      for (const b64 of queued) this.writeBase64(info.sessionId, b64);
    }
    if (this.earlyClosed.delete(info.sessionId)) {
      this.remove(info.sessionId);
      return;
    }
    this.select(info.sessionId);
    requestAnimationFrame(() => {
      doFit();
      term.focus();
    });
  }

  writeBase64(sessionId: string, base64: string): void {
    const entry = this.mounted.get(sessionId);
    if (!entry) {
      const list = this.pendingOutput.get(sessionId) ?? [];
      if (list.length < 64) {
        list.push(base64);
        this.pendingOutput.set(sessionId, list);
      }
      return;
    }
    const bin = atob(base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    entry.term.write(bytes);
  }

  remove(sessionId: string): void {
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

  hasSession(sessionId: string): boolean {
    return this.mounted.has(sessionId);
  }

  onShow(): void {
    this.syncVisibility();
    if (this.activeId) {
      const entry = this.mounted.get(this.activeId);
      if (entry) {
        requestAnimationFrame(() => {
          try {
            entry.fit.fit();
            this.cb.onResize(entry.info.sessionId, entry.term.cols, entry.term.rows);
          } catch { /* ignore */ }
          entry.term.focus();
        });
      }
    }
  }

  private select(sessionId: string): void {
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

  private adjustFont(sessionId: string, delta: number, label: HTMLElement): void {
    const entry = this.mounted.get(sessionId);
    if (!entry) return;
    entry.fontSize = Math.max(11, Math.min(22, entry.fontSize + delta));
    entry.term.options.fontSize = entry.fontSize;
    label.textContent = `${entry.fontSize} px`;
    try {
      entry.fit.fit();
      this.cb.onResize(sessionId, entry.term.cols, entry.term.rows);
    } catch { /* ignore */ }
    entry.term.focus();
  }

  updateSnippets(snippets: CommandSnippet[]): void {
    this.snippets = snippets;
    this.renderSnippets();
  }

  private renderSnippets(): void {
    this.snippetsSlot.replaceChildren(
      renderTerminalSnippets(this.snippets, Boolean(this.activeId), this.snippetDraft, {
        onSend: (cmd, execute) => this.sendSnippet(cmd, execute),
        onSave: (title, cat, cmd) => this.cb.onSaveSnippet(title, cat, cmd),
        onDelete: (id) => this.cb.onDeleteSnippet(id),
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

  private dispatchWrite(originSessionId: string, data: string): void {
    const [primary, secondary] = this.visibleSplitIds();
    if (this.broadcastMode && primary && secondary && (originSessionId === primary || originSessionId === secondary)) {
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
    this.dispatchWrite(this.activeId, execute ? `${command}\r` : command);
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
    if (!isSplit) this.broadcastMode = false;
    this.stageSlot.classList.toggle("terminal-stage-split", isSplit);

    let idx = 1;
    for (const [id, entry] of this.mounted) {
      const active = id === this.activeId;
      entry.shell.hidden = !(active || (isSplit && id === secondaryId));
      this.tabsSlot.appendChild(
        el(
          "button",
          {
            type: "button",
            className: "tab-btn",
            "aria-pressed": active ? "true" : "false",
            onClick: () => this.select(id),
          },
          `${entry.info.displayName} / ${entry.info.alias} #${idx++}`,
        ),
      );
    }

    if (this.mounted.size > 0 && this.activeId) {
      const cur = this.mounted.get(this.activeId);
      this.toolsSlot.append(
        el("button", { type: "button", className: "btn sm", onClick: () => this.searchStrip.toggle() }, icon("search", 13), t("terminal.search")),
        el("button", { type: "button", className: "btn sm", onClick: () => { if (cur) exportTerminalTranscript(cur.term, cur.info.alias); } }, t("terminal.exportLog")),
        el("button", {
          type: "button",
          className: "btn sm",
          disabled: this.mounted.size < 2,
          "aria-pressed": isSplit ? "true" : "false",
          onClick: () => {
            this.splitMode = !this.splitMode;
            if (!this.splitMode) this.broadcastMode = false;
            this.syncVisibility();
            requestAnimationFrame(() => {
              for (const entry of this.mounted.values()) {
                if (!entry.shell.hidden) try { entry.fit.fit(); } catch { /* ignore */ }
              }
            });
          },
        }, isSplit ? t("terminal.singlePane") : t("terminal.splitView")),
      );
      if (isSplit) {
        this.toolsSlot.append(
          el("button", {
            type: "button",
            className: this.broadcastMode ? "btn danger sm" : "btn sm",
            "aria-pressed": this.broadcastMode ? "true" : "false",
            onClick: () => { this.broadcastMode = !this.broadcastMode; this.syncVisibility(); },
          }, this.broadcastMode ? "Broadcast input: ON" : "Broadcast input"),
        );
      }
      if (isSplit && this.broadcastMode && secondaryId) {
        const pProd = Boolean(cur && isProductionTag(this.serverTags[cur.info.serverId]));
        const sEntry = this.mounted.get(secondaryId);
        const sProd = Boolean(sEntry && isProductionTag(this.serverTags[sEntry.info.serverId]));
        const msg = pProd || sProd
          ? "PRODUCTION WARNING: Broadcast input is ON and includes a Production server! Every keystroke and snippet is sent to BOTH visible panes simultaneously."
          : "Broadcast input is ON: every keystroke and snippet is sent to BOTH visible panes simultaneously.";
        this.broadcastSlot.appendChild(
          el(
            "div",
            { className: "broadcast-banner", role: "status" },
            el("strong", null, msg),
            el("button", { type: "button", className: "btn sm", onClick: () => this.resetBroadcast() }, "Turn off broadcast"),
          ),
        );
      }
    } else {
      this.searchStrip.close();
    }

    this.emptySlot.hidden = this.mounted.size > 0;
    this.renderSnippets();
  }
}
