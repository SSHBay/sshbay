import "@xterm/xterm/css/xterm.css";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { el, icon, statusPill } from "../dom";
import type { CommandSnippet, LiveServerSnapshot, TerminalSessionInfo } from "../types";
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
}

/** Persistent xterm.js controller so terminal buffers survive view switches cleanly. */
export class TerminalController {
  private readonly mounted = new Map<string, MountedTerminal>();
  private readonly pendingOutput = new Map<string, string[]>();
  private readonly earlyClosed = new Set<string>();
  private activeId: string | null = null;
  private secondId: string | null = null;
  private splitMode = false;
  private snippets: CommandSnippet[] = [];
  private readonly container = el("div", { className: "main-inner" });
  private readonly headerSlot = el("div", null);
  private readonly tabsSlot = el("div", { className: "tabs" });
  private readonly toolsSlot = el("div", { className: "row-actions" });
  private readonly searchStrip = createSearchStrip(() => (this.activeId ? this.mounted.get(this.activeId)?.term ?? null : null));
  private readonly stageSlot = el("div", null);
  private readonly snippetsSlot = el("div", null);
  private readonly emptySlot = el(
    "div",
    { className: "card" },
    el("div", { className: "empty-state" }, el("strong", null, "No active SSH terminal"), el("p", null, "Open an interactive native OpenSSH session above. Sessions stay open while you inspect other views.")),
  );

  constructor(private readonly cb: TerminalControllerCallbacks) {
    this.container.append(this.headerSlot, this.tabsSlot, this.toolsSlot, this.searchStrip.element, this.stageSlot, this.emptySlot, this.snippetsSlot);
  }

  element(): HTMLElement {
    return this.container;
  }

  toggleSearch(): void {
    if (this.activeId) this.searchStrip.toggle();
  }

  updateHeader(snap: LiveServerSnapshot | null, busy: boolean): void {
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

    this.headerSlot.appendChild(
      el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "card-head" },
          el("div", null, el("h2", null, "SSH terminal workspace"), el("div", { className: "muted" }, notice)),
          actionEl,
        ),
      ),
    );
  }

  attach(info: TerminalSessionInfo): void {
    if (this.mounted.has(info.sessionId)) {
      this.select(info.sessionId);
      return;
    }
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
    const fsBtn = el("button", { type: "button", className: "btn sm", "aria-pressed": "false" }, "Full screen");

    const shell = el(
      "div",
      { className: "terminal-shell" },
      el(
        "div",
        { className: "terminal-bar" },
        el(
          "div",
          { className: "row-actions" },
          statusPill("ok", `${info.displayName} (${info.alias})`),
          el("code", { className: "muted" }, `${info.account}@${info.endpoint}`),
        ),
        el(
          "div",
          { className: "row-actions" },
          el("button", { type: "button", className: "btn sm", onClick: () => { this.cb.onWrite(info.sessionId, "\x03"); term.focus(); } }, "Ctrl+C"),
          el("button", { type: "button", className: "btn sm", onClick: () => this.adjustFont(info.sessionId, -1, fontLabel) }, "A-"),
          fontLabel,
          el("button", { type: "button", className: "btn sm", onClick: () => this.adjustFont(info.sessionId, 1, fontLabel) }, "A+"),
          fsBtn,
          el("button", { type: "button", className: "btn danger sm", onClick: () => this.cb.onClose(info.sessionId) }, "Close session"),
        ),
      ),
      viewport,
    );

    this.stageSlot.appendChild(shell);
    term.open(viewport);
    term.onData((data) => this.cb.onWrite(info.sessionId, data));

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
      fsBtn.setAttribute("aria-pressed", entry.fullscreen ? "true" : "false");
      fsBtn.textContent = entry.fullscreen ? "Exit full screen" : "Full screen";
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
    entry.observer.disconnect();
    entry.term.dispose();
    entry.shell.remove();
    this.mounted.delete(sessionId);
    if (this.activeId === sessionId) {
      const next = this.mounted.keys().next().value ?? null;
      this.activeId = next;
    }
    this.syncVisibility();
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
    const titleIn = el("input", { className: "input", placeholder: "Title (e.g. Tail nginx)", "aria-label": "Snippet title", maxLength: 80, style: "width:170px;" });
    const catIn = el("input", { className: "input", placeholder: "Category", "aria-label": "Snippet category", value: "Custom", maxLength: 40, style: "width:110px;" });
    const cmdIn = el("input", { className: "input", placeholder: "Command (e.g. tail -n 50 /var/log/nginx/error.log)", "aria-label": "Snippet command", maxLength: 1000, style: "flex:1;min-width:220px;font-family:var(--mono);" });
    const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
    const hasSession = Boolean(this.activeId);

    const rows = this.snippets.map((s) =>
      el(
        "tr",
        null,
        el("td", null, el("strong", null, s.title), el("div", { className: "muted" }, s.category)),
        el("td", null, el("code", null, s.command)),
        el(
          "td",
          null,
          el(
            "div",
            { className: "row-actions" },
            el(
              "button",
              {
                type: "button",
                className: "btn sm",
                disabled: !hasSession,
                title: "Insert into terminal without pressing Enter",
                onClick: () => this.sendSnippet(s.command, false),
              },
              "Insert",
            ),
            el(
              "button",
              {
                type: "button",
                className: "btn primary sm",
                disabled: !hasSession,
                title: "Insert and run in active terminal",
                onClick: () => this.sendSnippet(s.command, true),
              },
              "Run",
            ),
            !s.builtin
              ? el(
                  "button",
                  {
                    type: "button",
                    className: "btn ghost sm",
                    "aria-label": `Delete snippet ${s.title}`,
                    onClick: () => { void this.cb.onDeleteSnippet(s.id); },
                  },
                  icon("trash", 13),
                )
              : null,
          ),
        ),
      ),
    );

    this.snippetsSlot.replaceChildren(
      el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "card-head" },
          el("div", null, el("h2", null, `Saved command snippets (${this.snippets.length})`), el("div", { className: "muted" }, hasSession ? "Insert lets you inspect a command before pressing Enter; Run executes it immediately." : "Open a terminal session above to insert or run snippets.")),
        ),
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Snippet"), el("th", null, "Command"), el("th", null, "Actions"))),
            el("tbody", null, ...rows),
          ),
        ),
        el(
          "form",
          {
            className: "row-actions",
            onSubmit: async (ev: Event) => {
              ev.preventDefault();
              errBox.hidden = true;
              try {
                await this.cb.onSaveSnippet(titleIn.value.trim(), catIn.value.trim(), cmdIn.value.trim());
                titleIn.value = "";
                cmdIn.value = "";
              } catch (err) {
                errBox.textContent = err instanceof Error ? err.message : String(err);
                errBox.hidden = false;
              }
            },
          },
          titleIn,
          catIn,
          cmdIn,
          el("button", { type: "submit", className: "btn sm" }, icon("plus", 14), "Save snippet"),
        ),
        errBox,
      ),
    );
  }

  private sendSnippet(command: string, execute: boolean): void {
    if (!this.activeId) return;
    const entry = this.mounted.get(this.activeId);
    if (!entry) return;
    this.cb.onWrite(this.activeId, execute ? `${command}\r` : command);
    entry.term.focus();
  }

  private syncVisibility(): void {
    this.tabsSlot.replaceChildren();
    this.toolsSlot.replaceChildren();
    if (this.mounted.size < 2) this.splitMode = false;
    const secondaryId = this.splitMode
      ? (this.secondId && this.secondId !== this.activeId && this.mounted.has(this.secondId)
        ? this.secondId
        : [...this.mounted.keys()].find((k) => k !== this.activeId) ?? null)
      : null;
    const isSplit = Boolean(this.splitMode && secondaryId);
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
        el("button", { type: "button", className: "btn sm", onClick: () => this.searchStrip.toggle() }, icon("search", 13), "Search (Ctrl+Shift+F)"),
        el("button", { type: "button", className: "btn sm", onClick: () => { if (cur) exportTerminalTranscript(cur.term, cur.info.alias); } }, "Export log"),
        el("button", {
          type: "button",
          className: "btn sm",
          disabled: this.mounted.size < 2,
          "aria-pressed": isSplit ? "true" : "false",
          onClick: () => {
            this.splitMode = !this.splitMode;
            this.syncVisibility();
            requestAnimationFrame(() => {
              for (const entry of this.mounted.values()) {
                if (!entry.shell.hidden) try { entry.fit.fit(); } catch { /* ignore */ }
              }
            });
          },
        }, isSplit ? "Single pane" : "Split view"),
      );
    } else {
      this.searchStrip.close();
    }

    this.emptySlot.hidden = this.mounted.size > 0;
    this.renderSnippets();
  }
}
