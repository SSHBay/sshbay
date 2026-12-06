import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import type { TransferProtocolChoice } from "../commander-types";
import { el, statusPill } from "../dom";
import { t } from "../i18n";
import type { TerminalSessionInfo } from "../types";
import { attachTerminalFileDrop } from "./terminal-drop";
import { isPaletteShortcut, isTerminalSearchShortcut } from "./terminal-toolbar";

export interface MountedTerminal {
  info: TerminalSessionInfo;
  term: Terminal;
  fit: FitAddon;
  shell: HTMLElement;
  viewport: HTMLElement;
  observer: ResizeObserver;
  fontSize: number;
  fullscreen: boolean;
  exited: boolean;
  fsBtn: HTMLButtonElement;
  disposeDrop: () => void;
}

export interface MountTerminalHooks {
  isProd: (serverId: string) => boolean;
  canUpload: (serverId: string) => boolean;
  hasShellPermission?: (serverId: string) => boolean;
  isDesktop?: () => boolean;
  getDefaultRemoteDir?: (serverId: string) => string | null | undefined;
  getServerProtocol?: (serverId: string) => TransferProtocolChoice | undefined;
  onAuthorizeKey?: (session: TerminalSessionInfo) => void;
  onOpenInCommander?: (serverId: string, remoteDir: string) => void;
  initialFontSize?: number;
  onFontSizeChange?: (size: number) => void;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  onWrite: (sessionId: string, data: string) => void;
  onResize: (sessionId: string, cols: number, rows: number) => void;
  onClose: (sessionId: string) => void;
  onPointerFocusPane: (sessionId: string) => void;
  onExitOtherFullscreen: (exceptSessionId: string) => void;
  searchStripEl: HTMLElement;
  containerEl: HTMLElement;
  stageSlotEl: HTMLElement;
}

export function writeRawBase64(entry: MountedTerminal, base64: string): void {
  const bin = atob(base64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  entry.term.write(bytes);
}

export function adjustTerminalFont(
  entry: MountedTerminal,
  delta: number,
  label: HTMLElement,
  onResize: (cols: number, rows: number) => void,
  onFontSizeChange?: (size: number) => void,
): void {
  entry.fontSize = Math.max(10, Math.min(24, entry.fontSize + delta));
  entry.term.options.fontSize = entry.fontSize;
  label.textContent = `${entry.fontSize} px`;
  onFontSizeChange?.(entry.fontSize);
  try {
    entry.fit.fit();
    onResize(entry.term.cols, entry.term.rows);
  } catch { /* ignore */ }
  entry.term.focus();
}

export function createMountedTerminal(
  info: TerminalSessionInfo,
  hooks: MountTerminalHooks,
): { entry: MountedTerminal; doFit: () => void } {
  const isProd = hooks.isProd(info.serverId);
  const fontSize = Math.max(10, Math.min(24, hooks.initialFontSize ?? 14));
  const term = new Terminal({
    cursorBlink: !window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches,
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

  let entryRef: MountedTerminal | null = null;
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
      el("button", { type: "button", className: "btn sm", onClick: () => { hooks.onWrite(info.sessionId, "\x03"); term.focus(); } }, "Ctrl+C"),
      el("button", {
        type: "button",
        className: "btn sm",
        "aria-label": "Decrease terminal font size",
        title: "Decrease font size",
        onClick: () => {
          if (entryRef) adjustTerminalFont(entryRef, -1, fontLabel, (c, r) => hooks.onResize(info.sessionId, c, r), hooks.onFontSizeChange);
        },
      }, "A-"),
      fontLabel,
      el("button", {
        type: "button",
        className: "btn sm",
        "aria-label": "Increase terminal font size",
        title: "Increase font size",
        onClick: () => {
          if (entryRef) adjustTerminalFont(entryRef, 1, fontLabel, (c, r) => hooks.onResize(info.sessionId, c, r), hooks.onFontSizeChange);
        },
      }, "A+"),
      fsBtn,
      el("button", { type: "button", className: "btn danger sm", onClick: () => hooks.onClose(info.sessionId) }, t("terminal.closeSession")),
    ),
  );

  const shell = el("div", { className: isProd ? "terminal-shell env-prod" : "terminal-shell" }, termBar, viewport);
  const disposeDrop = attachTerminalFileDrop(shell, info, {
    isProd: hooks.isProd,
    canUpload: hooks.canUpload,
    hasShellPermission: hooks.hasShellPermission,
    isDesktop: hooks.isDesktop,
    getDefaultRemoteDir: hooks.getDefaultRemoteDir,
    getServerProtocol: hooks.getServerProtocol,
    onAuthorizeKey: hooks.onAuthorizeKey,
    onOpenInCommander: hooks.onOpenInCommander,
    onFlash: hooks.onFlash,
  });

  hooks.stageSlotEl.appendChild(shell);
  term.open(viewport);
  term.attachCustomKeyEventHandler((ev) => !(isTerminalSearchShortcut(ev) || isPaletteShortcut(ev)));
  term.onData((data) => {
    if (!entryRef?.exited) hooks.onWrite(info.sessionId, data);
  });

  const doFit = () => {
    try {
      fit.fit();
      hooks.onResize(info.sessionId, term.cols, term.rows);
    } catch { /* ignore hidden viewport fit */ }
  };
  const observer = new ResizeObserver(() => requestAnimationFrame(doFit));
  observer.observe(viewport);
  shell.addEventListener("pointerdown", () => hooks.onPointerFocusPane(info.sessionId));

  const entry: MountedTerminal = { info, term, fit, shell, viewport, observer, fontSize, fullscreen: false, exited: false, fsBtn, disposeDrop };
  entryRef = entry;

  const setFullscreen = (next: boolean) => {
    if (next) hooks.onExitOtherFullscreen(info.sessionId);
    entry.fullscreen = next;
    shell.classList.toggle("fullscreen", entry.fullscreen);
    if (entry.fullscreen) shell.insertBefore(hooks.searchStripEl, viewport);
    else hooks.containerEl.insertBefore(hooks.searchStripEl, hooks.stageSlotEl);
    fsBtn.setAttribute("aria-pressed", entry.fullscreen ? "true" : "false");
    fsBtn.textContent = entry.fullscreen ? t("terminal.exitFullscreen") : t("terminal.fullscreen");
    requestAnimationFrame(() => {
      doFit();
      term.focus();
    });
  };
  fsBtn.addEventListener("click", () => setFullscreen(!entry.fullscreen));
  shell.addEventListener("keydown", (ev: KeyboardEvent) => {
    if (ev.key === "F11" && entry.fullscreen) {
      ev.preventDefault();
      setFullscreen(false);
    } else if (
      ev.key === "Escape" &&
      entry.fullscreen &&
      hooks.searchStripEl.hidden &&
      !(ev.target instanceof HTMLElement && ev.target.classList.contains("xterm-helper-textarea"))
    ) {
      ev.preventDefault();
      setFullscreen(false);
    }
  });

  return { entry, doFit };
}
