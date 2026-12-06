/**
 * Context-aware capture-phase shortcut manager (`SH-06` / `WP-B0`).
 * Centralizes global keyboard handling and suppresses unintended WebView2 browser defaults
 * (`F3`, `F5`, `Ctrl+R`, `F7`) while preserving `Alt+F4`, typing fields, `<dialog>`, and `.xterm`.
 */

import { isDesktopRuntime } from "./ipc";
import { isPaletteShortcut, isTerminalSearchShortcut } from "./views/terminal-toolbar";

export interface ShortcutContext {
  inDialog: boolean;
  inPopover: boolean;
  inTerminal: boolean;
  inTypingTarget: boolean;
}

export type ShortcutHandler = (ev: KeyboardEvent, ctx: ShortcutContext) => boolean;

export interface ShortcutManagerOptions {
  onOpenPalette?: () => void;
  isTerminalActive: () => boolean;
  onToggleTerminalSearch: () => void;
}

const registeredHandlers = new Map<string, ShortcutHandler>();
let activeTeardown: (() => void) | null = null;

export function registerShortcutHandler(id: string, handler: ShortcutHandler): () => void {
  registeredHandlers.delete(id);
  registeredHandlers.set(id, handler);
  return () => {
    if (registeredHandlers.get(id) === handler) {
      registeredHandlers.delete(id);
    }
  };
}

function asElement(target: EventTarget | null): Element | null {
  if (target instanceof Element) return target;
  if (target instanceof Node) return target.parentElement;
  return null;
}

export function isTypingTarget(target: EventTarget | null): boolean {
  const elem = asElement(target);
  if (!elem) return false;
  if (elem instanceof HTMLElement && elem.isContentEditable) return true;
  if (elem.closest("[contenteditable='true'], [contenteditable='']") !== null) return true;
  const tag = elem.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return elem.closest(".xterm") !== null;
}

export function isInsideTerminal(target: EventTarget | null): boolean {
  const elem = asElement(target);
  return elem !== null && elem.closest(".xterm") !== null;
}

export function hasOpenDialog(): boolean {
  return document.querySelector("dialog[open]") !== null;
}

export function hasOpenPopover(): boolean {
  return (
    document.querySelector(
      ".info-pop-card:not([hidden]), .info-pop-btn[aria-expanded='true'], [data-popover-open='true'], .info-popover[open], .help-popover[open]",
    ) !== null
  );
}

function isWebViewBrowserDefaultToSuppress(ev: KeyboardEvent): boolean {
  const key = ev.key;
  const mod = ev.ctrlKey || ev.metaKey;
  if (ev.altKey) return false;
  if (key === "F3" || key === "F7") return true;
  if (isDesktopRuntime()) {
    if (key === "F5") return true;
    if (mod && !ev.shiftKey && (key === "r" || key === "R")) return true;
  }
  return false;
}

export function installShortcutManager(opts: ShortcutManagerOptions): () => void {
  if (activeTeardown) {
    activeTeardown();
  }

  const listener = (ev: KeyboardEvent) => {
    // Always preserve OS window close (`Alt+F4`).
    if (ev.altKey && ev.key === "F4") return;

    const ctx: ShortcutContext = {
      inDialog: hasOpenDialog(),
      inPopover: hasOpenPopover(),
      inTerminal: isInsideTerminal(ev.target),
      inTypingTarget: isTypingTarget(ev.target),
    };

    if (opts.onOpenPalette && isPaletteShortcut(ev)) {
      const openDialogs = Array.from(document.querySelectorAll<HTMLDialogElement>("dialog[open]"));
      if (openDialogs.length === 0) {
        ev.preventDefault();
        ev.stopPropagation();
        opts.onOpenPalette();
        return;
      }
      if (openDialogs.length === 1 && openDialogs[0]!.classList.contains("palette-modal")) {
        ev.preventDefault();
        ev.stopPropagation();
        openDialogs[0]!.close();
        return;
      }
      return;
    }

    if (!ctx.inDialog && isTerminalSearchShortcut(ev) && opts.isTerminalActive()) {
      ev.preventDefault();
      ev.stopPropagation();
      opts.onToggleTerminalSearch();
      return;
    }

    // LIFO dispatch so foreground modal handlers preempt background view handlers.
    const handlers = Array.from(registeredHandlers.values()).reverse();
    for (const handler of handlers) {
      if (handler(ev, ctx)) {
        return;
      }
    }

    // Never hijack keystrokes meant for a live xterm.js PTY.
    if (ctx.inTerminal) return;

    if (isWebViewBrowserDefaultToSuppress(ev)) {
      ev.preventDefault();
    }
  };

  window.addEventListener("keydown", listener, true);
  const teardown = () => {
    window.removeEventListener("keydown", listener, true);
    if (activeTeardown === teardown) {
      activeTeardown = null;
    }
  };
  activeTeardown = teardown;
  return teardown;
}
