/**
 * OS-11 / WP-03A Terminal Drag-and-Drop controller, streaming OSC 7 CWD parser,
 * native Tauri v2 Explorer drop registration (`dnd-bridge.ts`), and global drop navigation guard.
 */

import type { TransferProtocolChoice } from "../commander-types";
import { registerDropZone } from "../dnd-bridge";
import type { TerminalSessionInfo } from "../types";
import { openTerminalDropUploadModalView } from "./terminal-drop-modal";

const lastTargetDirByServer = new Map<string, string>();
const osc7DirBySession = new Map<string, string>();
const osc7TailBySession = new Map<string, string>();
const osc7DecoderBySession = new Map<string, TextDecoder>();
let dropGuardInstalled = false;

const UNSAFE_OSC7_CHARS = /[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/;
const OSC7_RE = /\x1b\]7;file:\/\/[^/\x07\x1b]{0,256}(\/[^\x07\x1b]{0,2048})(?:\x07|\x1b\\)/g;

/** Prevents accidental full-webview file navigation when files are dragged/dropped outside drop targets. */
export function installGlobalDropGuard(): void {
  if (dropGuardInstalled || typeof window === "undefined") return;
  dropGuardInstalled = true;
  window.addEventListener("dragover", (ev) => {
    if (ev.dataTransfer?.types?.includes("Files")) ev.preventDefault();
  });
  window.addEventListener("drop", (ev) => {
    if (ev.dataTransfer?.types?.includes("Files")) ev.preventDefault();
  });
}

function decodeBase64Stream(sessionId: string, base64: string): string {
  try {
    const bin = atob(base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    let dec = osc7DecoderBySession.get(sessionId);
    if (!dec) {
      dec = new TextDecoder("utf-8", { fatal: false });
      osc7DecoderBySession.set(sessionId, dec);
    }
    return dec.decode(bytes, { stream: true });
  } catch {
    return "";
  }
}

function extractTrailingOsc7Prefix(unprocessed: string): string {
  const escIdx = unprocessed.lastIndexOf("\x1b");
  if (escIdx < 0) return "";
  const cand = unprocessed.slice(escIdx);
  if (cand.length > 2048) return "";
  if (cand === "\x1b" || cand === "\x1b]" || cand === "\x1b]7" || cand.startsWith("\x1b]7;")) {
    return cand;
  }
  return "";
}

/**
 * Passively scans terminal output for OSC 7 (`ESC ] 7 ; file://<host><path> BEL|ST`) working directory
 * announcements across split UTF-8 and escape-sequence chunks. Rejects `..`, C0/C1, and bidi controls.
 */
export function recordTerminalOutputOsc7(sessionId: string, base64: string): void {
  const chunk = decodeBase64Stream(sessionId, base64);
  if (!chunk) return;
  const combined = (osc7TailBySession.get(sessionId) ?? "") + chunk;
  OSC7_RE.lastIndex = 0;
  let match: RegExpExecArray | null = null;
  let latest: string | null = null;
  let lastEnd = 0;
  while ((match = OSC7_RE.exec(combined)) !== null) {
    lastEnd = OSC7_RE.lastIndex;
    const rawPath = match[1];
    if (!rawPath || rawPath.length > 2048) continue;
    try {
      const decoded = decodeURIComponent(rawPath);
      const segs = decoded.split("/");
      if (
        decoded.startsWith("/") &&
        !UNSAFE_OSC7_CHARS.test(decoded) &&
        !segs.some((s) => s === ".." || s === ".")
      ) {
        latest = decoded.length > 1 ? decoded.replace(/\/+$/, "") : "/";
      }
    } catch {
      /* ignore malformed percent encoding */
    }
  }
  if (latest) {
    osc7DirBySession.set(sessionId, latest);
  }
  const trailing = extractTrailingOsc7Prefix(combined.slice(lastEnd));
  if (trailing) {
    osc7TailBySession.set(sessionId, trailing);
  } else {
    osc7TailBySession.delete(sessionId);
  }
}

export function getTerminalOsc7Dir(sessionId: string): string | undefined {
  return osc7DirBySession.get(sessionId);
}

export function clearTerminalOsc7(sessionId: string): void {
  osc7DirBySession.delete(sessionId);
  osc7TailBySession.delete(sessionId);
  osc7DecoderBySession.delete(sessionId);
}

function defaultRemoteDir(info: TerminalSessionInfo, configuredDefault?: string | null): string {
  // Prioritize live OSC 7 terminal CWD over static configuredDefault, while honoring explicit prior choice.
  const prev = lastTargetDirByServer.get(info.serverId);
  if (prev) return prev;
  const osc = getTerminalOsc7Dir(info.sessionId);
  if (osc) return osc;
  const cfg = configuredDefault?.trim();
  if (cfg && (cfg.startsWith("/") || /^[A-Za-z]:[\\/]/.test(cfg))) return cfg;
  const acct = info.account.trim();
  if (!acct || acct === "root") return "/root";
  return `/home/${acct}`;
}

export interface TerminalDropOptions {
  isProd: (serverId: string) => boolean;
  canUpload: (serverId: string) => boolean;
  hasShellPermission?: (serverId: string) => boolean;
  isDesktop?: () => boolean;
  getDefaultRemoteDir?: (serverId: string) => string | null | undefined;
  getServerProtocol?: (serverId: string) => TransferProtocolChoice | undefined;
  onAuthorizeKey?: (session: TerminalSessionInfo) => void;
  onOpenInCommander?: (serverId: string, remoteDir: string) => void;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

export function attachTerminalFileDrop(
  shell: HTMLElement,
  info: TerminalSessionInfo,
  opts: TerminalDropOptions,
): () => void {
  const zoneId = `terminal-${info.sessionId}`;
  shell.setAttribute("data-drop-zone", zoneId);

  const openModal = (payload: { files?: File[]; localPaths?: string[] }) => {
    const bgConnected = opts.canUpload(info.serverId);
    const hasShell = opts.hasShellPermission ? opts.hasShellPermission(info.serverId) : bgConnected;
    const allowInteractiveFlow = Boolean(info.interactiveAuth && hasShell);
    if (!bgConnected && !allowInteractiveFlow) {
      opts.onFlash(
        "err",
        "Interactive shell access and an active server connection are required to upload dropped files.",
        { code: "shellDenied" },
      );
      return;
    }
    openTerminalDropUploadModalView({
      info,
      files: payload.files,
      localPaths: payload.localPaths,
      initialRemoteDir: defaultRemoteDir(info, opts.getDefaultRemoteDir?.(info.serverId)),
      initialProtocol: opts.getServerProtocol?.(info.serverId),
      isProd: opts.isProd(info.serverId),
      isDesktop: opts.isDesktop ? opts.isDesktop() : true,
      isBackgroundConnected: bgConnected,
      onRememberDir: (sid, dir) => lastTargetDirByServer.set(sid, dir),
      onFlash: opts.onFlash,
      onAuthorizeKey: opts.onAuthorizeKey,
      onOpenInCommander: opts.onOpenInCommander,
    });
  };

  const disposeNative = registerDropZone(zoneId, {
    onHoverChange: (active) => {
      shell.classList.toggle("cmd-drop-target", active);
    },
    onDrop: ({ paths }) => {
      shell.classList.remove("cmd-drop-target");
      if (paths.length > 0) openModal({ localPaths: paths });
    },
  });

  shell.addEventListener("dragover", (ev) => {
    if (!ev.dataTransfer?.types?.includes("Files")) return;
    ev.preventDefault();
    ev.stopPropagation();
    shell.classList.add("cmd-drop-target");
  });
  shell.addEventListener("dragleave", (ev: DragEvent) => {
    if (ev.relatedTarget instanceof Node && shell.contains(ev.relatedTarget)) return;
    shell.classList.remove("cmd-drop-target");
  });
  shell.addEventListener("drop", (ev) => {
    const files = ev.dataTransfer?.files;
    if (!files || files.length === 0) return;
    ev.preventDefault();
    ev.stopPropagation();
    shell.classList.remove("cmd-drop-target");
    openModal({ files: Array.from(files) });
  });

  return disposeNative;
}
