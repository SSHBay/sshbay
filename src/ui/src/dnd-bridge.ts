/**
 * Unified Tauri v2 native drag-and-drop bridge (`SH-06` / `WP-B0`).
 * Subscribes once per webview to `getCurrentWebview().onDragDropEvent(...)`, converts Tauri
 * physical pixel coordinates by `devicePixelRatio`, highlights `[data-drop-zone]` targets,
 * blocks drops behind open `<dialog>` modals, and routes Explorer drops to registered zones.
 */

import { getCurrentWebview } from "@tauri-apps/api/webview";
import { isDesktopRuntime } from "./ipc";

export interface NativeDropPayload {
  paths: string[];
  cssX: number;
  cssY: number;
}

export interface DropZoneCallbacks {
  onHoverChange?: (active: boolean, paths: string[]) => void;
  onDrop: (payload: NativeDropPayload) => void;
}

export type BridgeDropEvent =
  | { type: "enter"; paths: string[]; position: { x: number; y: number } }
  | { type: "over"; position: { x: number; y: number } }
  | { type: "drop"; paths: string[]; position: { x: number; y: number } }
  | { type: "leave" };

interface TauriInternalsShape {
  metadata?: {
    currentWebview?: { label?: string };
    currentWindow?: { label?: string };
  };
}

const dropZones = new Map<string, DropZoneCallbacks>();
let activeZoneEl: HTMLElement | null = null;
let activeZoneId: string | null = null;
let lastKnownPaths: string[] = [];
let bridgeStarted = false;

export function registerDropZone(zoneId: string, callbacks: DropZoneCallbacks): () => void {
  dropZones.set(zoneId, callbacks);
  return () => {
    if (dropZones.get(zoneId) === callbacks) {
      dropZones.delete(zoneId);
      if (activeZoneId === zoneId) {
        clearActiveDropZone();
      }
    }
  };
}

export function physicalToCssPoint(pos: { x: number; y: number } | undefined | null): { cssX: number; cssY: number } | null {
  if (!pos || !Number.isFinite(pos.x) || !Number.isFinite(pos.y)) return null;
  const dpr = typeof window !== "undefined" && window.devicePixelRatio > 0 ? window.devicePixelRatio : 1;
  return { cssX: pos.x / dpr, cssY: pos.y / dpr };
}

function resolveDropZoneAt(cssX: number, cssY: number): { el: HTMLElement; id: string } | null {
  if (typeof document === "undefined" || typeof document.elementsFromPoint !== "function") return null;
  const openDialogs = Array.from(document.querySelectorAll<HTMLDialogElement>("dialog[open]"));
  const topDialog = openDialogs.length > 0 ? openDialogs[openDialogs.length - 1]! : null;
  const stack = document.elementsFromPoint(cssX, cssY);
  for (const node of stack) {
    if (!(node instanceof HTMLElement)) continue;
    const zone = node.closest<HTMLElement>("[data-drop-zone]");
    if (!zone) continue;
    if (topDialog && !topDialog.contains(zone)) continue;
    const id = zone.getAttribute("data-drop-zone");
    if (id && dropZones.has(id)) {
      return { el: zone, id };
    }
  }
  return null;
}

function clearActiveDropZone(): void {
  if (activeZoneEl) {
    activeZoneEl.removeAttribute("data-drop-active");
  }
  if (activeZoneId) {
    dropZones.get(activeZoneId)?.onHoverChange?.(false, []);
  }
  activeZoneEl = null;
  activeZoneId = null;
}

function setActiveDropZone(hit: { el: HTMLElement; id: string } | null, paths: string[]): void {
  if (hit && activeZoneId === hit.id && activeZoneEl === hit.el) {
    return;
  }
  clearActiveDropZone();
  if (hit) {
    activeZoneEl = hit.el;
    activeZoneId = hit.id;
    hit.el.setAttribute("data-drop-active", "true");
    dropZones.get(hit.id)?.onHoverChange?.(true, paths);
  }
}

export function handleBridgeDropEvent(ev: BridgeDropEvent): void {
  if (ev.type === "leave") {
    lastKnownPaths = [];
    clearActiveDropZone();
    return;
  }
  const pt = physicalToCssPoint(ev.position);
  if (!pt) {
    if (ev.type === "drop") {
      lastKnownPaths = [];
      clearActiveDropZone();
    }
    return;
  }
  if (ev.type === "enter") {
    lastKnownPaths = Array.isArray(ev.paths) ? [...ev.paths] : [];
    setActiveDropZone(resolveDropZoneAt(pt.cssX, pt.cssY), lastKnownPaths);
    return;
  }
  if (ev.type === "over") {
    setActiveDropZone(resolveDropZoneAt(pt.cssX, pt.cssY), lastKnownPaths);
    return;
  }
  const paths = Array.isArray(ev.paths) ? [...ev.paths] : lastKnownPaths;
  const hit = resolveDropZoneAt(pt.cssX, pt.cssY);
  lastKnownPaths = [];
  clearActiveDropZone();
  if (hit && paths.length > 0) {
    dropZones.get(hit.id)?.onDrop({ paths, cssX: pt.cssX, cssY: pt.cssY });
  }
}

function hasTauriWebviewMetadata(): boolean {
  if (!isDesktopRuntime()) return false;
  const internals = (window as unknown as { __TAURI_INTERNALS__?: TauriInternalsShape }).__TAURI_INTERNALS__;
  return (
    typeof internals?.metadata?.currentWebview?.label === "string" &&
    internals.metadata.currentWebview.label.length > 0 &&
    typeof internals?.metadata?.currentWindow?.label === "string" &&
    internals.metadata.currentWindow.label.length > 0
  );
}

function cleanupBridgeState(): void {
  bridgeStarted = false;
  lastKnownPaths = [];
  clearActiveDropZone();
  if (typeof window !== "undefined") {
    delete (window as unknown as { __SSHBAY_DND_DISPATCH__?: typeof handleBridgeDropEvent }).__SSHBAY_DND_DISPATCH__;
  }
}

export function initDndBridge(): () => void {
  if (bridgeStarted) return () => {};
  bridgeStarted = true;

  if (!hasTauriWebviewMetadata()) {
    if (typeof window !== "undefined") {
      (window as unknown as { __SSHBAY_DND_DISPATCH__?: typeof handleBridgeDropEvent }).__SSHBAY_DND_DISPATCH__ =
        handleBridgeDropEvent;
    }
    return cleanupBridgeState;
  }

  let disposed = false;
  let unlisten: (() => void | Promise<void>) | null = null;
  try {
    void getCurrentWebview()
      .onDragDropEvent((event) => {
        if (!disposed) {
          handleBridgeDropEvent(event.payload as BridgeDropEvent);
        }
      })
      .then((fn) => {
        if (disposed) {
          void Promise.resolve(fn()).catch(() => {});
        } else {
          unlisten = fn;
        }
      })
      .catch(() => { /* WebView drag listener unavailable in non-Tauri runtime */ });
  } catch {
    return cleanupBridgeState;
  }

  return () => {
    disposed = true;
    cleanupBridgeState();
    if (unlisten) {
      const fn = unlisten;
      unlisten = null;
      void Promise.resolve(fn()).catch(() => {});
    }
  };
}
