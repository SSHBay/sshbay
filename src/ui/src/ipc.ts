/**
 * Dual-mode IPC transport:
 * - Inside Tauri 2 desktop webview: calls Rust via `@tauri-apps/api/core` invoke & event listen.
 * - In external browser ("Serve in browser"): authenticates with the secret `#token=` from URL
 *   (immediately stripped from address bar into memory) and dispatches via `POST /api/invoke`
 *   plus auto-reconnecting WebSocket `/api/events`.
 */

import { invoke as tauriInvoke } from "@tauri-apps/api/core";
import { listen as tauriListen } from "@tauri-apps/api/event";

export class RpcError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status = 400,
  ) {
    super(message);
  }
}

export const isDesktopRuntime = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

let browserToken = "";

export function initTransport(): { mode: "desktop" | "browser"; authenticated: boolean } {
  if (isDesktopRuntime()) {
    return { mode: "desktop", authenticated: true };
  }
  const hash = window.location.hash;
  const match = /^#token=([a-f0-9]{64})$/i.exec(hash);
  if (match && match[1]) {
    browserToken = match[1];
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    try {
      sessionStorage.setItem("sshbay_web_token", browserToken);
    } catch { /* ignore storage limits */ }
  } else {
    try {
      browserToken =
        sessionStorage.getItem("sshbay_web_token") ??
        sessionStorage.getItem("hostward_web_token") ??
        sessionStorage.getItem("vps_web_token") ??
        "";
    } catch {
      browserToken = "";
    }
  }
  return { mode: "browser", authenticated: /^[a-f0-9]{64}$/i.test(browserToken) };
}

export async function call<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  if (isDesktopRuntime()) {
    try {
      return await tauriInvoke<T>("invoke_cmd", { cmd, args });
    } catch (err: unknown) {
      if (err && typeof err === "object" && "code" in err && "message" in err) {
        const e = err as { code: string; message: string; status?: number };
        throw new RpcError(e.code, e.message, e.status ?? 400);
      }
      throw new RpcError("ipcError", err instanceof Error ? err.message : String(err));
    }
  }

  if (!browserToken) {
    throw new RpcError("unauthorized", "Open the authenticated link from the SSHBay desktop app.");
  }
  const resp = await fetch("/api/invoke", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-SSHBay-Token": browserToken,
    },
    credentials: "same-origin",
    cache: "no-store",
    referrerPolicy: "no-referrer",
    body: JSON.stringify({ cmd, args }),
  });
  const payload = await resp.json().catch(() => null);
  if (!resp.ok) {
    const code = payload && typeof payload.code === "string" ? payload.code : "httpError";
    const msg = payload && typeof payload.message === "string" ? payload.message : `Request failed (${resp.status})`;
    if (resp.status === 401) {
      browserToken = "";
      try {
        sessionStorage.removeItem("sshbay_web_token");
        sessionStorage.removeItem("hostward_web_token");
        sessionStorage.removeItem("vps_web_token");
      } catch { /* ignore */ }
    }
    throw new RpcError(code, msg, resp.status);
  }
  return payload as T;
}

type EventHandler = (event: string, payload: unknown) => void;

export function subscribeEvents(handler: EventHandler): () => void {
  if (isDesktopRuntime()) {
    const names = [
      "fleet-changed",
      "assets-changed",
      "identities-changed",
      "snapshot-changed",
      "operation-changed",
      "terminal-output",
      "terminal-closed",
      "web-access-changed",
      "tunnels-changed",
      "rdp-sessions-changed",
      "rdp-profiles-changed",
      "snippets-changed",
      "power-locked",
      "automation-state-changed",
      "pro-status-changed",
      "pro:rollout-updated",
      "pro:alert-transition",
      "pro:desktop-notification",
      "pro:mcp-session-requested",
      "pro:mcp-session-updated",
      "pro:mcp-proposal-updated",
      "app-update-progress",
      "transfer-progress",
      "transfers-close-requested",
      "detached-panes-changed",
      "log-stream-data",
      "log-stream-closed",
    ];
    let disposed = false;
    const unsubs: (() => void)[] = [];
    for (const name of names) {
      void tauriListen(name, (ev) => {
        if (!disposed) handler(name, ev.payload);
      }).then((fn) => {
        if (disposed) fn();
        else unsubs.push(fn);
      });
    }
    return () => {
      disposed = true;
      for (const fn of unsubs) fn();
    };
  }

  // Browser mode: auto-reconnecting authenticated WebSocket (halts immediately on 401/unauthorized)
  let disposed = false;
  let socket: WebSocket | null = null;
  let timer: number | undefined;
  let retryMs = 2000;

  const connect = () => {
    if (disposed || !browserToken) return;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    socket = new WebSocket(`${proto}//${window.location.host}/api/events`);
    socket.addEventListener("open", () => {
      socket?.send(JSON.stringify({ type: "auth", token: browserToken }));
    });
    socket.addEventListener("message", (ev) => {
      try {
        const msg = JSON.parse(String(ev.data)) as { type?: string; event?: string; payload?: unknown };
        if (msg.type === "ready") {
          retryMs = 2000;
        } else if (msg.type === "unauthorized") {
          browserToken = "";
          try {
            sessionStorage.removeItem("sshbay_web_token");
            sessionStorage.removeItem("hostward_web_token");
            sessionStorage.removeItem("vps_web_token");
          } catch { /* ignore */ }
          handler("web-auth-expired", null);
          socket?.close();
        } else if (msg.type === "event" && typeof msg.event === "string") {
          handler(msg.event, msg.payload);
        }
      } catch { /* ignore malformed frame */ }
    });
    socket.addEventListener("close", () => {
      if (!disposed && browserToken) {
        const delay = retryMs;
        retryMs = Math.min(15000, retryMs * 2);
        timer = window.setTimeout(connect, delay);
      }
    });
  };
  connect();

  return () => {
    disposed = true;
    if (timer !== undefined) window.clearTimeout(timer);
    socket?.close();
  };
}
