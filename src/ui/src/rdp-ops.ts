/** Frontend orchestration helpers for OS-13 native RDP profiles and sessions. */

import { api, errMsg } from "./app-actions";
import { triggerTextDownload } from "./app-tools";
import type { RdpProfileInput } from "./types";
import type { RouterContext } from "./view-context";
import type { RdpPanelCallbacks } from "./views/rdp-panel";

export interface RdpOpsHost {
  ctx: RouterContext;
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  renderBody: () => void;
  loadTunnels: () => Promise<void>;
  loadFleet?: () => Promise<void>;
  loadDetail?: (serverId: string) => Promise<void>;
}

export async function loadRdpStateOp(ctx: RouterContext): Promise<void> {
  const [profiles, sessions] = await Promise.allSettled([
    api.listRdpProfiles(),
    api.listRdpSessions(),
  ]);
  if (profiles.status === "fulfilled") {
    ctx.rdpProfiles = Array.isArray(profiles.value) ? profiles.value : [];
  }
  if (sessions.status === "fulfilled") {
    ctx.rdpSessions = Array.isArray(sessions.value) ? sessions.value : [];
  }
}

export async function launchRdpProfileOp(host: RdpOpsHost, profileId: string): Promise<void> {
  try {
    const sess = await api.launchRdpSession(profileId);
    await Promise.all([
      loadRdpStateOp(host.ctx),
      host.loadTunnels(),
      host.loadFleet ? host.loadFleet() : Promise.resolve(),
      host.ctx.serverId && host.loadDetail ? host.loadDetail(host.ctx.serverId) : Promise.resolve(),
    ]);
    const via = sess.localPort
      ? `over pinned SSH -L tunnel 127.0.0.1:${sess.localPort} -> ${sess.targetHost}:${sess.targetPort}`
      : `direct to ${sess.targetHost}:${sess.targetPort}`;
    host.flash("ok", `Launched RDP "${sess.profileName}" ${via}.`);
    host.renderBody();
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

export function buildRdpPanelCallbacks(host: RdpOpsHost): RdpPanelCallbacks {
  return {
    onSaveProfile: async (input: RdpProfileInput, id?: string) => {
      try {
        const saved = await api.saveRdpProfile(input, id);
        await loadRdpStateOp(host.ctx);
        host.ctx.rdpFormOpen = false;
        host.ctx.rdpEditingId = null;
        host.flash("ok", `${id ? "Updated" : "Saved"} RDP profile "${saved.name}".`);
        host.renderBody();
      } catch (err) {
        host.flash("err", errMsg(err), err);
        throw err;
      }
    },
    onDeleteProfile: async (id: string, name: string) => {
      try {
        await api.deleteRdpProfile(id);
        await Promise.all([loadRdpStateOp(host.ctx), host.loadTunnels()]);
        host.flash("ok", `Deleted RDP profile "${name}".`);
        host.renderBody();
      } catch (err) {
        host.flash("err", errMsg(err), err);
      }
    },
    onLaunch: (profileId: string) => launchRdpProfileOp(host, profileId),
    onFocus: async (sessionId: string) => {
      try {
        const res = await api.focusRdpSession(sessionId);
        if (!res.focused) {
          host.flash("warn", "Could not locate a visible Remote Desktop window for that session yet.");
        }
      } catch (err) {
        host.flash("err", errMsg(err), err);
        await loadRdpStateOp(host.ctx);
        host.renderBody();
      }
    },
    onDisconnect: async (sessionId: string) => {
      try {
        await api.disconnectRdpSession(sessionId);
        await Promise.all([
          loadRdpStateOp(host.ctx),
          host.loadTunnels(),
          host.ctx.serverId && host.loadDetail ? host.loadDetail(host.ctx.serverId) : Promise.resolve(),
        ]);
        host.flash("ok", "Disconnected RDP session and cleaned up tunnel.");
        host.renderBody();
      } catch (err) {
        host.flash("err", errMsg(err), err);
      }
    },
    onExportCatalog: async () => {
      try {
        const doc = await api.exportRdpCatalog();
        const date = new Date().toISOString().slice(0, 10);
        triggerTextDownload(`sshbay-rdp-profiles-${date}.json`, JSON.stringify(doc, null, 2), "application/json");
        host.flash("ok", "Exported secret-free RDP profiles JSON.");
      } catch (err) {
        host.flash("err", errMsg(err), err);
      }
    },
    onImportCatalog: async (jsonText: string) => {
      try {
        const parsed: unknown = JSON.parse(jsonText);
        const res = await api.importRdpCatalog(parsed, "skip");
        await loadRdpStateOp(host.ctx);
        host.flash("ok", `Imported ${res.rdpProfilesImported ?? 0} RDP profile(s).`);
        host.renderBody();
      } catch (err) {
        host.flash("err", errMsg(err), err);
      }
    },
  };
}
