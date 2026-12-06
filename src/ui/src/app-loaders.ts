import { api, errMsg } from "./app-actions";
import type { ViewId } from "./chrome";
import type { LiveServerSnapshot } from "./types";
import { loadMetricHistory, type RouterContext } from "./view-router";
import type { TerminalController } from "./views/terminal";

/** Loads snippets, transfer templates, and ADR-009 synced OpenSSH aliases for a detached Terminal window. */
export async function loadDetachedTerminalCatalog(
  termCtrl: TerminalController,
  snapshot: LiveServerSnapshot | null,
): Promise<void> {
  const [snips, tpls, discovered] = await Promise.all([
    api.listSnippets().catch(() => []),
    api.listTransferTemplates().catch(() => []),
    api.discoverSshHosts().catch(() => []),
  ]);
  termCtrl.updateSnippets(snips);
  const synced = new Set(discovered.filter((d) => d.managedBySshbay).map((d) => d.alias.toLowerCase()));
  if (Array.isArray(tpls)) termCtrl.updateTemplates(tpls, snapshot ? [snapshot] : [], synced);
}

export interface LoaderHost {
  ctx: RouterContext;
  terminalCtrl: TerminalController;
  isGlobalView: (view: ViewId) => boolean;
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  render: (fromBackground?: boolean) => void;
  renderBody: (fromBackground?: boolean) => void;
  loadAccessExtras: (id: string, refreshHelper?: boolean) => Promise<void>;
}

export async function loadFleetData(
  host: LoaderHost,
  fromBackground = false,
  refreshDiscovery = !fromBackground,
  skipRender = false,
): Promise<void> {
  try {
    const [fleet, discovered, tags] = refreshDiscovery
      ? await Promise.all([
          api.listFleet(),
          api.discoverSshHosts().catch(() => host.ctx.discoveredHosts),
          api.listTags().catch(() => host.ctx.serverTags),
        ])
      : [await api.listFleet(), host.ctx.discoveredHosts, host.ctx.serverTags];
    host.ctx.fleet = fleet;
    host.ctx.discoveredHosts = discovered;
    host.ctx.serverTags = tags;
    host.terminalCtrl.setServerTags(tags);
    const syncedAliases = discovered.filter((d) => d.managedBySshbay).map((d) => d.alias.toLowerCase());
    host.terminalCtrl.updateFleetContext(fleet, syncedAliases);
    if (host.ctx.serverId && !host.ctx.fleet.some((s) => s.profile.id === host.ctx.serverId)) {
      host.ctx.serverId = null;
      host.ctx.detail = null;
      if (!host.isGlobalView(host.ctx.view)) host.ctx.view = "fleet";
    }
    if (!host.ctx.serverId && host.ctx.fleet.length > 0) {
      host.ctx.serverId = host.ctx.fleet[0]!.profile.id;
    }
    if (!skipRender || !host.ctx.serverId) host.render(fromBackground);
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

const inFlightForegroundDetails = new Map<string, Promise<void>>();

export async function loadServerDetail(
  host: LoaderHost,
  id: string,
  fromBackground = false,
): Promise<void> {
  if (!fromBackground) {
    const existing = inFlightForegroundDetails.get(id);
    if (existing) return existing;
  }
  const job = (async () => {
    try {
      const hadWorkloads = Boolean(host.ctx.detail?.snapshot.workloads);
      const next = await api.getServerDetail(id);
      if (host.ctx.serverId !== id) return;
      host.ctx.detail = next;
      if (host.ctx.view === "overview") {
        void loadMetricHistory(host.ctx, id, host.ctx.metricRange, () => host.renderBody(fromBackground));
      }
      host.render(fromBackground);
      if (!hadWorkloads && next.snapshot.workloads && host.ctx.view === "access") {
        void host.loadAccessExtras(id, false);
      }
    } catch (err) {
      if (host.ctx.serverId === id) host.flash("err", errMsg(err), err);
    }
  })();
  if (!fromBackground) {
    inFlightForegroundDetails.set(id, job);
    void job.finally(() => {
      if (inFlightForegroundDetails.get(id) === job) inFlightForegroundDetails.delete(id);
    });
  }
  return job;
}

export async function hydrateAppTerminals(terminalCtrl: TerminalController): Promise<void> {
  try {
    const existing = await api.listTerminals();
    for (const info of existing) {
      if (terminalCtrl.hasSession(info.sessionId)) continue;
      terminalCtrl.beginReplay(info.sessionId);
      terminalCtrl.attach(info);
      const rep = await api.getTerminalReplay(info.sessionId).catch(() => null);
      terminalCtrl.applyReplay(info.sessionId, rep?.data ?? "", rep?.seq ?? 0);
    }
  } catch { /* ignore */ }
}
