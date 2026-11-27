import { api, errMsg } from "./app-actions";
import type { ViewId } from "./chrome";
import type { ChangePlan, LiveServerSnapshot, ServerProfile, WorkloadItem } from "./types";
import type { RouterContext } from "./view-router";
import { openProfileModal } from "./views/fleet";

export interface OpsHost {
  ctx: RouterContext;
  currentSnapshot: () => LiveServerSnapshot | null;
  render: (fromBackground?: boolean) => void;
  renderBody: (fromBackground?: boolean) => void;
  renderHeaderAndChrome: () => void;
  navigate: (view: ViewId, serverId?: string) => void;
  flash: (tone: "ok" | "err" | "warn", text: string) => void;
  loadFleet: (fromBackground?: boolean) => Promise<void>;
  loadDetail: (id: string, fromBackground?: boolean) => Promise<void>;
  loadTunnels: () => Promise<void>;
  loadAccessExtras: (id: string, refreshHelper?: boolean) => Promise<void>;
  loadDiagnostics: (id: string) => Promise<void>;
  openRemoteDir: (id: string, path: string) => Promise<void>;
}

export async function openAddServerModal(host: OpsHost): Promise<void> {
  let aliases: string[] = [];
  try { aliases = await api.listSshAliases(); } catch { /* ignore */ }
  openProfileModal(null, aliases, async (displayName, alias) => {
    const saved = await api.addServer(displayName, alias);
    host.flash("ok", `Added ${saved.displayName} (${saved.alias}).`);
    await host.loadFleet();
    host.navigate("overview", saved.id);
  });
}

export async function connectServerOp(host: OpsHost, p: ServerProfile): Promise<void> {
  host.ctx.busy = true;
  host.renderHeaderAndChrome();
  try {
    await api.connectServer(p);
    host.flash("ok", `Connected to ${p.displayName} (${p.alias}).`);
    await host.loadFleet();
    if (host.ctx.serverId === p.id) {
      await host.loadDetail(p.id);
      if (host.ctx.view === "access") void host.loadAccessExtras(p.id, false);
      else if (host.ctx.view === "network") { void host.loadTunnels(); void host.loadDiagnostics(p.id); }
      else if (host.ctx.view === "files") void host.openRemoteDir(p.id, "/etc");
    }
  } catch (err) {
    host.flash("err", errMsg(err));
    await host.loadFleet();
  } finally {
    host.ctx.busy = false;
    host.renderHeaderAndChrome();
  }
}

export async function disconnectServerOp(host: OpsHost, p: ServerProfile): Promise<void> {
  try {
    await api.disconnectServer(p.id);
    host.ctx.plans.delete(p.id);
    host.flash("ok", `Disconnected ${p.displayName}.`);
    await Promise.all([host.loadFleet(), host.loadTunnels()]);
    if (host.ctx.serverId === p.id) await host.loadDetail(p.id);
  } catch (err) {
    host.flash("err", errMsg(err));
  }
}

export async function loadWorkloadLogsOp(host: OpsHost, serverId: string, item: WorkloadItem): Promise<void> {
  host.ctx.workloadsState.logsByTarget[item.id] = "loading";
  host.renderBody();
  try { host.ctx.workloadsState.logsByTarget[item.id] = await api.readLogs(serverId, item); }
  catch (err) { host.ctx.workloadsState.logsByTarget[item.id] = errMsg(err); }
  host.renderBody();
}

export async function previewActionOp(host: OpsHost, p: ServerProfile, kind: string, targets: string[]): Promise<void> {
  host.ctx.busy = true;
  host.navigate("review", p.id);
  try { host.ctx.plans.set(p.id, await api.previewAction(p, kind, targets)); }
  catch (err) { host.flash("err", errMsg(err)); }
  finally { host.ctx.busy = false; host.render(); }
}

export async function cancelPlanOp(host: OpsHost, plan: ChangePlan): Promise<void> {
  host.ctx.busy = true;
  host.renderBody();
  try {
    await api.cancelAction(plan);
    host.ctx.plans.delete(plan.serverId);
    host.flash("ok", "Preview discarded.");
    await host.loadDetail(plan.serverId);
  } catch (err) {
    host.flash("err", errMsg(err));
  } finally {
    host.ctx.busy = false;
    host.render();
  }
}

export async function approvePlanOp(host: OpsHost, plan: ChangePlan): Promise<void> {
  host.ctx.busy = true;
  host.ctx.plans.delete(plan.serverId);
  host.navigate("activity", plan.serverId);
  try { await api.approveAction(plan); await host.loadDetail(plan.serverId); }
  catch (err) { host.flash("err", errMsg(err)); }
  finally { host.ctx.busy = false; host.render(); }
}

export async function installHelperOp(host: OpsHost, p: ServerProfile): Promise<void> {
  host.ctx.helperBusy = true;
  host.ctx.helperResult = null;
  host.renderBody();
  try {
    const res = await api.installHelper(p, host.ctx.helperSelected);
    host.ctx.helperResult = res;
    if (res.installed) await Promise.all([host.loadAccessExtras(p.id, true), host.loadDetail(p.id)]);
  } catch (err) {
    host.flash("err", errMsg(err));
  } finally {
    host.ctx.helperBusy = false;
    host.renderBody();
  }
}
