import { api, errMsg } from "./app-actions";
import type { ViewId } from "./chrome";
import type { ContainerPanelCallbacks, ContainerSubTab } from "./views/containers-panel";
import type { ProcessPanelCallbacks, ProcessPanelState } from "./views/processes-panel";
import type { TerminalSessionInfo } from "./types";
import type { RouterContext } from "./view-router";

export interface ExtraOpsHost {
  ctx: RouterContext;
  flash: (tone: "ok" | "err" | "warn", text: string) => void;
  renderBody: () => void;
  navigate: (view: ViewId, serverId?: string) => void;
  loadDiagnostics: (id: string) => Promise<void>;
  attachTerminal: (info: TerminalSessionInfo) => void;
}

export function buildProcessCallbacks(host: ExtraOpsHost, serverId: string): ProcessPanelCallbacks {
  return {
    onFilterChange: (v) => { host.ctx.processState.filter = v; },
    onSortChange: (s) => { host.ctx.processState.sort = s; },
    onInspect: (pid) => { void inspectProcessOp(host, serverId, pid); },
    onCloseInspect: () => {
      host.ctx.processState.inspectingPid = null;
      host.ctx.processState.detail = null;
      host.ctx.processState.confirmKillPid = null;
      host.renderBody();
    },
    onSignal: (pid, action, nice) => signalProcessOp(host, serverId, pid, action, nice),
    onConfirmKillPid: (pid) => { host.ctx.processState.confirmKillPid = pid; host.renderBody(); },
  };
}

export function buildContainerCallbacks(host: ExtraOpsHost, serverId: string, generation: number): ContainerPanelCallbacks {
  return {
    onRefresh: () => { void loadContainersOp(host, serverId); },
    onTabChange: (tab) => { setContainerSubTabOp(host, tab); },
    onInspect: (rt, id) => { void inspectContainerOp(host, serverId, rt, id); },
    onLogs: (rt, id, tail, ts) => { void containerLogsOp(host, serverId, rt, id, tail, ts); },
    onAction: (rt, id, action) => containerActionOp(host, serverId, rt, id, action),
    onExec: (rt, id) => { void openContainerExecOp(host, serverId, generation, rt, id); },
    onCloseDrawer: () => {
      host.ctx.containerState.inspect = null;
      host.ctx.containerState.logs = null;
      host.renderBody();
    },
    onConfirmKey: (k) => { host.ctx.containerState.confirmKey = k; host.renderBody(); },
  };
}

export async function inspectProcessOp(host: ExtraOpsHost, serverId: string, pid: number): Promise<void> {
  host.ctx.processState.inspectingPid = pid;
  host.ctx.processState.loading = true;
  host.ctx.processState.confirmKillPid = null;
  host.renderBody();
  try {
    host.ctx.processState.detail = await api.inspectProcess(serverId, pid);
  } catch (err) {
    host.flash("err", errMsg(err));
  } finally {
    host.ctx.processState.loading = false;
    host.renderBody();
  }
}

export async function signalProcessOp(
  host: ExtraOpsHost,
  serverId: string,
  pid: number,
  action: "term" | "hup" | "kill" | "renice",
  niceValue?: number,
): Promise<void> {
  host.ctx.processState.busy = true;
  host.ctx.processState.confirmKillPid = null;
  host.renderBody();
  try {
    const res = await api.signalProcess(serverId, pid, action, niceValue);
    host.flash("ok", res.detail);
    await host.loadDiagnostics(serverId);
    if (action !== "renice") {
      host.ctx.processState.detail = null;
      host.ctx.processState.inspectingPid = null;
    } else {
      await inspectProcessOp(host, serverId, pid);
    }
  } catch (err) {
    host.flash("err", errMsg(err));
  } finally {
    host.ctx.processState.busy = false;
    host.renderBody();
  }
}

export function setProcessFilterOp(state: ProcessPanelState, v: string): void { state.filter = v; }
export function setProcessSortOp(state: ProcessPanelState, s: ProcessPanelState["sort"]): void { state.sort = s; }

export async function loadContainersOp(host: ExtraOpsHost, serverId: string): Promise<void> {
  host.ctx.containerState.loading = true;
  host.renderBody();
  try {
    host.ctx.containerState.inventory = await api.listContainers(serverId);
  } catch (err) {
    host.flash("err", errMsg(err));
  } finally {
    host.ctx.containerState.loading = false;
    host.renderBody();
  }
}

export async function inspectContainerOp(host: ExtraOpsHost, serverId: string, runtime: string, id: string): Promise<void> {
  host.ctx.containerState.logs = null;
  try {
    host.ctx.containerState.inspect = await api.inspectContainer(serverId, runtime, id);
  } catch (err) {
    host.flash("err", errMsg(err));
  }
  host.renderBody();
}

export async function containerLogsOp(
  host: ExtraOpsHost,
  serverId: string,
  runtime: string,
  id: string,
  tail: number,
  timestamps: boolean,
): Promise<void> {
  host.ctx.containerState.inspect = null;
  try {
    host.ctx.containerState.logs = await api.readContainerLogs(serverId, runtime, id, tail, timestamps);
  } catch (err) {
    host.flash("err", errMsg(err));
  }
  host.renderBody();
}

export async function containerActionOp(
  host: ExtraOpsHost,
  serverId: string,
  runtime: string,
  id: string,
  action: "start" | "stop" | "restart" | "pause" | "unpause" | "rm",
): Promise<void> {
  host.ctx.containerState.busyId = id;
  host.ctx.containerState.confirmKey = null;
  host.renderBody();
  try {
    await api.containerAction(serverId, runtime, id, action);
    host.flash("ok", `Executed ${action} on container ${id}.`);
    await loadContainersOp(host, serverId);
  } catch (err) {
    host.flash("err", errMsg(err));
  } finally {
    host.ctx.containerState.busyId = null;
    host.renderBody();
  }
}

export async function openContainerExecOp(
  host: ExtraOpsHost,
  serverId: string,
  generation: number,
  runtime: string,
  containerId: string,
): Promise<void> {
  try {
    const info = await api.openContainerExec(serverId, generation, runtime, containerId);
    host.attachTerminal(info);
    host.navigate("terminal", serverId);
  } catch (err) {
    host.flash("err", errMsg(err));
  }
}

export function setContainerSubTabOp(host: ExtraOpsHost, tab: ContainerSubTab): void {
  host.ctx.containerState.tab = tab;
  host.ctx.containerState.confirmKey = null;
  host.renderBody();
}
