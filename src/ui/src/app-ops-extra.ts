import { api, errMsg } from "./app-actions";
import type { ViewId } from "./chrome";
import type { ContainerPanelCallbacks, ContainerSubTab } from "./views/containers-panel";
import { createInitialLiveLogState, type LiveLogCallbacks } from "./views/live-logs-panel";
import type { ProcessPanelCallbacks, ProcessPanelState } from "./views/processes-panel";
import type { LogStreamInfo, TerminalSessionInfo } from "./types";
import type { RouterContext } from "./view-router";

export interface ExtraOpsHost {
  ctx: RouterContext;
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  renderBody: () => void;
  navigate: (view: ViewId, serverId?: string) => void;
  loadDiagnostics: (id: string) => Promise<void>;
  attachTerminal: (info: TerminalSessionInfo) => void;
}

export function buildProcessCallbacks(host: ExtraOpsHost, serverId: string, generation?: number): ProcessPanelCallbacks {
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
    onSignal: (pid, action, nice) => signalProcessOp(host, serverId, generation, pid, action, nice),
    onConfirmKillPid: (pid) => { host.ctx.processState.confirmKillPid = pid; host.renderBody(); },
  };
}

export function buildContainerCallbacks(host: ExtraOpsHost, serverId: string, generation: number): ContainerPanelCallbacks {
  return {
    onRefresh: () => { void loadContainersOp(host, serverId); },
    onTabChange: (tab) => { setContainerSubTabOp(host, tab); },
    onInspect: (rt, id) => { void inspectContainerOp(host, serverId, rt, id); },
    onLogs: (rt, id, tail, ts) => { void containerLogsOp(host, serverId, rt, id, tail, ts); },
    onAction: (rt, id, action) => containerActionOp(host, serverId, generation, rt, id, action),
    onComposeAction: (rt, proj, action, workingDir) => composeActionOp(host, serverId, generation, rt, proj, action, workingDir),
    onFollowLogs: (rt, id) => { void startLiveLogOp(host, serverId, "container", id, rt); },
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
    const detail = await api.inspectProcess(serverId, pid);
    if (host.ctx.serverId !== serverId || host.ctx.processState.inspectingPid !== pid) return;
    host.ctx.processState.detail = detail;
  } catch (err) {
    if (host.ctx.serverId !== serverId) return;
    host.flash("err", errMsg(err), err);
  } finally {
    if (host.ctx.serverId === serverId) {
      host.ctx.processState.loading = false;
      host.renderBody();
    }
  }
}

export async function signalProcessOp(
  host: ExtraOpsHost,
  serverId: string,
  generation: number | undefined,
  pid: number,
  action: "term" | "hup" | "kill" | "renice",
  niceValue?: number,
): Promise<void> {
  host.ctx.processState.busy = true;
  host.ctx.processState.confirmKillPid = null;
  host.renderBody();
  try {
    const expectedStartTime = host.ctx.processState.detail?.pid === pid
      ? host.ctx.processState.detail.startTime ?? undefined
      : undefined;
    const res = await api.signalProcess(serverId, pid, action, niceValue, generation, expectedStartTime);
    if (host.ctx.serverId !== serverId) return;
    host.flash("ok", res.detail);
    await host.loadDiagnostics(serverId);
    if (host.ctx.serverId !== serverId) return;
    if (action !== "renice") {
      host.ctx.processState.detail = null;
      host.ctx.processState.inspectingPid = null;
    } else {
      await inspectProcessOp(host, serverId, pid);
    }
  } catch (err) {
    if (host.ctx.serverId !== serverId) return;
    host.flash("err", errMsg(err), err);
  } finally {
    if (host.ctx.serverId === serverId) {
      host.ctx.processState.busy = false;
      host.renderBody();
    }
  }
}

export function setProcessFilterOp(state: ProcessPanelState, v: string): void { state.filter = v; }
export function setProcessSortOp(state: ProcessPanelState, s: ProcessPanelState["sort"]): void { state.sort = s; }

export async function loadContainersOp(host: ExtraOpsHost, serverId: string): Promise<void> {
  host.ctx.containerState.loading = true;
  host.renderBody();
  try {
    const inv = await api.listContainers(serverId);
    if (host.ctx.serverId !== serverId) return;
    host.ctx.containerState.inventory = inv;
  } catch (err) {
    if (host.ctx.serverId !== serverId) return;
    host.flash("err", errMsg(err), err);
  } finally {
    if (host.ctx.serverId === serverId) {
      host.ctx.containerState.loading = false;
      host.renderBody();
    }
  }
}

export async function inspectContainerOp(host: ExtraOpsHost, serverId: string, runtime: string, id: string): Promise<void> {
  host.ctx.containerState.logs = null;
  try {
    const inspect = await api.inspectContainer(serverId, runtime, id);
    if (host.ctx.serverId !== serverId) return;
    host.ctx.containerState.inspect = inspect;
  } catch (err) {
    if (host.ctx.serverId !== serverId) return;
    host.flash("err", errMsg(err), err);
  }
  if (host.ctx.serverId === serverId) host.renderBody();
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
    const logs = await api.readContainerLogs(serverId, runtime, id, tail, timestamps);
    if (host.ctx.serverId !== serverId) return;
    host.ctx.containerState.logs = logs;
  } catch (err) {
    if (host.ctx.serverId !== serverId) return;
    host.flash("err", errMsg(err), err);
  }
  if (host.ctx.serverId === serverId) host.renderBody();
}

export async function containerActionOp(
  host: ExtraOpsHost,
  serverId: string,
  generation: number,
  runtime: string,
  id: string,
  action: "start" | "stop" | "restart" | "pause" | "unpause" | "rm",
): Promise<void> {
  host.ctx.containerState.busyId = id;
  host.ctx.containerState.confirmKey = null;
  host.renderBody();
  try {
    await api.containerAction(serverId, runtime, id, action, generation);
    if (host.ctx.serverId !== serverId) return;
    host.flash("ok", `Executed ${action} on container ${id}.`);
    await loadContainersOp(host, serverId);
  } catch (err) {
    if (host.ctx.serverId !== serverId) return;
    host.flash("err", errMsg(err), err);
  } finally {
    if (host.ctx.serverId === serverId) {
      host.ctx.containerState.busyId = null;
      host.renderBody();
    }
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
    host.flash("err", errMsg(err), err);
  }
}

export function setContainerSubTabOp(host: ExtraOpsHost, tab: ContainerSubTab): void {
  host.ctx.containerState.tab = tab;
  host.ctx.containerState.confirmKey = null;
  host.renderBody();
}

export async function composeActionOp(
  host: ExtraOpsHost,
  serverId: string,
  generation: number,
  runtime: string,
  project: string,
  action: "up" | "restart" | "down",
  workingDir?: string | null,
): Promise<void> {
  host.ctx.containerState.busyId = `compose:${runtime}:${project}`;
  host.ctx.containerState.confirmKey = null;
  host.renderBody();
  try {
    await api.composeStackAction(serverId, runtime, project, action, workingDir, generation);
    if (host.ctx.serverId !== serverId) return;
    host.flash("ok", `Executed compose ${action} on stack "${project}".`);
    await loadContainersOp(host, serverId);
  } catch (err) {
    if (host.ctx.serverId !== serverId) return;
    host.flash("err", errMsg(err), err);
  } finally {
    if (host.ctx.serverId === serverId) {
      host.ctx.containerState.busyId = null;
      host.renderBody();
    }
  }
}

export async function startLiveLogOp(
  host: ExtraOpsHost,
  serverId: string,
  kind: "systemd" | "container",
  targetId: string,
  runtime?: string,
): Promise<void> {
  const prev = host.ctx.liveLogState.active;
  if (prev && host.ctx.liveLogState.closedReason === null) {
    void api.stopLogStream(prev.streamId).catch(() => {});
  }
  host.ctx.liveLogState = createInitialLiveLogState();
  try {
    const info = await api.startLogStream(serverId, kind, targetId, runtime, 80);
    if (host.ctx.serverId !== serverId) {
      void api.stopLogStream(info.streamId).catch(() => {});
      return;
    }
    host.ctx.liveLogState.active = info;
    host.renderBody();
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

export function buildLiveLogCallbacks(
  host: ExtraOpsHost,
  onDetach?: (info: LogStreamInfo) => void,
): LiveLogCallbacks {
  return {
    onStop: (streamId) => {
      void api.stopLogStream(streamId).catch(() => {});
      if (host.ctx.liveLogState.active?.streamId === streamId) {
        host.ctx.liveLogState.closedReason = "stopped";
        host.renderBody();
      }
    },
    onTogglePause: () => {
      host.ctx.liveLogState.paused = !host.ctx.liveLogState.paused;
      if (!host.ctx.liveLogState.paused) host.ctx.liveLogState.pausedDropped = 0;
      host.renderBody();
    },
    onToggleAutoScroll: (next) => { host.ctx.liveLogState.autoScroll = next; host.renderBody(); },
    onFilterChange: (q) => { host.ctx.liveLogState.filter = q; host.renderBody(); },
    onClear: () => { host.ctx.liveLogState.lines = []; host.ctx.liveLogState.pausedDropped = 0; host.renderBody(); },
    onDismiss: () => { host.ctx.liveLogState = createInitialLiveLogState(); host.renderBody(); },
    onDetach,
  };
}
