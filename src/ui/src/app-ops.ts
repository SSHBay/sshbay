import { api, errMsg } from "./app-actions";
import * as appOpsExtra from "./app-ops-extra";
import type { ViewId } from "./chrome";
import { extractErrorCode } from "./error-rules";
import { loadRdpStateOp } from "./rdp-ops";
import { humanizeAlias, type AddServerTab } from "./server-import";
import type {
  ChangePlan,
  DiscoveredSshHost,
  ImportServersResult,
  LiveServerSnapshot,
  ServerImportDraft,
  ServerProfile,
  WorkloadItem,
} from "./types";
import { resetServerContext, type RouterContext } from "./view-router";
import { createInitialContainerState } from "./views/containers-panel";
import { openAddServerDialog } from "./views/add-server-modal";
import { openHostKeyVerificationModal } from "./views/host-key-modal";

export interface OpsHost {
  ctx: RouterContext;
  currentSnapshot: () => LiveServerSnapshot | null;
  render: (fromBackground?: boolean) => void;
  renderBody: (fromBackground?: boolean) => void;
  renderHeaderAndChrome: () => void;
  navigate: (view: ViewId, serverId?: string) => void;
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  loadFleet: (fromBackground?: boolean) => Promise<void>;
  loadDetail: (id: string, fromBackground?: boolean) => Promise<void>;
  loadTunnels: () => Promise<void>;
  loadAccessExtras: (id: string, refreshHelper?: boolean) => Promise<void>;
  loadDiagnostics: (id: string) => Promise<void>;
  openRemoteDir: (id: string, path: string) => Promise<void>;
  initCommander?: (id: string) => Promise<void>;
  resetBroadcast?: () => void;
}

export async function openAddServerModal(host: OpsHost, initialTab: AddServerTab = "discover"): Promise<void> {
  const [discovered, aliases, rawIdentities] = await Promise.all([
    api.discoverSshHosts().catch(() => host.ctx.discoveredHosts),
    api.listSshAliases().catch(() => [] as string[]),
    api.listIdentityProfiles().catch(() => host.ctx.identities),
  ]);
  const identities = Array.isArray(rawIdentities) ? rawIdentities : host.ctx.identities;
  host.ctx.discoveredHosts = Array.isArray(discovered) ? discovered : host.ctx.discoveredHosts;
  host.ctx.identities = identities;
  openAddServerDialog(discovered, aliases, initialTab, {
    fleet: host.ctx.fleet,
    identities,
    runtimeMode: host.ctx.runtimeMode,
    onAddOne: async (draft) => {
      const saved = await api.addServer(
        draft.displayName,
        draft.alias,
        draft.direct,
        draft.tag,
        draft.interactiveShell,
        draft.notes,
        draft.sshOptions,
      );
      let prefErr: string | null = null;
      try {
        if (draft.authMode && draft.authMode !== "auto") {
          await api.setServerAuthMode(saved.id, draft.authMode);
          host.ctx.serverAuthModes[saved.id] = draft.authMode;
        }
        if (draft.transferProtocol && draft.transferProtocol !== "autoSftp") {
          await api.setServerTransferProtocol(saved.id, draft.transferProtocol);
          host.ctx.serverTransferProtocols[saved.id] = draft.transferProtocol;
        }
      } catch (err) {
        prefErr = errMsg(err);
      }
      if (prefErr) {
        host.flash("warn", `Added ${saved.displayName}, but saving auth/transfer preferences failed: ${prefErr}`);
      } else {
        host.flash("ok", `Added ${saved.displayName} (${saved.direct ? `${saved.direct.user}@${saved.direct.host}:${saved.direct.port}` : saved.alias}).`);
      }
      await host.loadFleet();
      host.navigate("overview", saved.id);
    },
    onImportBatch: (items) => importBatchOp(host, items),
    onSaveRdp: async (input) => {
      const saved = await api.saveRdpProfile(input);
      await loadRdpStateOp(host.ctx);
      host.flash("ok", `Saved RDP profile "${saved.name}".`);
      host.renderBody();
    },
    onRefreshDiscovery: async () => {
      const next = await api.discoverSshHosts();
      host.ctx.discoveredHosts = next;
      return next;
    },
  });
}

export async function quickImportHostOp(host: OpsHost, draft: ServerImportDraft): Promise<void> {
  try {
    const saved = await api.addServer(
      draft.displayName,
      draft.alias,
      draft.direct,
      draft.tag,
      draft.interactiveShell ?? true,
    );
    host.flash("ok", `Imported ${saved.displayName} (${saved.alias}).`);
    await host.loadFleet();
    host.navigate("overview", saved.id);
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

export async function importAllDiscoveredOp(host: OpsHost, hosts: DiscoveredSshHost[]): Promise<void> {
  const items = hosts
    .filter((h) => !h.alreadyRegistered && !h.managedBySshbay)
    .map((h) => ({ displayName: humanizeAlias(h.alias), alias: h.alias, interactiveShell: true }));
  if (items.length === 0) return;
  try {
    await importBatchOp(host, items);
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

async function importBatchOp(host: OpsHost, items: ServerImportDraft[]): Promise<ImportServersResult> {
  const res = await api.importServers(items);
  await host.loadFleet();
  if (res.imported.length > 0 && host.ctx.fleet.length === res.imported.length) {
    host.ctx.serverId = res.imported[0]!.id;
  }
  const skippedNote = res.skipped.length > 0 ? ` (${res.skipped.length} skipped)` : "";
  host.flash(res.imported.length > 0 ? "ok" : "warn", `Imported ${res.imported.length} server(s)${skippedNote}.`);
  return res;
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
      if (host.ctx.serverId !== p.id) return;
      if (host.ctx.view === "access") void host.loadAccessExtras(p.id, false);
      else if (host.ctx.view === "workloads" && host.ctx.workloadsState.subtab === "containers") {
        void appOpsExtra.loadContainersOp(
          {
            ctx: host.ctx,
            flash: host.flash,
            renderBody: () => host.renderBody(),
            navigate: host.navigate,
            loadDiagnostics: host.loadDiagnostics,
            attachTerminal: () => {},
          },
          p.id,
        );
      } else if (host.ctx.view === "network") {
        void host.loadTunnels();
        void host.loadDiagnostics(p.id);
      } else if (host.ctx.view === "files") {
        void (host.initCommander ? host.initCommander(p.id) : host.openRemoteDir(p.id, "/etc"));
      }
    }
  } catch (err) {
    const code = extractErrorCode(err);
    host.flash("err", errMsg(err), err);
    await host.loadFleet();
    if (host.ctx.runtimeMode === "desktop" && (code === "hostKeyMissing" || code === "hostKeyMismatch")) {
      const latest = host.ctx.fleet.find((s) => s.profile.id === p.id)?.profile ?? p;
      openHostKeyVerificationModal({
        displayName: latest.displayName,
        serverProfile: latest,
        onFlash: host.flash,
        onResolved: () => {
          void host.loadFleet().then(() => {
            const refreshed = host.ctx.fleet.find((s) => s.profile.id === p.id)?.profile ?? latest;
            void connectServerOp(host, refreshed);
          });
        },
      });
    }
  } finally {
    host.ctx.busy = false;
    host.renderHeaderAndChrome();
  }
}

export async function disconnectServerOp(host: OpsHost, p: ServerProfile): Promise<void> {
  try {
    await api.disconnectServer(p.id);
    host.resetBroadcast?.();
    host.ctx.plans.delete(p.id);
    if (host.ctx.commanderState.initializedServerId === p.id) {
      host.ctx.commanderState.initializedServerId = null;
    }
    for (const pane of [host.ctx.commanderState.left, host.ctx.commanderState.right]) {
      for (const tb of pane.tabs) {
        if (tb.mode === "remote" && (tb.remoteServerId === p.id || (tb.remoteServerId === null && host.ctx.serverId === p.id))) {
          tb.entries = [];
          tb.selected = [];
          tb.cursorPath = null;
          tb.transferOnlyMode = false;
        }
      }
    }
    if (host.ctx.serverId === p.id) {
      const currentWorkloads = host.ctx.workloadsState;
      resetServerContext(host.ctx, p.id);
      host.ctx.workloadsState = currentWorkloads;
      host.ctx.containerState = createInitialContainerState();
    }
    host.flash("ok", `Disconnected ${p.displayName}.`);
    await Promise.all([host.loadFleet(), host.loadTunnels()]);
    if (host.ctx.serverId === p.id) await host.loadDetail(p.id);
  } catch (err) {
    host.flash("err", errMsg(err), err);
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
  catch (err) { host.flash("err", errMsg(err), err); }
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
    host.flash("err", errMsg(err), err);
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
  catch (err) { host.flash("err", errMsg(err), err); }
  finally { host.ctx.busy = false; host.render(); }
}

export async function installHelperOp(host: OpsHost, p: ServerProfile): Promise<void> {
  host.ctx.helperBusy = true;
  host.ctx.helperResult = null;
  host.renderBody();
  try {
    const pqKexArg = host.ctx.helperAllowSshdPqKex
      ? true
      : host.ctx.helperStatus?.installed && host.ctx.helperStatus.sshdPqKexDropIn
        ? false
        : undefined;
    const res = await api.installHelper(p, host.ctx.helperSelected, pqKexArg);
    host.ctx.helperResult = res;
    if (res.installed) await Promise.all([host.loadAccessExtras(p.id, true), host.loadDetail(p.id)]);
  } catch (err) {
    host.flash("err", errMsg(err), err);
  } finally {
    host.ctx.helperBusy = false;
    host.renderBody();
  }
}

export async function enableInteractiveShellOp(host: OpsHost): Promise<void> {
  const snap = host.currentSnapshot();
  if (!snap) return;
  host.ctx.busy = true;
  host.renderHeaderAndChrome();
  try {
    await api.setAccess(snap.profile, { ...snap.profile.access, interactiveShell: true });
    host.flash("ok", `Interactive shell enabled for ${snap.profile.displayName}.`);
    await Promise.all([host.loadFleet(), host.loadDetail(snap.profile.id)]);
  } catch (err) {
    host.flash("err", errMsg(err), err);
  } finally {
    host.ctx.busy = false;
    host.renderHeaderAndChrome();
  }
}

export async function loadAccessExtrasOp(host: OpsHost, id: string, refreshHelper = false): Promise<void> {
  const snap = host.currentSnapshot();
  if (!snap || snap.profile.id !== id) return;
  try {
    const checks = await api.getChecks(id);
    if (host.ctx.serverId !== id) return;
    host.ctx.checks = checks;
  } catch {
    if (host.ctx.serverId !== id) return;
    host.ctx.checks = null;
  }
  if (snap.connection.state === "connected") {
    host.ctx.helperLoading = true;
    host.renderBody();
    try {
      const next = await api.getHelper(id, refreshHelper);
      if (host.ctx.serverId !== id) return;
      host.ctx.helperStatus = next;
      host.ctx.helperSelected = [...next.allowedServices];
      host.ctx.helperAllowSshdPqKex = Boolean(next.sshdPqKexDropIn);
    } catch {
      if (host.ctx.serverId !== id) return;
      host.ctx.helperStatus = null;
    } finally {
      host.ctx.helperLoading = false;
    }
  } else {
    host.ctx.helperLoading = false;
    host.ctx.helperStatus = null;
    host.ctx.helperSelected = [];
    host.ctx.helperAllowSshdPqKex = false;
  }
  if (host.ctx.serverId === id) host.renderBody();
}
