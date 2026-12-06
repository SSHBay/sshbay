import "./styles-layout.css";
import { api, errMsg } from "./app-actions";
import { loadDetachedTerminalCatalog } from "./app-loaders";
import { openAuthorizeKeyOp, openTerminalWithTrustOp } from "./app-ops-extra";
import { handleTransferProgress, initCommanderIfNeeded, type CommanderHost } from "./commander-ops";
import { createInitialCommanderState, type TransferInfo, type TransferProtocolChoice } from "./commander-types";
import { parseDetachedParams, type DetachedWindowParams } from "./detached-pane";
import { initDndBridge } from "./dnd-bridge";
import { brandMark, el, isProductionTag, setTimezonePref, statusPill } from "./dom";
import { createNotice, renderNoticeBanner, runErrorGuidanceAction, type NoticeState } from "./error-guidance";
import { captureRenderSnapshot, restoreRenderSnapshot } from "./focus-restore";
import { loadStoredLocale, setLocale, t } from "./i18n";
import { initTransport, subscribeEvents } from "./ipc";
import { applyLayoutWidth, hydrateLayoutPrefs, loadStoredCommanderClassicTab, loadStoredThemePref, loadStoredTimezonePref, parseThemePref, saveStoredCommanderClassicTab } from "./layout-prefs";
import { installShortcutManager } from "./shortcuts";
import type { HostDiagnostics, RdpProfile, RdpSessionInfo, ServerDetailPayload, TunnelInfo, TunnelPreset } from "./types";
import { renderFilesView } from "./views/files";
import { openHelpModal } from "./views/help-panel";
import {
  appendLogLines,
  createInitialLiveLogState,
  markLogStreamClosed,
  renderLiveLogsPanel,
  syncMountedLiveLogsDom,
} from "./views/live-logs-panel";
import { renderNetworkView } from "./views/network";
import { createInitialProcessState } from "./views/processes-panel";
import { renderRdpWorkspaceCard } from "./views/rdp-panel";
import { TerminalController } from "./views/terminal";

export async function startDetachedApp(root: HTMLElement): Promise<void> {
  const params = parseDetachedParams();
  if (!params) {
    root.replaceChildren(el("div", { className: "empty-state" }, el("strong", null, "Invalid detached window parameters")));
    return;
  }

  let activeThemePref = loadStoredThemePref();
  const applyDetachedTheme = (pref: "dark" | "light" | "system") => {
    activeThemePref = pref;
    const resolvedTheme = pref === "system"
      ? window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"
      : pref;
    document.documentElement.setAttribute("data-theme", resolvedTheme);
  };
  applyDetachedTheme(activeThemePref);
  window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => {
    if (activeThemePref === "system") applyDetachedTheme("system");
  });
  window.addEventListener("storage", (ev) => {
    if (ev.key === "sshbay_theme") {
      const next = parseThemePref(ev.newValue);
      if (next) applyDetachedTheme(next);
    } else if (ev.key === "sshbay_layout_width" && (ev.newValue === "comfortable" || ev.newValue === "wide" || ev.newValue === "full")) {
      document.documentElement.setAttribute("data-layout-width", ev.newValue);
    }
  });
  hydrateLayoutPrefs();
  setTimezonePref(loadStoredTimezonePref());
  loadStoredLocale();

  const { authenticated } = initTransport();
  if (!authenticated) {
    root.replaceChildren(el("div", { className: "empty-state" }, el("strong", null, "Authentication required")));
    return;
  }

  let detail: ServerDetailPayload | null = null;
  let serverTags: Record<string, string> = {};
  let serverTransferProtocols: Record<string, string> = {};
  let commanderClassicTab = loadStoredCommanderClassicTab();
  let tunnels: TunnelInfo[] = [];
  let presets: TunnelPreset[] = [];
  let rdpProfiles: RdpProfile[] = [];
  let rdpSessions: RdpSessionInfo[] = [];
  let hostDiag: HostDiagnostics | null = null;
  let diagLoading = false;
  let notice: NoticeState | null = null;
  const commanderState = createInitialCommanderState();
  const procState = createInitialProcessState();
  let liveLogState = createInitialLiveLogState();

  const topbar = el("header", { className: "detached-topbar" });
  const noticeSlot = el("div", null);
  const bodySlot = el("div", null);

  const flash = (tone: "ok" | "err" | "warn", text: string, err?: unknown) => {
    notice = createNotice(tone, text, err);
    renderNotice();
  };

  const renderNotice = () => {
    noticeSlot.replaceChildren();
    if (!notice) return;
    noticeSlot.appendChild(
      renderNoticeBanner(notice, {
        onDismiss: () => { notice = null; renderNotice(); },
        onAction: (kind) => runErrorGuidanceAction(kind, {
          navigate: () => { void api.dockToolPane(params.label).catch(() => {}); },
          openHelp: (topic) => openHelpModal(topic),
          currentTarget: () => {
            const p = detail?.snapshot.profile;
            return p
              ? { displayName: p.displayName, alias: p.alias, direct: p.direct, serverProfile: p, runtimeMode: "desktop" }
              : null;
          },
        }),
      }),
    );
  };

  const termCtrl = new TerminalController({
    onOpen: async (cols, rows) => {
      const p = detail?.snapshot.profile;
      if (!p) return null;
      return openTerminalWithTrustOp(
        { runtimeMode: "desktop", fleet: detail ? [detail.snapshot] : [], detail },
        p,
        cols,
        rows,
        { flash, loadFleet: loadAll, attachTerminal: (info) => termCtrl.attach(info) },
      );
    },
    onWrite: (sid, data) => { void api.writeTerminal(sid, data).catch(() => {}); },
    onResize: (sid, c, r) => { void api.resizeTerminal(sid, c, r).catch(() => {}); },
    onClose: (sid) => { void api.closeTerminal(sid).finally(() => termCtrl.remove(sid)); },
    onSaveSnippet: async (title, cat, cmd) => { await api.saveSnippet(title, cat, cmd); termCtrl.updateSnippets(await api.listSnippets()); },
    onUpdateSnippet: async (id, title, cat, cmd) => { await api.updateSnippet(id, title, cat, cmd); termCtrl.updateSnippets(await api.listSnippets()); },
    onDeleteSnippet: async (id) => {
      try { await api.deleteSnippet(id); termCtrl.updateSnippets(await api.listSnippets()); }
      catch (err) { flash("err", errMsg(err), err); }
    },
    onReloadTemplates: async () => { await loadDetachedTerminalCatalog(termCtrl, detail?.snapshot ?? null); },
    onEnableShell: async () => {
      const p = detail?.snapshot.profile;
      if (!p) return;
      try {
        await api.setAccess(p, { ...p.access, interactiveShell: true });
        await loadAll();
      } catch (err) { flash("err", errMsg(err), err); }
    },
    onOpenAccess: () => { void api.dockToolPane(params.label).catch(() => {}); },
    isDesktop: () => true,
    onAuthorizeKey: (sess) =>
      openAuthorizeKeyOp(
        { runtimeMode: "desktop", fleet: detail ? [detail.snapshot] : [], detail },
        sess,
        { flash, loadFleet: loadAll, loadDetail: async () => { await loadAll(); } },
      ),
    onFlash: flash,
    canUpload: () => Boolean(detail && detail.snapshot.connection.state === "connected" && detail.snapshot.profile.access.interactiveShell),
    hasShellPermission: () => Boolean(detail?.snapshot.profile.access.interactiveShell),
    getDefaultRemoteDir: () => detail?.snapshot.profile.sshOptions?.defaultRemoteDir,
    getServerProtocol: (sid): TransferProtocolChoice | undefined => serverTransferProtocols[sid] as TransferProtocolChoice | undefined,
    onOpenInCommander: () => { void api.dockToolPane(params.label).catch(() => {}); },
  });

  const bodyWrap = el("main", { className: "detached-body", id: "main" }, noticeSlot, bodySlot, params.pane === "terminal" ? termCtrl.element() : null);
  root.replaceChildren(el("div", { className: "detached-shell" }, topbar, bodyWrap));

  initDndBridge();
  installShortcutManager({
    isTerminalActive: () => params.pane === "terminal" && !termCtrl.element().hidden,
    onToggleTerminalSearch: () => termCtrl.toggleSearch(),
  });

  const renderTopbar = () => {
    const snap = detail?.snapshot ?? null;
    const isProd = isProductionTag(serverTags[params.serverId]);
    topbar.classList.toggle("env-prod", isProd);
    const paneTitle = params.pane === "terminal" ? "Terminal" : params.pane === "files" ? "SSHBay Commander" : params.pane === "logs" ? "Live Logs" : "Network & Tunnels";
    topbar.replaceChildren(
      el(
        "div",
        { className: "topbar-left" },
        brandMark(22),
        el("h1", { className: "topbar-title" }, `${snap?.profile.displayName ?? "Server"} · ${paneTitle}`),
        snap ? el("span", { className: "topbar-chip" }, snap.connection.endpoint ?? snap.profile.alias) : null,
        isProd ? statusPill("warn", t("topbar.prodBadge")) : null,
      ),
      el(
        "div",
        { className: "topbar-actions" },
        el(
          "button",
          {
            type: "button",
            className: "btn primary sm",
            onClick: () => { void api.dockToolPane(params.label).catch(() => window.close()); },
          },
          t("pane.dockBack"),
        ),
      ),
    );
  };

  const renderBody = () => {
    renderTopbar();
    const snap = detail?.snapshot ?? null;
    if (params.pane === "terminal") {
      bodySlot.hidden = true;
      termCtrl.element().hidden = false;
      termCtrl.setServerTags(serverTags);
      termCtrl.updateHeader(snap, false, isProductionTag(serverTags[params.serverId]));
      return;
    }
    if (!snap) {
      bodySlot.replaceChildren(el("div", { className: "card" }, el("div", { className: "empty-state" }, el("strong", null, t("common.loading")))));
      return;
    }
    const connected = snap.connection.state === "connected";
    if (params.pane === "files") {
      const renderSnap = captureRenderSnapshot(bodySlot);
      bodySlot.replaceChildren(renderFilesView(makeDetachedCommanderHost(snap)));
      restoreRenderSnapshot(bodySlot, renderSnap);
      return;
    }
    if (params.pane === "network") {
      const rdpCard = renderRdpWorkspaceCard({
        profiles: rdpProfiles,
        sessions: rdpSessions,
        fleet: [snap],
        identities: [],
        serverTags,
        scopedServerId: snap.profile.id,
        cb: {
          onSaveProfile: async (input, id) => {
            await api.saveRdpProfile(input, id);
            rdpProfiles = await api.listRdpProfiles().catch(() => rdpProfiles);
            renderBody();
          },
          onDeleteProfile: async (id) => {
            await api.deleteRdpProfile(id);
            [rdpProfiles, rdpSessions] = await Promise.all([api.listRdpProfiles().catch(() => []), api.listRdpSessions().catch(() => [])]);
            renderBody();
          },
          onLaunch: async (pid) => {
            try {
              const s = await api.launchRdpSession(pid);
              [rdpSessions, tunnels] = await Promise.all([api.listRdpSessions().catch(() => []), api.listTunnels().catch(() => [])]);
              flash("ok", `Launched RDP "${s.profileName}".`);
              renderBody();
            } catch (err) { flash("err", errMsg(err), err); }
          },
          onFocus: async (sid) => { try { await api.focusRdpSession(sid); } catch (err) { flash("err", errMsg(err), err); } },
          onDisconnect: async (sid) => {
            try {
              await api.disconnectRdpSession(sid);
              [rdpSessions, tunnels] = await Promise.all([api.listRdpSessions().catch(() => []), api.listTunnels().catch(() => [])]);
              renderBody();
            } catch (err) { flash("err", errMsg(err), err); }
          },
        },
      });
      bodySlot.replaceChildren(
        renderNetworkView(
          connected,
          snap.profile.access.interactiveShell,
          hostDiag,
          diagLoading,
          tunnels.filter((x) => x.serverId === snap.profile.id),
          presets.filter((x) => x.serverId === snap.profile.id),
          procState,
          {
            onRefreshDiag: () => { void loadDiag(); },
            onSavePreset: async (lp, rh, rp, label, mode) => {
              try { await api.saveTunnelPreset(snap.profile.id, lp, rh, rp, label, mode); presets = await api.listTunnelPresets(); renderBody(); }
              catch (err) { flash("err", errMsg(err), err); throw err; }
            },
            onDeletePreset: async (id) => {
              try { await api.deleteTunnelPreset(id); presets = await api.listTunnelPresets(); renderBody(); }
              catch (err) { flash("err", errMsg(err), err); throw err; }
            },
            onStartTunnel: async (lp, rh, rp, label, mode) => {
              try { await api.startTunnel(snap.profile.id, lp, rh, rp, label, mode); tunnels = await api.listTunnels(); renderBody(); }
              catch (err) { flash("err", errMsg(err), err); throw err; }
            },
            onStopTunnel: async (id) => {
              try { await api.stopTunnel(id); tunnels = await api.listTunnels(); renderBody(); }
              catch (err) { flash("err", errMsg(err), err); }
            },
          },
          {
            isProd: isProductionTag(serverTags[snap.profile.id]),
            onFilterChange: (v) => { procState.filter = v; },
            onSortChange: (s) => { procState.sort = s; },
            onInspect: (pid) => { void api.inspectProcess(snap.profile.id, pid).then((d) => { procState.detail = d; procState.inspectingPid = pid; renderBody(); }).catch((e) => flash("err", errMsg(e), e)); },
            onCloseInspect: () => { procState.detail = null; procState.inspectingPid = null; renderBody(); },
            onSignal: async (pid, action, nice) => {
              try { await api.signalProcess(snap.profile.id, pid, action, nice, snap.profile.generation); await loadDiag(); }
              catch (err) { flash("err", errMsg(err), err); throw err; }
            },
            onConfirmKillPid: (pid) => { procState.confirmKillPid = pid; renderBody(); },
          },
          null,
          null,
          rdpCard,
        ),
      );
      return;
    }
    const panel = renderLiveLogsPanel(liveLogState, {
      onStop: (sid) => { void api.stopLogStream(sid).catch(() => {}); liveLogState.closedReason = "stopped"; renderBody(); },
      onTogglePause: () => { liveLogState.paused = !liveLogState.paused; if (!liveLogState.paused) liveLogState.pausedDropped = 0; renderBody(); },
      onToggleAutoScroll: (next) => { liveLogState.autoScroll = next; renderBody(); },
      onFilterChange: (q) => { liveLogState.filter = q; },
      onClear: () => { liveLogState.lines = []; liveLogState.pausedDropped = 0; renderBody(); },
      onDismiss: () => { liveLogState = createInitialLiveLogState(); renderBody(); },
    });
    bodySlot.replaceChildren(panel ?? renderDetachedLogsFallback(params, snap.profile.displayName));
  };

  const makeDetachedCommanderHost = (snap: ServerDetailPayload["snapshot"]): CommanderHost => {
    const isPosix = snap.connection.diagnostic !== "unsupportedPlatform";
    return {
      serverId: snap.profile.id,
      connected: snap.connection.state === "connected",
      interactiveShell: snap.profile.access.interactiveShell,
      isProd: isProductionTag(serverTags[snap.profile.id]),
      defaultRemoteDir: isPosix ? snap.profile.sshOptions?.defaultRemoteDir : undefined,
      fleet: [snap],
      serverTags,
      serverProtocols: serverTransferProtocols,
      classicTabMode: commanderClassicTab,
      onToggleClassicTabMode: (next) => {
        commanderClassicTab = next;
        saveStoredCommanderClassicTab(next);
        void api.setUiPrefs({ commanderClassicTab: next }).catch(() => {});
        renderBody();
      },
      onSaveSnippet: async (title, cat, cmd) => { await api.saveSnippet(title, cat, cmd); },
      state: commanderState,
      render: renderBody,
      flash,
      quickDownload: async (rp, sid) => {
        try {
          const res = await api.downloadRemoteFile(sid ?? snap.profile.id, rp);
          flash("ok", `Downloaded ${res.savedPath} (SHA-256 ${res.sha256.slice(0, 12)}).`);
        } catch (err) { flash("err", errMsg(err), err); }
      },
    };
  };

  const loadDiag = async () => {
    diagLoading = true;
    renderBody();
    try { hostDiag = await api.getHostDiagnostics(params.serverId); }
    catch (err) { flash("err", errMsg(err), err); }
    finally { diagLoading = false; renderBody(); }
  };

  const hydrateDetachedTerminals = async () => {
    const existing = await api.listTerminals().catch(() => []);
    for (const info of existing.filter((s) => s.serverId === params.serverId)) {
      if (termCtrl.hasSession(info.sessionId)) continue;
      termCtrl.beginReplay(info.sessionId);
      termCtrl.attach(info);
      const rep = await api.getTerminalReplay(info.sessionId).catch(() => null);
      termCtrl.applyReplay(info.sessionId, rep?.data ?? "", rep?.seq ?? 0);
    }
    termCtrl.onShow();
  };

  const loadAll = async () => {
    const [d, tags, ui, protos] = await Promise.allSettled([
      api.getServerDetail(params.serverId),
      api.listTags(),
      api.getUiPrefs(),
      api.getServerTransferProtocols(),
    ]);
    if (d.status === "fulfilled") detail = d.value;
    if (tags.status === "fulfilled") serverTags = tags.value;
    if (protos.status === "fulfilled") serverTransferProtocols = protos.value;
    if (ui.status === "fulfilled") {
      setTimezonePref(ui.value.timezone);
      if (ui.value.locale) setLocale(ui.value.locale);
      const hydrated = ui.value.themeExplicit === false ? null : parseThemePref(ui.value.theme);
      if (hydrated) applyDetachedTheme(hydrated);
      if (typeof ui.value.commanderClassicTab === "boolean") {
        commanderClassicTab = ui.value.commanderClassicTab;
        saveStoredCommanderClassicTab(commanderClassicTab);
      }
      if (ui.value.layoutWidth === "comfortable" || ui.value.layoutWidth === "wide" || ui.value.layoutWidth === "full") {
        applyLayoutWidth(ui.value.layoutWidth);
      }
    }
    if (params.pane === "terminal") {
      await loadDetachedTerminalCatalog(termCtrl, detail?.snapshot ?? null);
      await hydrateDetachedTerminals();
    } else if (params.pane === "files" && detail) {
      await initCommanderIfNeeded(makeDetachedCommanderHost(detail.snapshot));
    } else if (params.pane === "network") {
      [tunnels, presets, rdpProfiles, rdpSessions] = await Promise.all([
        api.listTunnels().catch(() => []),
        api.listTunnelPresets().catch(() => []),
        api.listRdpProfiles().then((r) => (Array.isArray(r) ? r : [])).catch(() => []),
        api.listRdpSessions().then((r) => (Array.isArray(r) ? r : [])).catch(() => []),
      ]);
      if (detail?.snapshot.connection.state === "connected") void loadDiag();
    } else if (params.pane === "logs" && params.targetId) {
      const existing = await api.listLogStreams().catch(() => []);
      const match = existing.find((s) => s.serverId === params.serverId && s.targetId === params.targetId);
      if (match) {
        liveLogState.active = match;
      } else {
        try {
          liveLogState.active = await api.startLogStream(
            params.serverId,
            params.targetKind === "container" ? "container" : "systemd",
            params.targetId,
            params.runtime,
            80,
          );
        } catch (err) { flash("err", errMsg(err), err); }
      }
    }
    renderBody();
  };

  subscribeEvents((event, payload) => {
    if (event === "terminal-output" && payload && typeof payload === "object") {
      const p = payload as { sessionId?: string; data?: string; seq?: number };
      if (p.sessionId && p.data) termCtrl.writeBase64(p.sessionId, p.data, p.seq);
    } else if (event === "terminal-closed" && payload && typeof payload === "object") {
      const p = payload as { sessionId?: string; exitCode?: number | null; cleanExit?: boolean; userClosed?: boolean };
      if (p.sessionId) termCtrl.handleSessionClosed(p.sessionId, p);
    } else if (event === "log-stream-data" && payload && typeof payload === "object") {
      const p = payload as { streamId?: string; lines?: string[] };
      if (p.streamId && Array.isArray(p.lines) && appendLogLines(liveLogState, p.streamId, p.lines)) {
        if (!syncMountedLiveLogsDom(document, liveLogState)) renderBody();
      }
    } else if (event === "log-stream-closed" && payload && typeof payload === "object") {
      const p = payload as { streamId?: string; reason?: string };
      if (p.streamId && markLogStreamClosed(liveLogState, p.streamId, p.reason ?? "ended")) renderBody();
    } else if (event === "transfer-progress" && payload && typeof payload === "object") {
      handleTransferProgress(commanderState, payload as TransferInfo);
      if (params.pane === "files") renderBody();
    } else if (event === "tunnels-changed" && params.pane === "network") {
      void api.listTunnels().then((list) => { tunnels = list; renderBody(); }).catch(() => {});
    } else if ((event === "rdp-sessions-changed" || event === "rdp-profiles-changed") && params.pane === "network") {
      void Promise.all([
        api.listRdpProfiles().then((r) => (Array.isArray(r) ? r : rdpProfiles)).catch(() => rdpProfiles),
        api.listRdpSessions().then((r) => (Array.isArray(r) ? r : rdpSessions)).catch(() => rdpSessions),
      ]).then(([profs, sess]) => {
        rdpProfiles = profs;
        rdpSessions = sess;
        renderBody();
      });
    } else if (event === "snippets-changed" && params.pane === "terminal") {
      void loadDetachedTerminalCatalog(termCtrl, detail?.snapshot ?? null);
    } else if (event === "power-locked") {
      termCtrl.closeAllLocal();
      if (liveLogState.active) liveLogState.closedReason = "power-locked";
      flash("warn", "Active SSH sessions were closed because Windows locked or suspended.");
      void loadAll();
    } else if (event === "snapshot-changed" || event === "fleet-changed") {
      const payloadServerId =
        payload && typeof payload === "object" && typeof (payload as { serverId?: unknown }).serverId === "string"
          ? (payload as { serverId: string }).serverId
          : null;
      if (event === "snapshot-changed" && payloadServerId && payloadServerId !== params.serverId) return;
      void Promise.allSettled([api.getServerDetail(params.serverId), api.listTags()]).then(([d, tg]) => {
        if (d.status === "fulfilled") detail = d.value;
        if (tg.status === "fulfilled") serverTags = tg.value;
        if (event === "fleet-changed" && params.pane === "terminal") {
          void loadDetachedTerminalCatalog(termCtrl, detail?.snapshot ?? null);
        }
        const active = document.activeElement;
        const editingForm =
          (params.pane === "files" || params.pane === "network") &&
          ((active instanceof HTMLElement &&
            bodySlot.contains(active) &&
            (active.tagName === "INPUT" || active.tagName === "SELECT" || active.tagName === "TEXTAREA")) ||
            document.querySelector("dialog[open]") !== null);
        if (editingForm) renderTopbar();
        else renderBody();
      });
    }
  });

  await loadAll();
}

function renderDetachedLogsFallback(params: DetachedWindowParams, serverName: string): HTMLElement {
  return el(
    "div",
    { className: "main-inner" },
    el(
      "section",
      { className: "card" },
      el("h2", null, `Live logs · ${params.targetId ?? serverName}`),
      el("p", { className: "muted" }, "Select a systemd service or container log stream to follow live output in this detached window."),
    ),
  );
}
