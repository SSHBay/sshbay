import "./styles.css";
import "./styles-wave2.css";
import { api, errMsg } from "./app-actions";
import { handleBackendEvent, openPaletteFromBridge, type EventBridge } from "./app-events";
import * as appOps from "./app-ops";
import * as appOpsExtra from "./app-ops-extra";
import { checkUpdateOp } from "./app-tools";
import { renderSidebar, renderTopbar, type ThemePref, type ViewId } from "./chrome";
import { initCommanderIfNeeded, loadTab } from "./commander-ops";
import { startDetachedApp } from "./detached-app";
import {
  detachPaneOp,
  dockDetachedPaneOp,
  findDetachedPane,
  focusDetachedPaneOp,
  isDetachedWindowUrl,
  loadDetachedPanesOp,
  renderDetachedPlaceholder,
} from "./detached-pane";
import { el, isProductionTag, setTimezonePref } from "./dom";
import { createNotice, renderNoticeBanner, runErrorGuidanceAction, type NoticeState } from "./error-guidance";
import { loadStoredLocale, setLocale } from "./i18n";
import { initTransport, subscribeEvents } from "./ipc";
import type { CommandSnippet, LiveServerSnapshot, ServerProfile } from "./types";
import { createInitialContext, loadMetricHistory, loadProExtras, loadTunnelPresets, renderActiveView, resetServerContext, type RouterContext } from "./view-router";
import { openHelpModal } from "./views/help-panel";
import { TerminalController } from "./views/terminal";

class App {
  private readonly ctx: RouterContext = createInitialContext(
    ((localStorage.getItem("sshbay_theme") || localStorage.getItem("hostward_theme") || localStorage.getItem("vps_theme")) as ThemePref) || "dark",
    localStorage.getItem("sshbay_tz") === "utc" ? "utc" : "local",
    loadStoredLocale(),
  );

  private snippets: CommandSnippet[] = [];
  private notice: NoticeState | null = null;
  private paused = false;
  private serverNavOpen = true;
  private runtimeMode: "desktop" | "browser" = "desktop";

  private readonly root: HTMLElement;
  private readonly sidebar = el("aside", { className: "sidebar" });
  private readonly topbar = el("header", { className: "topbar" });
  private readonly noticeSlot = el("div", null);
  private readonly contentSlot = el("div", null);
  private readonly terminalCtrl: TerminalController;

  constructor(root: HTMLElement) {
    this.root = root;
    this.terminalCtrl = new TerminalController({
      onOpen: async (cols, rows) => {
        const snap = this.currentSnapshot();
        if (!snap) return null;
        this.ctx.busy = true;
        this.renderHeaderAndChrome();
        try { return await api.openTerminal(snap.profile, cols, rows); }
        catch (err) { this.flash("err", errMsg(err), err); return null; }
        finally { this.ctx.busy = false; this.renderHeaderAndChrome(); }
      },
      onWrite: (sid, data) => { void api.writeTerminal(sid, data).catch(() => {}); },
      onResize: (sid, c, r) => { void api.resizeTerminal(sid, c, r).catch(() => {}); },
      onClose: (sid) => { void api.closeTerminal(sid).finally(() => this.terminalCtrl.remove(sid)); },
      onSaveSnippet: async (title, cat, cmd) => { await api.saveSnippet(title, cat, cmd); await this.reloadSnippets(); },
      onDeleteSnippet: async (id) => {
        try { await api.deleteSnippet(id); await this.reloadSnippets(); }
        catch (err) { this.flash("err", errMsg(err), err); }
      },
      onEnableShell: () => appOps.enableInteractiveShellOp(this.opsHost()),
      onOpenAccess: () => this.navigate("access"),
      onDetach: () => { if (this.ctx.serverId) void detachPaneOp(this.detachHost(), "terminal", this.ctx.serverId); },
    });
  }

  private async reloadSnippets(): Promise<void> {
    this.snippets = await api.listSnippets();
    this.terminalCtrl.updateSnippets(this.snippets);
  }

  async start(): Promise<void> {
    this.applyTheme();
    setTimezonePref(this.ctx.timezone);
    const { mode, authenticated } = initTransport();
    this.runtimeMode = mode;
    if (!authenticated) {
      this.root.replaceChildren(
        el("div", { className: "empty-state", style: "margin-top:18vh;" },
          el("strong", null, "Authentication token required"),
          el("p", null, "Open the secret link from SSHBay Desktop → Settings → Web access."),
        ),
      );
      return;
    }

    const mainScroll = el("main", { id: "main", className: "main-scroll", tabIndex: -1 }, this.noticeSlot, this.contentSlot, this.terminalCtrl.element());
    this.terminalCtrl.element().hidden = true;
    this.root.replaceChildren(
      el("a", { href: "#main", className: "skip-link" }, "Skip to content"),
      el("div", { className: "shell" }, this.sidebar, el("div", { className: "workspace" }, this.topbar, mainScroll)),
    );

    subscribeEvents((event, payload) => this.onEvent(event, payload));
    window.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") { ev.preventDefault(); this.openPalette(); }
      if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && ev.key.toLowerCase() === "f" && this.ctx.view === "terminal") {
        ev.preventDefault();
        this.terminalCtrl.toggleSearch();
      }
    });

    window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => {
      if (this.ctx.theme === "system") {
        this.applyTheme();
        this.renderHeaderAndChrome();
      }
    });

    await Promise.all([this.loadFleet(), this.loadSettings(), this.loadWorkspacePrefs(), this.hydrateTerminals(), loadDetachedPanesOp(this.ctx), loadProExtras(this.ctx, () => this.renderBody())]);
    this.render();
    if (this.ctx.updateSettings?.autoCheckUpdates) {
      void checkUpdateOp({ ctx: this.ctx, flash: (t, m, e) => this.flash(t, m, e), render: () => this.render(), renderBody: () => this.renderBody(), loadFleet: () => this.loadFleet(), loadSettings: () => this.loadSettings() }, true);
    }
  }

  private detachHost() {
    return { ctx: this.ctx, flash: (t: "ok" | "err" | "warn", m: string, e?: unknown) => this.flash(t, m, e), renderBody: () => this.renderBody(), hydrateTerminals: () => this.hydrateTerminals() };
  }

  private async hydrateTerminals(): Promise<void> {
    try {
      const existing = await api.listTerminals();
      for (const info of existing) {
        const had = this.terminalCtrl.hasSession(info.sessionId);
        this.terminalCtrl.attach(info);
        if (!had) {
          const rep = await api.getTerminalReplay(info.sessionId).catch(() => null);
          if (rep?.data) this.terminalCtrl.writeBase64(info.sessionId, rep.data);
        }
      }
    } catch { /* ignore */ }
  }

  private onEvent(event: string, payload: unknown): void {
    handleBackendEvent(this.eventBridge(), event, payload);
  }

  private eventBridge(): EventBridge {
    return {
      ctx: this.ctx,
      terminalCtrl: this.terminalCtrl,
      isPaused: () => this.paused,
      flash: (t, m, e) => this.flash(t, m, e),
      renderBody: (fromBg) => this.renderBody(fromBg),
      navigate: (v, id) => this.navigate(v, id),
      openAddModal: () => { void appOps.openAddServerModal(this.opsHost()); },
      setTheme: (t) => this.setTheme(t),
      loadFleet: (fromBg) => this.loadFleet(fromBg),
      loadDetail: (id, fromBg) => this.loadDetail(id, fromBg),
      loadTunnels: () => this.loadTunnels(),
      loadSettings: () => this.loadSettings(),
      hydrateTerminals: () => this.hydrateTerminals(),
    };
  }

  private openPalette(): void {
    openPaletteFromBridge(this.eventBridge(), this.resolvedTheme());
  }

  private async loadFleet(fromBackground = false): Promise<void> {
    try {
      const [fleet, discovered, tags] = await Promise.all([
        api.listFleet(),
        api.discoverSshHosts().catch(() => this.ctx.discoveredHosts),
        api.listTags().catch(() => this.ctx.serverTags),
      ]);
      this.ctx.fleet = fleet;
      this.ctx.discoveredHosts = discovered;
      this.ctx.serverTags = tags;
      this.terminalCtrl.setServerTags(tags);
      if (this.ctx.serverId && !this.ctx.fleet.some((s) => s.profile.id === this.ctx.serverId)) {
        this.ctx.serverId = null;
        this.ctx.detail = null;
        if (this.ctx.view !== "settings" && this.ctx.view !== "pro") this.ctx.view = "fleet";
      }
      if (!this.ctx.serverId && this.ctx.fleet.length > 0) {
        this.ctx.serverId = this.ctx.fleet[0]!.profile.id;
      }
      this.render(fromBackground);
    } catch (err) { this.flash("err", errMsg(err), err); }
  }

  private async loadDetail(id: string, fromBackground = false): Promise<void> {
    try {
      const hadWorkloads = Boolean(this.ctx.detail?.snapshot.workloads);
      const next = await api.getServerDetail(id);
      if (this.ctx.serverId !== id) return;
      this.ctx.detail = next;
      if (this.ctx.view === "overview") void loadMetricHistory(this.ctx, id, this.ctx.metricRange, () => this.renderBody());
      this.render(fromBackground);
      if (!hadWorkloads && next.snapshot.workloads && this.ctx.view === "access") {
        void this.loadAccessExtras(id, false);
      }
    } catch (err) { this.flash("err", errMsg(err), err); }
  }

  private async loadWorkspacePrefs(): Promise<void> {
    const [snips, thresh, tags, tuns] = await Promise.allSettled([
      api.listSnippets(),
      api.getThresholds(),
      api.listTags(),
      api.listTunnels(),
    ]);
    if (snips.status === "fulfilled") {
      this.snippets = snips.value;
      this.terminalCtrl.updateSnippets(this.snippets);
    }
    if (thresh.status === "fulfilled") this.ctx.thresholds = thresh.value;
    if (tags.status === "fulfilled") this.ctx.serverTags = tags.value;
    if (tuns.status === "fulfilled") this.ctx.tunnels = tuns.value;
  }

  private async loadTunnels(): Promise<void> {
    try {
      this.ctx.tunnels = await api.listTunnels();
      this.renderHeaderAndChrome();
      if (this.ctx.view === "network") this.renderBody();
    } catch { /* ignore */ }
  }

  private async withLoading(flag: "diagLoading" | "filesLoading", job: () => Promise<void>): Promise<void> {
    this.ctx[flag] = true;
    this.renderBody();
    try { await job(); } catch (err) { this.flash("err", errMsg(err), err); }
    finally { this.ctx[flag] = false; this.renderBody(); }
  }

  private loadDiagnostics(id: string): Promise<void> {
    return this.withLoading("diagLoading", async () => {
      const diag = await api.getHostDiagnostics(id);
      if (this.ctx.serverId === id) this.ctx.hostDiag = diag;
    });
  }

  private commanderHost(id: string) {
    const snap = this.currentSnapshot();
    return {
      serverId: id, connected: snap?.connection.state === "connected",
      interactiveShell: Boolean(snap?.profile.access.interactiveShell), isProd: isProductionTag(this.ctx.serverTags[id]),
      state: this.ctx.commanderState, render: () => this.renderBody(),
      flash: (t: "ok" | "err" | "warn", m: string, e?: unknown) => this.flash(t, m, e),
      quickDownload: (rp: string) => this.downloadRemoteFile(id, rp),
    };
  }
  private openRemoteDir(id: string, path: string): Promise<void> { return loadTab(this.commanderHost(id), "right", path); }
  private initCommander(id: string): Promise<void> { return initCommanderIfNeeded(this.commanderHost(id)); }

  private downloadRemoteFile(id: string, path: string): Promise<void> {
    return this.withLoading("filesLoading", async () => {
      const res = await api.downloadRemoteFile(id, path);
      this.flash("ok", `Downloaded ${res.savedPath} (SHA-256 ${res.sha256.slice(0, 12)}…)`);
    });
  }

  private loadAccessExtras(id: string, refreshHelper = false): Promise<void> {
    return appOps.loadAccessExtrasOp(this.opsHost(), id, refreshHelper);
  }

  private async loadSettings(): Promise<void> {
    const [web, ret, ed, ui, upd] = await Promise.allSettled([
      api.getWebAccess(), api.getRetention(), api.getEditionInfo(), api.getUiPrefs(), api.getUpdateSettings(),
    ]);
    if (web.status === "fulfilled") this.ctx.webAccess = web.value;
    if (ret.status === "fulfilled") this.ctx.retention = ret.value;
    if (ed.status === "fulfilled") this.ctx.edition = ed.value;
    if (ui.status === "fulfilled") { this.ctx.timezone = ui.value.timezone; setTimezonePref(ui.value.timezone); if (ui.value.locale) this.ctx.locale = setLocale(ui.value.locale); }
    if (upd.status === "fulfilled") this.ctx.updateSettings = upd.value;
  }

  private async openProUrl(): Promise<void> {
    try {
      await api.openExternalLink("pro");
    } catch (err) {
      this.flash("err", errMsg(err), err);
    }
  }

  private navigate(view: ViewId, serverId?: string): void {
    if (serverId !== undefined && serverId !== this.ctx.serverId) resetServerContext(this.ctx, serverId);
    this.ctx.view = view;
    this.notice = null;
    this.render();
    if (this.ctx.serverId && view !== "fleet" && view !== "settings" && view !== "pro") {
      const id = this.ctx.serverId;
      void this.loadDetail(id).then(() => {
        if (this.ctx.serverId !== id) return;
        const connected = this.currentSnapshot()?.connection.state === "connected";
        if (this.ctx.view === "workloads" && connected && !this.ctx.containerState.inventory) void appOpsExtra.loadContainersOp(this.extraHost(), id);
        if (this.ctx.view === "access") void this.loadAccessExtras(id, false);
        if (this.ctx.view === "network") {
          void this.loadTunnels();
          void loadTunnelPresets(this.ctx, () => this.renderBody());
          if (connected && !this.ctx.hostDiag) void this.loadDiagnostics(id);
        }
        if (this.ctx.view === "files") void this.initCommander(id);
      });
    }
    if (view === "settings") void Promise.all([this.loadSettings(), this.loadWorkspacePrefs(), loadProExtras(this.ctx, () => this.renderBody())]).then(() => this.renderBody());
    if (view === "terminal") this.terminalCtrl.onShow();
  }

  private currentSnapshot(): LiveServerSnapshot | null {
    if (!this.ctx.serverId) return null;
    return this.ctx.detail?.snapshot ?? this.ctx.fleet.find((s) => s.profile.id === this.ctx.serverId) ?? null;
  }

  private flash(tone: "ok" | "err" | "warn", text: string, err?: unknown): void {
    this.notice = createNotice(tone, text, err);
    this.renderNotice();
  }

  private resolvedTheme(): "dark" | "light" {
    return this.ctx.theme === "system"
      ? window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"
      : this.ctx.theme;
  }

  private setTheme(theme: ThemePref): void {
    this.ctx.theme = theme;
    this.applyTheme();
    this.render();
  }

  private applyTheme(): void {
    document.documentElement.setAttribute("data-theme", this.resolvedTheme());
    try { localStorage.setItem("sshbay_theme", this.ctx.theme); } catch { /* ignore */ }
  }

  private render(fromBackground = false): void {
    this.renderHeaderAndChrome();
    this.renderNotice();
    this.renderBody(fromBackground);
  }

  private renderNotice(): void {
    this.noticeSlot.replaceChildren();
    if (!this.notice) return;
    this.noticeSlot.appendChild(
      renderNoticeBanner(this.notice, {
        onDismiss: () => { this.notice = null; this.renderNotice(); },
        onAction: (kind) => runErrorGuidanceAction(kind, {
          navigate: (v) => this.navigate(v),
          openHelp: (topic) => openHelpModal(topic),
          currentTarget: () => {
            const p = this.currentSnapshot()?.profile;
            return p ? { displayName: p.displayName, alias: p.alias, direct: p.direct } : null;
          },
        }),
      }),
    );
  }

  private renderHeaderAndChrome(): void {
    const snap = this.currentSnapshot();
    const activeTunnelCount = this.ctx.serverId ? this.ctx.tunnels.filter((t) => t.serverId === this.ctx.serverId).length : 0;
    const chromeState = {
      view: this.ctx.view,
      serverId: this.ctx.serverId,
      fleet: this.ctx.fleet,
      snap,
      serverTags: this.ctx.serverTags,
      activeTunnelCount,
      hasPlan: this.ctx.serverId ? this.ctx.plans.has(this.ctx.serverId) : false,
      webAccess: this.ctx.webAccess,
      runtimeMode: this.runtimeMode,
      theme: this.ctx.theme,
      resolvedTheme: this.resolvedTheme(),
      serverNavOpen: this.serverNavOpen,
      paused: this.paused,
      busy: this.ctx.busy,
    };
    const ops = this.opsHost();
    const chromeCb = {
      onNavigate: (v: ViewId, id?: string) => this.navigate(v, id),
      onSelectServer: (id: string) => {
        this.serverNavOpen = true;
        const targetView: ViewId = this.ctx.view === "fleet" || this.ctx.view === "settings" || this.ctx.view === "pro" ? "overview" : this.ctx.view;
        this.navigate(targetView, id);
      },
      onToggleServerNav: () => {
        this.serverNavOpen = !this.serverNavOpen;
        this.renderHeaderAndChrome();
      },
      onAddServer: () => { void appOps.openAddServerModal(ops); },
      onOpenPalette: () => this.openPalette(),
      onOpenHelp: () => openHelpModal((this.ctx.view === "network" || this.ctx.view === "workloads" || this.ctx.view === "terminal" || this.ctx.view === "files" || this.ctx.view === "access" || this.ctx.view === "settings") ? this.ctx.view : "fleet"),
      onToggleTheme: () => this.setTheme(this.resolvedTheme() === "light" ? "dark" : "light"),
      onTogglePause: () => { this.paused = !this.paused; this.renderHeaderAndChrome(); },
      onRefresh: (id: string) => {
        void api.refreshServer(id)
          .then(() => this.flash("ok", "Refresh queued."))
          .catch((err) => this.flash("err", errMsg(err), err));
      },
      onConnect: (p: ServerProfile) => { void appOps.connectServerOp(ops, p); },
      onDisconnect: (p: ServerProfile) => { void appOps.disconnectServerOp(ops, p); },
    };
    renderSidebar(this.sidebar, chromeState, chromeCb);
    renderTopbar(this.topbar, chromeState, chromeCb);
    this.terminalCtrl.setServerTags(this.ctx.serverTags);
    this.terminalCtrl.updateHeader(snap, this.ctx.busy, isProductionTag(snap ? this.ctx.serverTags[snap.profile.id] : ""));
  }

  private opsHost(): appOps.OpsHost {
    return {
      ctx: this.ctx,
      currentSnapshot: () => this.currentSnapshot(),
      render: (fromBg) => this.render(fromBg),
      renderBody: (fromBg) => this.renderBody(fromBg),
      renderHeaderAndChrome: () => this.renderHeaderAndChrome(),
      navigate: (v, id) => this.navigate(v, id),
      flash: (tone, text, err) => this.flash(tone, text, err),
      loadFleet: (fromBg) => this.loadFleet(fromBg),
      loadDetail: (id, fromBg) => this.loadDetail(id, fromBg),
      loadTunnels: () => this.loadTunnels(),
      loadAccessExtras: (id, refresh) => this.loadAccessExtras(id, refresh),
      loadDiagnostics: (id) => this.loadDiagnostics(id),
      openRemoteDir: (id, path) => this.openRemoteDir(id, path),
      resetBroadcast: () => this.terminalCtrl.resetBroadcast(),
    };
  }

  private extraHost(): appOpsExtra.ExtraOpsHost {
    return { ctx: this.ctx, flash: (t, m, e) => this.flash(t, m, e), renderBody: () => this.renderBody(), navigate: (v, id) => this.navigate(v, id), loadDiagnostics: (id) => this.loadDiagnostics(id), attachTerminal: (info) => this.terminalCtrl.attach(info) };
  }

  private renderBody(fromBackground = false): void {
    const isTerminal = this.ctx.view === "terminal";
    const detachedTerm = isTerminal ? findDetachedPane(this.ctx.detachedPanes, "terminal", this.ctx.serverId) : undefined;
    this.terminalCtrl.element().hidden = !isTerminal || Boolean(detachedTerm);
    this.contentSlot.hidden = isTerminal && !detachedTerm;
    if (isTerminal) {
      if (detachedTerm) {
        const dh = this.detachHost();
        this.contentSlot.replaceChildren(
          renderDetachedPlaceholder(detachedTerm, () => { void focusDetachedPaneOp(dh, detachedTerm.label); }, () => { void dockDetachedPaneOp(dh, detachedTerm.label); }),
        );
      }
      return;
    }
    if (fromBackground) {
      if (this.ctx.view === "settings" || this.ctx.view === "pro" || this.ctx.view === "files" || this.ctx.view === "network") return;
      if (this.ctx.view === "workloads" && this.ctx.workloadsState.subtab === "containers") return;
      if (this.ctx.view === "access" && this.ctx.accessDraft) return;
      const active = document.activeElement;
      const editingForm = active instanceof HTMLElement && this.contentSlot.contains(active)
        && (active.tagName === "INPUT" || active.tagName === "SELECT" || active.tagName === "TEXTAREA");
      const hasDirtyField = this.contentSlot.querySelector('[data-dirty="true"]') !== null;
      const hasOpenDialog = document.querySelector("dialog[open]") !== null;
      if (editingForm || hasDirtyField || hasOpenDialog) return;
    }

    const ops = this.opsHost();
    this.contentSlot.replaceChildren(
      renderActiveView(this.ctx, {
        render: () => this.render(),
        renderBody: () => this.renderBody(),
        navigate: (v, id) => this.navigate(v, id),
        flash: (tone, text, err) => this.flash(tone, text, err),
        setTheme: (t) => this.setTheme(t),
        openProUrl: () => this.openProUrl(),
        openAddModal: (tab) => { void appOps.openAddServerModal(ops, tab); },
        quickImportHost: (draft) => appOps.quickImportHostOp(ops, draft),
        importAllDiscovered: (hosts) => appOps.importAllDiscoveredOp(ops, hosts),
        connect: (p) => { void appOps.connectServerOp(ops, p); },
        disconnect: (p) => { void appOps.disconnectServerOp(ops, p); },
        loadFleet: () => this.loadFleet(),
        loadDetail: (id) => this.loadDetail(id),
        loadSettings: () => this.loadSettings(),
        loadTunnels: () => this.loadTunnels(),
        loadDiagnostics: (id) => this.loadDiagnostics(id),
        openRemoteDir: (id, path) => this.openRemoteDir(id, path),
        downloadRemoteFile: (id, path) => this.downloadRemoteFile(id, path),
        loadAccessExtras: (id, refresh) => this.loadAccessExtras(id, refresh),
        loadLogs: (sid, item) => appOps.loadWorkloadLogsOp(ops, sid, item),
        previewAction: (p, kind, targets) => appOps.previewActionOp(ops, p, kind, targets),
        cancelPlan: (plan) => appOps.cancelPlanOp(ops, plan),
        approvePlan: (plan) => appOps.approvePlanOp(ops, plan),
        installHelper: (p) => appOps.installHelperOp(ops, p),
        attachTerminal: (info) => this.terminalCtrl.attach(info),
        detachPane: (pane, sid, extra) => detachPaneOp(this.detachHost(), pane, sid, extra),
        focusDetachedPane: (lbl) => focusDetachedPaneOp(this.detachHost(), lbl),
        dockDetachedPane: (lbl) => dockDetachedPaneOp(this.detachHost(), lbl),
        onServerDeleted: () => { this.ctx.serverId = null; this.ctx.detail = null; this.ctx.view = "fleet"; },
      }),
    );
  }
}

const mount = document.getElementById("app");
if (mount) void (isDetachedWindowUrl() ? startDetachedApp(mount) : new App(mount).start());
