import "./styles.css";
import "./styles-wave2.css";
import "./styles-layout.css";
import { api, errMsg } from "./app-actions";
import { buildTerminalTransferHooks, loadAppSettings, loadAppWorkspacePrefs, renderAppChrome, renderAppTransferDock, shouldSkipBackgroundRender } from "./app-chrome-host";
import { handleBackendEvent, openPaletteFromBridge, type EventBridge } from "./app-events";
import { hydrateAppTerminals, loadFleetData, loadServerDetail, type LoaderHost } from "./app-loaders";
import * as appOps from "./app-ops";
import * as appOpsExtra from "./app-ops-extra";
import { checkUpdateOp, exportSnippetsCatalogOp, importSnippetsCatalogOp } from "./app-tools";
import type { ThemePref, ViewId } from "./chrome";
import { initCommanderIfNeeded, loadTab } from "./commander-ops";
import { detachPaneOp, dockDetachedPaneOp, findDetachedPane, focusDetachedPaneOp, loadDetachedPanesOp, renderDetachedPlaceholder } from "./detached-pane";
import { captureFocusedLandmarkId, clearPendingFocus, consumePendingFocus, restoreOrConsumeFocus } from "./diagnostic-cards";
import { mountAppNotice } from "./diagnostic-nav";
import { initDndBridge } from "./dnd-bridge";
import { el, isProductionTag, setTimezonePref } from "./dom";
import { createNotice, type NoticeState } from "./error-guidance";
import { captureRenderSnapshot, restoreFocusedKey, restoreScrollPositions } from "./focus-restore";
import { consumePendingFileFocusTarget, consumePendingPackageFocusTarget, prepareCoreFocusTarget, type CoreFocusTarget } from "./focus-target-nav";
import { loadStoredLocale } from "./i18n";
import { initTransport, subscribeEvents } from "./ipc";
import { applyLayoutWidth, applySidebarMode, hydrateLayoutPrefs, loadStoredThemePref, loadStoredTimezonePref } from "./layout-prefs";
import { createSidebarRailController, type SidebarRailController } from "./sidebar-rail";
import { installShortcutManager } from "./shortcuts";
import type { CommandSnippet, LayoutWidthMode, LiveServerSnapshot } from "./types";
import { makeExtensionHost, UiExtensionRegistry, type UiExtension, type UiExtensionHost } from "./ui-extensions";
import { createInitialContext, loadProExtras, loadTunnelPresets, renderActiveView, resetServerContext, type RouterActions, type RouterContext } from "./view-router";
import { disposeCommanderDropZones } from "./views/commander-pane";
import { TerminalController } from "./views/terminal";

export class App {
  private readonly ctx: RouterContext = createInitialContext(
    loadStoredThemePref(),
    loadStoredTimezonePref(),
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
  private readonly dockSlot = el("div", null);
  private readonly noticeSlot = el("div", null);
  private readonly contentSlot = el("div", null);
  private sidebarRail: SidebarRailController | null = null;
  private readonly terminalCtrl: TerminalController;

  constructor(root: HTMLElement, extensions: UiExtension[] = []) {
    this.root = root;
    this.ctx.uiExtensions = UiExtensionRegistry.from(extensions);
    this.terminalCtrl = new TerminalController({
      onOpen: async (cols, rows) => {
        const snap = this.currentSnapshot();
        if (!snap) return null;
        this.ctx.busy = true;
        this.renderHeaderAndChrome();
        try { return await appOpsExtra.openTerminalWithTrustOp(this.ctx, snap.profile, cols, rows, { flash: (t, m, e) => this.flash(t, m, e), loadFleet: () => this.loadFleet(), attachTerminal: (info) => this.terminalCtrl.attach(info) }); }
        finally { this.ctx.busy = false; this.renderHeaderAndChrome(); }
      },
      onWrite: (sid, data) => { void api.writeTerminal(sid, data).catch(() => {}); },
      onResize: (sid, c, r) => { void api.resizeTerminal(sid, c, r).catch(() => {}); },
      onClose: (sid) => { void api.closeTerminal(sid).finally(() => this.terminalCtrl.remove(sid)); },
      onSaveSnippet: async (title, cat, cmd) => { await api.saveSnippet(title, cat, cmd); await this.reloadSnippets(); },
      onUpdateSnippet: async (id, title, cat, cmd) => { await api.updateSnippet(id, title, cat, cmd); await this.reloadSnippets(); },
      onDeleteSnippet: async (id) => {
        try { await api.deleteSnippet(id); await this.reloadSnippets(); }
        catch (err) { this.flash("err", errMsg(err), err); }
      },
      onReloadTemplates: () => this.reloadSnippets(),
      onExportSnippets: () => exportSnippetsCatalogOp((t, m, e) => this.flash(t, m, e)),
      onImportSnippets: (txt) => importSnippetsCatalogOp(txt, () => this.reloadSnippets(), (t, m, e) => this.flash(t, m, e)),
      onFontSizeChange: (sz) => { this.ctx.terminalFontSize = sz; void api.setUiPrefs({ terminalFontSize: sz }).catch(() => {}); },
      onEnableShell: () => appOps.enableInteractiveShellOp(this.opsHost()),
      onOpenAccess: () => this.navigate("access"),
      isDesktop: () => this.runtimeMode === "desktop",
      onAuthorizeKey: (sess) => appOpsExtra.openAuthorizeKeyOp(this.ctx, sess, { flash: (t, m, e) => this.flash(t, m, e), loadFleet: () => this.loadFleet(), loadDetail: (id) => this.loadDetail(id) }),
      onDetach: () => { if (this.ctx.serverId) void detachPaneOp(this.detachHost(), "terminal", this.ctx.serverId); },
      onFlash: (t, m, e) => this.flash(t, m, e),
      ...buildTerminalTransferHooks(this.ctx, (sid, dir) => {
        this.navigate("files", sid);
        void this.openRemoteDir(sid, dir);
      }),
    });
  }

  private async reloadSnippets(): Promise<void> {
    const [snips, tpls] = await Promise.allSettled([api.listSnippets(), api.listTransferTemplates()]);
    if (snips.status === "fulfilled") { this.snippets = snips.value; this.terminalCtrl.updateSnippets(this.snippets); }
    if (tpls.status === "fulfilled" && Array.isArray(tpls.value)) {
      const synced = new Set(this.ctx.discoveredHosts.filter((h) => h.managedBySshbay).map((h) => h.alias.toLowerCase()));
      this.terminalCtrl.updateTemplates(tpls.value, this.ctx.fleet, synced);
    }
  }

  async start(): Promise<void> {
    this.applyTheme();
    hydrateLayoutPrefs();
    setTimezonePref(this.ctx.timezone);
    const { mode, authenticated } = initTransport();
    this.runtimeMode = mode;
    this.ctx.runtimeMode = mode;
    if (!authenticated) {
      this.root.replaceChildren(
        el("div", { className: "empty-state", style: "margin-top:18vh;" },
          el("strong", null, "Authentication token required"),
          el("p", null, "Open the secret link from SSHBay Desktop > Settings > Web access."),
        ),
      );
      return;
    }

    const skipLink = el("a", { href: "#main", className: "skip-link" }, "Skip to content");
    const mainScroll = el("main", { id: "main", className: "main-scroll", tabIndex: -1 }, this.noticeSlot, this.contentSlot, this.terminalCtrl.element());
    const workspace = el("div", { className: "workspace" }, this.topbar, mainScroll, this.dockSlot);
    this.terminalCtrl.element().hidden = true;
    this.root.replaceChildren(skipLink, el("div", { className: "shell" }, this.sidebar, workspace));
    this.sidebarRail = createSidebarRailController({
      sidebar: this.sidebar, workspace, inertTargets: [skipLink, workspace], initialMode: this.ctx.sidebarMode,
      onModePersist: (m) => { this.ctx.sidebarMode = m; applySidebarMode(m); void api.setUiPrefs({ sidebarMode: m }).catch(() => {}); },
      onStateChange: () => this.renderHeaderAndChrome(),
      onLayoutChanged: () => this.terminalCtrl.scheduleRefit(80),
    });

    subscribeEvents((event, payload) => this.onEvent(event, payload));
    initDndBridge();
    installShortcutManager({
      onOpenPalette: () => this.openPalette(),
      isTerminalActive: () => this.ctx.view === "terminal" && !this.terminalCtrl.element().hidden,
      onToggleTerminalSearch: () => this.terminalCtrl.toggleSearch(),
    });

    window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => {
      if (this.ctx.theme === "system") {
        this.applyTheme();
        this.renderHeaderAndChrome();
      }
    });

    await Promise.all([
      this.loadFleet(),
      this.loadSettings(),
      this.loadWorkspacePrefs(),
      this.hydrateTerminals(),
      loadDetachedPanesOp(this.ctx),
      loadProExtras(this.ctx, () => this.renderBody()),
    ]);
    await this.ctx.uiExtensions.notifyStart(this.makeExtHost());
    this.render();
    if (this.ctx.updateSettings?.autoCheckUpdates) {
      void checkUpdateOp({ ctx: this.ctx, flash: (t, m, e) => this.flash(t, m, e), render: () => this.render(), renderBody: () => this.renderBody(), loadFleet: () => this.loadFleet(), loadSettings: () => this.loadSettings() }, true);
    }
  }

  private isGlobalView(view: ViewId): boolean {
    return view === "fleet" || view === "settings" || view === "pro" || this.ctx.uiExtensions.isGlobalView(view);
  }

  private makeExtHost(): UiExtensionHost {
    return makeExtensionHost(this.ctx, this.routerActions());
  }

  private detachHost() {
    return { ctx: this.ctx, flash: (t: "ok" | "err" | "warn", m: string, e?: unknown) => this.flash(t, m, e), renderBody: () => this.renderBody(), hydrateTerminals: () => this.hydrateTerminals() };
  }

  private loaderHost(): LoaderHost {
    return {
      ctx: this.ctx,
      terminalCtrl: this.terminalCtrl,
      isGlobalView: (v) => this.isGlobalView(v),
      flash: (t, m, e) => this.flash(t, m, e),
      render: (fromBg) => this.render(fromBg),
      renderBody: (fromBg) => this.renderBody(fromBg),
      loadAccessExtras: (id, refresh) => this.loadAccessExtras(id, refresh),
    };
  }

  private hydrateTerminals(): Promise<void> {
    return hydrateAppTerminals(this.terminalCtrl);
  }

  private onEvent(event: string, payload: unknown): void {
    handleBackendEvent(this.eventBridge(), event, payload);
  }

  private eventBridge(): EventBridge {
    return {
      ctx: this.ctx,
      terminalCtrl: this.terminalCtrl,
      isPaused: () => this.paused,
      isGlobalView: (v) => this.isGlobalView(v),
      flash: (t, m, e) => this.flash(t, m, e),
      renderBody: (fromBg) => this.renderBody(fromBg),
      navigate: (v, id) => this.navigate(v, id),
      openAddModal: () => this.openAddServerModal(),
      setTheme: (t) => this.setTheme(t),
      loadFleet: (fromBg, refreshDiscovery, skipRender) => this.loadFleet(fromBg, refreshDiscovery, skipRender),
      loadDetail: (id, fromBg) => this.loadDetail(id, fromBg),
      loadTunnels: () => this.loadTunnels(),
      loadSettings: () => this.loadSettings(),
      reloadSnippets: () => this.reloadSnippets(),
      hydrateTerminals: () => this.hydrateTerminals(),
      renderTransferDock: () => renderAppTransferDock(this.dockSlot, this.ctx, (t, m, e) => this.flash(t, m, e)),
      extHost: () => this.makeExtHost(),
    };
  }

  private openAddServerModal(tab?: Parameters<typeof appOps.openAddServerModal>[1]): void {
    this.sidebarRail?.closeDrawer(false);
    void appOps.openAddServerModal(this.opsHost(), tab);
  }

  private openPalette(): void {
    this.sidebarRail?.closeDrawer(false);
    openPaletteFromBridge(this.eventBridge(), this.resolvedTheme());
  }

  private loadFleet(fromBackground = false, refreshDiscovery = !fromBackground, skipRender = false): Promise<void> {
    return loadFleetData(this.loaderHost(), fromBackground, refreshDiscovery, skipRender);
  }

  private loadDetail(id: string, fromBackground = false): Promise<void> {
    return loadServerDetail(this.loaderHost(), id, fromBackground);
  }

  private loadWorkspacePrefs(): Promise<void> {
    return loadAppWorkspacePrefs(this.ctx, (snips, tpls) => {
      if (snips.length > 0 || this.snippets.length === 0) { this.snippets = snips; this.terminalCtrl.updateSnippets(this.snippets); }
      if (tpls) {
        const synced = new Set(this.ctx.discoveredHosts.filter((h) => h.managedBySshbay).map((h) => h.alias.toLowerCase()));
        this.terminalCtrl.updateTemplates(tpls, this.ctx.fleet, synced);
      }
    });
  }

  private async loadTunnels(): Promise<void> {
    try {
      this.ctx.tunnels = await api.listTunnels();
      this.renderHeaderAndChrome();
      if (this.ctx.view === "network") this.renderBody();
    } catch { /* ignore */ }
  }

  private async withLoading(
    flag: "diagLoading" | "filesLoading",
    serverId: string,
    job: () => Promise<void>,
  ): Promise<void> {
    this.ctx[flag] = true;
    this.renderBody();
    try {
      await job();
    } catch (err) {
      if (this.ctx.serverId === serverId) this.flash("err", errMsg(err), err);
    } finally {
      if (this.ctx.serverId === serverId) {
        this.ctx[flag] = false;
        this.renderBody();
      }
    }
  }

  private loadDiagnostics(id: string): Promise<void> {
    return this.withLoading("diagLoading", id, async () => {
      const diag = await api.getHostDiagnostics(id);
      if (this.ctx.serverId === id) this.ctx.hostDiag = diag;
    });
  }

  private commanderHost(id: string) {
    const snap = this.currentSnapshot();
    return {
      serverId: id, connected: snap?.connection.state === "connected",
      interactiveShell: Boolean(snap?.profile.access.interactiveShell), isProd: isProductionTag(this.ctx.serverTags[id]),
      defaultRemoteDir: snap?.profile.sshOptions?.defaultRemoteDir,
      fleet: this.ctx.fleet, serverTags: this.ctx.serverTags, serverProtocols: this.ctx.serverTransferProtocols,
      classicTabMode: this.ctx.commanderClassicTab,
      state: this.ctx.commanderState, render: () => this.renderBody(),
      flash: (t: "ok" | "err" | "warn", m: string, e?: unknown) => this.flash(t, m, e),
      quickDownload: (rp: string, sid?: string) => this.downloadRemoteFile(sid ?? id, rp),
    };
  }
  private openRemoteDir(id: string, path: string): Promise<void> {
    const rt = this.ctx.commanderState.right.tabs.find((x) => x.id === this.ctx.commanderState.right.activeTabId) ?? this.ctx.commanderState.right.tabs[0];
    if (rt) { rt.mode = "remote"; rt.remoteServerId = id; rt.transferOnlyMode = false; rt.filter = ""; }
    return loadTab(this.commanderHost(id), "right", path);
  }
  private initCommander(id: string): Promise<void> { return initCommanderIfNeeded(this.commanderHost(id)); }

  private downloadRemoteFile(id: string, path: string): Promise<void> {
    return this.withLoading("filesLoading", id, async () => {
      const res = await api.downloadRemoteFile(id, path);
      this.flash("ok", `Downloaded ${res.savedPath} (SHA-256 ${res.sha256.slice(0, 12)}...).`);
    });
  }

  private loadAccessExtras(id: string, refreshHelper = false): Promise<void> {
    return appOps.loadAccessExtrasOp(this.opsHost(), id, refreshHelper);
  }

  private loadSettings(): Promise<void> {
    const prevResolved = this.resolvedTheme();
    return loadAppSettings(this.ctx).then(() => {
      this.applyTheme();
      this.sidebarRail?.setMode(this.ctx.sidebarMode);
      this.terminalCtrl.setFontSize(this.ctx.terminalFontSize);
      if (this.resolvedTheme() !== prevResolved) this.renderHeaderAndChrome();
    });
  }

  private openProUrl(): Promise<void> { return api.openExternalLink("pro").then(() => {}, (err) => this.flash("err", errMsg(err), err)); }

  private navigate(view: ViewId, serverId?: string, focusTarget?: CoreFocusTarget | null): void {
    clearPendingFocus();
    this.sidebarRail?.closeDrawer(false);
    if (this.ctx.view === "files" && view !== "files") disposeCommanderDropZones();
    if (serverId !== undefined && serverId !== this.ctx.serverId) resetServerContext(this.ctx, serverId);
    this.ctx.view = view;
    prepareCoreFocusTarget(view, this.ctx.serverId, focusTarget, this.ctx);
    this.notice = null;
    this.render();
    const extView = this.ctx.uiExtensions.findView(view);
    if (extView?.onEnter) {
      this.ctx.uiExtensions.enterView(extView, this.makeExtHost(), () => {
        if (this.ctx.view === view) this.renderBody();
      });
    }
    if (this.ctx.serverId && !this.isGlobalView(view)) {
      const id = this.ctx.serverId;
      void this.loadDetail(id).then(() => {
        if (this.ctx.serverId !== id) return;
        const connected = this.currentSnapshot()?.connection.state === "connected";
        if (this.ctx.view === "workloads" && connected && !this.ctx.containerState.inventory) void appOpsExtra.loadContainersOp(this.extraHost(), id);
        if (this.ctx.view === "updates") consumePendingPackageFocusTarget(id, this.ctx, () => this.renderBody());
        if (this.ctx.view === "access") void this.loadAccessExtras(id, false);
        if (this.ctx.view === "network") {
          void this.loadTunnels();
          void loadTunnelPresets(this.ctx, () => this.renderBody());
          if (connected && !this.ctx.hostDiag) void this.loadDiagnostics(id);
        }
        if (this.ctx.view === "files") {
          void this.initCommander(id).then(() => consumePendingFileFocusTarget(id, this.ctx, (sid, path) => this.openRemoteDir(sid, path), () => this.renderBody()));
        }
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
    this.ctx.theme = theme; this.applyTheme(); void api.setUiPrefs({ theme }).catch(() => {}); this.render();
  }
  private setLayoutWidth(mode: LayoutWidthMode): void {
    this.ctx.layoutWidth = mode; applyLayoutWidth(mode); void api.setUiPrefs({ layoutWidth: mode }).catch(() => {}); this.terminalCtrl.scheduleRefit(80); this.renderBody();
  }
  private applyTheme(): void {
    document.documentElement.setAttribute("data-theme", this.resolvedTheme());
    try { localStorage.setItem("sshbay_theme", this.ctx.theme); } catch { /* ignore */ }
  }
  private render(fromBackground = false): void { this.renderHeaderAndChrome(); this.renderNotice(fromBackground); this.renderBody(fromBackground); }
  private renderNotice(fromBackground = false): void {
    mountAppNotice(this.noticeSlot, this.notice, this.ctx, this.routerActions(), () => { this.notice = null; this.renderNotice(); }, fromBackground);
  }
  private renderHeaderAndChrome(): void {
    const snap = this.currentSnapshot();
    renderAppChrome({
      ctx: this.ctx, sidebar: this.sidebar, topbar: this.topbar, dockSlot: this.dockSlot, snap,
      runtimeMode: this.runtimeMode, resolvedTheme: this.resolvedTheme(),
      sidebarNarrow: this.sidebarRail?.isNarrow(), sidebarDrawerOpen: this.sidebarRail?.isDrawerOpen(), sidebarRailVisual: this.sidebarRail?.isRailVisual(),
      serverNavOpen: this.serverNavOpen, paused: this.paused, ops: this.opsHost(), extHost: this.makeExtHost(),
      onNavigate: (v, id) => this.navigate(v, id),
      onSelectServer: (id) => { this.serverNavOpen = true; this.navigate(this.isGlobalView(this.ctx.view) ? "overview" : this.ctx.view, id); },
      onToggleServerNav: () => { this.serverNavOpen = !this.serverNavOpen; this.renderHeaderAndChrome(); },
      onToggleSidebar: () => this.sidebarRail?.toggle(),
      onAddServer: () => this.openAddServerModal(),
      onOpenPalette: () => this.openPalette(), onSetTheme: (t) => this.setTheme(t),
      onTogglePause: () => { this.paused = !this.paused; this.renderHeaderAndChrome(); },
      onFlash: (t, m, e) => this.flash(t, m, e),
    });
    this.sidebarRail?.syncDom();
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
      initCommander: (id) => this.initCommander(id),
      resetBroadcast: () => this.terminalCtrl.resetBroadcast(),
    };
  }

  private extraHost(): appOpsExtra.ExtraOpsHost {
    return { ctx: this.ctx, flash: (t, m, e) => this.flash(t, m, e), renderBody: () => this.renderBody(), navigate: (v, id) => this.navigate(v, id), loadDiagnostics: (id) => this.loadDiagnostics(id), attachTerminal: (info) => this.terminalCtrl.attach(info) };
  }

  private routerActions(): RouterActions {
    const ops = this.opsHost();
    return {
      render: () => this.render(),
      renderBody: (fromBg) => this.renderBody(fromBg),
      navigate: (v, id, focusTarget) => this.navigate(v, id, focusTarget),
      flash: (tone, text, err) => this.flash(tone, text, err),
      setTheme: (t) => this.setTheme(t),
      setLayoutWidth: (m) => this.setLayoutWidth(m),
      openProUrl: () => this.openProUrl(),
      openAddModal: (tab) => this.openAddServerModal(tab),
      quickImportHost: (draft) => appOps.quickImportHostOp(ops, draft),
      importAllDiscovered: (hosts) => appOps.importAllDiscoveredOp(ops, hosts),
      connect: (p) => { void appOps.connectServerOp(ops, p); },
      disconnect: (p) => { void appOps.disconnectServerOp(ops, p); },
      loadFleet: () => this.loadFleet(),
      loadDetail: (id) => this.loadDetail(id),
      loadSettings: () => this.loadSettings(),
      loadWorkspacePrefs: () => this.loadWorkspacePrefs(),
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
    };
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
    if (fromBackground && shouldSkipBackgroundRender(this.ctx, this.contentSlot)) return;
    const prevLandmark = captureFocusedLandmarkId(this.contentSlot);
    const renderSnap = captureRenderSnapshot(this.contentSlot);
    this.contentSlot.replaceChildren(renderActiveView(this.ctx, this.routerActions()));
    restoreScrollPositions(this.contentSlot, renderSnap);
    if (!consumePendingFocus(this.contentSlot) && !restoreFocusedKey(this.contentSlot, renderSnap)) {
      restoreOrConsumeFocus(this.contentSlot, prevLandmark);
    }
  }
}

export function startSshbayUi(mount: HTMLElement, extensions: UiExtension[] = []): Promise<void> {
  return new App(mount, extensions).start();
}
