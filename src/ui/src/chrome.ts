import { brandMark, el, icon, isProductionTag, statusPill } from "./dom";
import { t } from "./i18n";
import type { LiveServerSnapshot, ServerProfile, SidebarMode, WebAccessStatus } from "./types";
import type {
  CoreViewId,
  PluginViewId,
  UiExtensionHost,
  UiExtensionRegistry,
  UiNavContribution,
  ViewId,
} from "./ui-extensions";

export type { CoreViewId, PluginViewId, ViewId };

export type ThemePref = "dark" | "light" | "system";

export const SERVER_NAV: {
  id: ViewId;
  key: string;
  label: string;
  icon: "overview" | "workloads" | "updates" | "network" | "folder" | "review" | "activity" | "terminal" | "access";
}[] = [
  { id: "overview", key: "nav.overview", label: "Overview", icon: "overview" },
  { id: "workloads", key: "nav.workloads", label: "Workloads", icon: "workloads" },
  { id: "updates", key: "nav.updates", label: "Updates", icon: "updates" },
  { id: "network", key: "nav.network", label: "Network & tunnels", icon: "network" },
  { id: "files", key: "nav.files", label: "Files", icon: "folder" },
  { id: "review", key: "nav.review", label: "Change review", icon: "review" },
  { id: "activity", key: "nav.activity", label: "Activity", icon: "activity" },
  { id: "terminal", key: "nav.terminal", label: "Terminal", icon: "terminal" },
  { id: "access", key: "nav.access", label: "Access & checks", icon: "access" },
];

export interface ChromeState {
  view: ViewId;
  serverId: string | null;
  fleet: LiveServerSnapshot[];
  snap: LiveServerSnapshot | null;
  serverTags: Record<string, string>;
  activeTunnelCount: number;
  hasPlan: boolean;
  webAccess: WebAccessStatus | null;
  runtimeMode: "desktop" | "browser";
  theme: ThemePref;
  resolvedTheme: "dark" | "light";
  sidebarMode?: SidebarMode;
  sidebarNarrow?: boolean;
  sidebarDrawerOpen?: boolean;
  sidebarRailVisual?: boolean;
  serverNavOpen: boolean;
  paused: boolean;
  busy: boolean;
  uiExtensions?: UiExtensionRegistry;
  extHost?: UiExtensionHost;
}

function renderPluginNavButton(item: UiNavContribution, s: ChromeState, cb: ChromeCallbacks): HTMLElement {
  const badgeText = s.uiExtensions?.evalBadge(item, s.extHost) ?? null;
  const tip = badgeText ? `${item.label} (${badgeText})` : item.label;
  const badgeClass = badgeText && !/^\d+\+?$/.test(badgeText) ? "nav-badge nav-badge-text" : "nav-badge";
  return el(
    "button",
    {
      type: "button",
      className: "nav-btn",
      "data-rail-tip": tip,
      "data-nav-focus": `nav:${item.id}`,
      "aria-current": s.view === item.id ? "page" : undefined,
      onClick: () => cb.onNavigate(item.id),
    },
    icon(item.icon, 15),
    el("span", { className: "nav-label" }, item.label),
    el("span", { className: "spacer" }),
    badgeText ? el("span", { className: badgeClass }, badgeText) : null,
  );
}

export interface ChromeCallbacks {
  onNavigate: (view: ViewId, serverId?: string) => void;
  onSelectServer: (serverId: string) => void;
  onToggleServerNav: () => void;
  onToggleSidebar?: () => void;
  onAddServer: () => void;
  onOpenPalette: () => void;
  onOpenHelp: () => void;
  onToggleTheme: () => void;
  onTogglePause: () => void;
  onRefresh: (serverId: string) => void;
  onConnect: (profile: ServerProfile) => void;
  onDisconnect: (profile: ServerProfile) => void;
}

/** The help button name must contain its visible text (WCAG 2.5.3); locales without the long label use the short one. */
function helpButtonLabel(): string {
  const long = t("topbar.helpLabel");
  return long.toLowerCase().includes(t("topbar.help").toLowerCase()) ? long : t("topbar.help");
}

export function renderSidebar(target: HTMLElement, s: ChromeState, cb: ChromeCallbacks): void {
  const prevActive = document.activeElement instanceof HTMLElement && target.contains(document.activeElement)
    ? document.activeElement
    : null;
  const focusKey = prevActive?.getAttribute("data-nav-focus") ?? null;

  const serverSwitcher =
    s.fleet.length > 0
      ? el(
          "select",
          {
            className: "select nav-switcher",
            "data-nav-focus": "server-switcher",
            "aria-label": "Quick switch server",
            onChange: (ev: Event) => {
              const id = (ev.currentTarget as HTMLSelectElement).value;
              if (id) cb.onSelectServer(id);
            },
          },
          ...s.fleet.map((entry) => {
            const marker =
              entry.connection.state === "connected"
                ? "●"
                : entry.connection.state === "connecting"
                  ? "◐"
                  : entry.connection.state === "unavailable"
                    ? "!"
                    : "○";
            const tag = s.serverTags[entry.profile.id];
            const label = `${marker} ${entry.profile.displayName}${tag ? ` (${tag})` : ""}`;
            return el("option", { value: entry.profile.id, selected: entry.profile.id === s.serverId }, label);
          }),
        )
      : null;

  const eligibleUpdates = s.snap?.updates?.items.filter((p) => p.eligible && p.category !== "held").length ?? 0;
  const isPinned = (s.sidebarMode ?? "pinned") === "pinned";
  const sidebarToggleLabel = s.sidebarNarrow
    ? (s.sidebarDrawerOpen ? t("sidebar.closeDrawer") : t("sidebar.openDrawer"))
    : (isPinned ? t("sidebar.collapse") : t("sidebar.expand"));
  const sidebarToggleBtn = cb.onToggleSidebar
    ? el(
        "button",
        {
          type: "button",
          className: "icon-btn",
          "data-sidebar-toggle": "1",
          "data-nav-focus": "sidebar-toggle",
          "data-rail-tip": sidebarToggleLabel,
          "aria-label": sidebarToggleLabel,
          "aria-expanded": s.sidebarNarrow ? (s.sidebarDrawerOpen ? "true" : "false") : (isPinned ? "true" : "false"),
          onClick: cb.onToggleSidebar,
        },
        icon(s.sidebarNarrow && s.sidebarDrawerOpen ? "close" : "sidebar", 15),
      )
    : null;
  const sections: HTMLElement[] = [
    el(
      "div",
      { className: "brand-row" },
      el("div", { className: "brand-id" }, el("span", { className: "brand-mark" }, brandMark(28)), el("span", { className: "brand-name" }, "SSHBay")),
      el(
        "div",
        { className: "brand-controls" },
        el("span", { className: "mode-tag" }, s.runtimeMode === "desktop" ? "Desktop" : "Web"),
        sidebarToggleBtn,
      ),
    ),
    el(
      "div",
      { className: "nav-section" },
      el(
        "div",
        { className: "nav-heading" },
        el("span", { className: "nav-heading-text" }, t("nav.servers")),
        el("button", { type: "button", className: "icon-btn", "data-nav-focus": "add-server", "data-rail-tip": t("fleet.addServer"), "aria-label": t("fleet.addServer"), onClick: cb.onAddServer }, icon("plus", 14)),
      ),
      el(
        "button",
        { type: "button", className: "nav-btn", "data-nav-focus": "nav:fleet", "data-rail-tip": `${t("nav.allServers")} (${s.fleet.length})`, "aria-current": s.view === "fleet" ? "page" : undefined, onClick: () => cb.onNavigate("fleet") },
        icon("server", 15),
        el("span", { className: "nav-label" }, t("nav.allServers")),
        el("span", { className: "spacer" }),
        el("span", { className: "nav-badge" }, String(s.fleet.length)),
      ),
      ...(s.uiExtensions?.navItems("global").map((item) => renderPluginNavButton(item, s, cb)) ?? []),
      serverSwitcher,
    ),
  ];

  if (s.snap) {
    const isProd = isProductionTag(s.serverTags[s.snap.profile.id]);
    const dotColor =
      s.snap.connection.state === "connected"
        ? "var(--ok)"
        : s.snap.connection.state === "connecting"
          ? "var(--accent)"
          : s.snap.connection.state === "unavailable"
            ? "var(--warn)"
            : "var(--muted)";
    const showServerItems = s.serverNavOpen || Boolean(s.sidebarRailVisual);
    const navItems = showServerItems
      ? [
          ...SERVER_NAV.map((item) => {
            const label = t(item.key);
            const badge =
              item.id === "updates" && eligibleUpdates > 0
                ? String(eligibleUpdates)
                : item.id === "network" && s.activeTunnelCount > 0
                  ? String(s.activeTunnelCount)
                  : item.id === "review" && s.hasPlan
                    ? "1"
                    : null;
            return el(
              "button",
              {
                type: "button",
                className: "nav-btn",
                "data-nav-focus": `nav:${item.id}`,
                "data-rail-tip": badge ? `${label} (${badge})` : label,
                "aria-current": s.view === item.id ? "page" : undefined,
                onClick: () => cb.onNavigate(item.id),
              },
              icon(item.icon, 15),
              el("span", { className: "nav-label" }, label),
              el("span", { className: "spacer" }),
              badge ? el("span", { className: "nav-badge" }, badge) : null,
            );
          }),
          ...(s.uiExtensions?.navItems("server").map((item) => renderPluginNavButton(item, s, cb)) ?? []),
        ]
      : [];
    sections.push(
      el(
        "div",
        { className: "nav-section" },
        el(
          "button",
          {
            type: "button",
            className: "nav-collapse-btn",
            "data-nav-focus": "server-nav-toggle",
            "aria-expanded": s.serverNavOpen ? "true" : "false",
            onClick: cb.onToggleServerNav,
          },
          el(
            "span",
            { className: "nav-collapse-label" },
            el("span", { className: "dot", style: `color:${dotColor}` }),
            s.snap.profile.displayName,
            isProd ? el("span", { className: "prod-badge" }, "PROD") : null,
          ),
          el("span", { "aria-hidden": "true" }, s.serverNavOpen ? "▾" : "▸"),
        ),
        ...navItems,
      ),
    );
  }

  const navWrap = el("nav", { "aria-label": "Primary navigation", style: "display:flex;flex-direction:column;gap:14px;flex:1;min-height:0;" }, ...sections);

  const footer = el(
    "div",
    { className: "sidebar-footer" },
    ...(s.uiExtensions?.navItems("footer").map((item) => renderPluginNavButton(item, s, cb)) ?? []),
    el(
      "button",
      { type: "button", className: "nav-btn", "data-nav-focus": "nav:pro", "data-rail-tip": t("nav.pro"), "aria-current": s.view === "pro" ? "page" : undefined, onClick: () => cb.onNavigate("pro") },
      icon("pro", 15),
      el("span", { className: "nav-label" }, t("nav.pro")),
      el("span", { className: "spacer" }),
      el("span", { className: "nav-badge nav-badge-text" }, "Pro"),
    ),
    el(
      "button",
      { type: "button", className: "nav-btn", "data-nav-focus": "nav:settings", "data-rail-tip": s.webAccess?.running ? `${t("nav.settings")} (Web)` : t("nav.settings"), "aria-current": s.view === "settings" ? "page" : undefined, onClick: () => cb.onNavigate("settings") },
      icon("settings", 15),
      el("span", { className: "nav-label" }, t("nav.settings")),
      el("span", { className: "spacer" }),
      s.webAccess?.running ? statusPill("ok", "Web") : null,
      s.webAccess?.running ? el("span", { className: "rail-status-dot", "aria-hidden": "true" }) : null,
    ),
    el(
      "div",
      { className: "footer-row" },
      el("span", { className: "muted footer-local-label" }, "127.0.0.1 · Local"),
      el(
        "button",
        { type: "button", className: "icon-btn", "data-nav-focus": "switch-theme", "data-rail-tip": t("sidebar.switchTheme"), "aria-label": t("sidebar.switchTheme"), onClick: cb.onToggleTheme },
        icon(s.resolvedTheme === "light" ? "moon" : "sun", 15),
      ),
    ),
  );

  target.replaceChildren(navWrap, footer);
  if (focusKey) {
    target.querySelector<HTMLElement>(`[data-nav-focus="${CSS.escape(focusKey)}"]`)?.focus({ preventScroll: true });
  }
}

export function renderTopbar(target: HTMLElement, s: ChromeState, cb: ChromeCallbacks): void {
  const isPluginGlobal = Boolean(s.uiExtensions?.isGlobalView(s.view));
  const isGlobalView = s.view === "fleet" || s.view === "settings" || s.view === "pro" || isPluginGlobal;
  const isProd = Boolean(s.snap && !isGlobalView && isProductionTag(s.serverTags[s.snap.profile.id]));
  target.classList.toggle("env-prod", isProd);
  const navEntry = SERVER_NAV.find((n) => n.id === s.view);
  const extTitle = s.uiExtensions?.resolveTitle(s.view, s.extHost);
  const pageTitle =
    s.view === "fleet"
      ? t("topbar.overview")
      : s.view === "pro"
        ? t("nav.pro")
        : s.view === "settings"
          ? t("nav.settings")
          : extTitle
            ? isGlobalView
              ? extTitle
              : `${s.snap?.profile.displayName ?? "Server"} · ${extTitle}`
            : `${s.snap?.profile.displayName ?? "Server"} · ${navEntry ? t(navEntry.key) : ""}`;

  const connActions: HTMLElement[] = [];
  if (s.snap && !isGlobalView) {
    const snap = s.snap;
    const isConn = snap.connection.state === "connected";
    const isConnecting = snap.connection.state === "connecting";
    if (isConn) {
      connActions.push(
        el("button", { type: "button", className: "btn sm", onClick: () => cb.onRefresh(snap.profile.id) }, icon("refresh", 14), t("topbar.refresh")),
      );
    }
    connActions.push(
      el(
        "button",
        {
          type: "button",
          className: isConn ? "btn sm" : "btn primary sm",
          disabled: isConnecting || s.busy,
          onClick: () => (isConn ? cb.onDisconnect(snap.profile) : cb.onConnect(snap.profile)),
        },
        isConn ? t("topbar.disconnect") : isConnecting ? t("topbar.connecting") : t("topbar.connect"),
      ),
    );
  }

  target.replaceChildren(
    el(
      "div",
      { className: "topbar-left" },
      el("h1", { className: "topbar-title" }, pageTitle),
      s.snap && !isGlobalView
        ? el("span", { className: "topbar-chip" }, `${s.snap.connection.account ? `${s.snap.connection.account}@` : ""}${s.snap.connection.endpoint ?? s.snap.profile.alias}`)
        : null,
      isProd ? statusPill("warn", t("topbar.prodBadge")) : null,
    ),
    el(
      "div",
      { className: "topbar-actions" },
      el(
        "button",
        { type: "button", className: "btn ghost sm", title: t("help.title"), "aria-label": helpButtonLabel(), onClick: cb.onOpenHelp },
        icon("help", 14),
        t("topbar.help"),
      ),
      el(
        "button",
        { type: "button", className: "btn ghost sm", title: "Command palette (Ctrl+K)", onClick: cb.onOpenPalette },
        icon("search", 13),
        "Ctrl+K",
      ),
      el(
        "button",
        { type: "button", className: "btn ghost sm", "aria-pressed": s.paused ? "true" : "false", onClick: cb.onTogglePause },
        s.paused ? t("topbar.resume") : t("topbar.pause"),
      ),
      ...connActions,
    ),
  );
}
