import { el, formatAge, icon, statusPill } from "../dom";
import { t } from "../i18n";
import { discoveredSubtitle, humanizeAlias, type AddServerTab } from "../server-import";
import type {
  AlertThresholds,
  DiscoveredSshHost,
  LiveServerSnapshot,
  ServerImportDraft,
  ServerProfile,
} from "../types";

export interface FleetCallbacks {
  onSelect: (serverId: string) => void;
  onAdd: (tab?: AddServerTab) => void;
  onQuickImport: (draft: ServerImportDraft) => Promise<void>;
  onImportAllDiscovered: (hosts: DiscoveredSshHost[]) => Promise<void>;
  onConnect: (profile: ServerProfile) => void;
  onDisconnect: (profile: ServerProfile) => void;
}

export function renderFleetView(
  entries: LiveServerSnapshot[],
  discoveredHosts: DiscoveredSshHost[],
  search: string,
  tagFilter: string,
  tags: Record<string, string>,
  thresholds: AlertThresholds,
  onSearch: (v: string) => void,
  onTagFilter: (v: string) => void,
  cb: FleetCallbacks,
  extraBottomCard?: HTMLElement | null,
): HTMLElement {
  const connectedCount = entries.filter((e) => e.connection.state === "connected").length;
  const updatesTotal = entries.reduce(
    (sum, e) => sum + (e.updates?.items.filter((p) => p.category !== "held").length ?? 0),
    0,
  );
  const allTags = Array.from(new Set(entries.map((e) => tags[e.profile.id] ?? "").filter(Boolean))).sort();
  let curSearch = search;
  let curTag = tagFilter;

  const kpis = el(
    "div",
    { className: "kpi-grid" },
    kpiCard(t("fleet.kpiRegistered"), String(entries.length), t("fleet.kpiRegisteredSub")),
    kpiCard(t("fleet.kpiConnected"), String(connectedCount), connectedCount === entries.length && entries.length > 0 ? t("fleet.kpiAllActive") : t("fleet.kpiReady")),
    kpiCard(t("fleet.kpiUpdates"), String(updatesTotal), t("fleet.kpiUpdatesSub")),
    kpiCard(t("fleet.kpiArchitecture"), t("fleet.kpiStoredLocally"), t("fleet.kpiArchitectureSub")),
  );

  const tableHost = el("div", null);
  const renderRows = () => {
    const needle = curSearch.trim().toLowerCase();
    const visible = entries.filter((e) => {
      const t = tags[e.profile.id] ?? "";
      if (curTag && t !== curTag) return false;
      const targetStr = e.profile.direct ? `${e.profile.direct.user}@${e.profile.direct.host}` : "";
      return (
        e.profile.displayName.toLowerCase().includes(needle) ||
        e.profile.alias.toLowerCase().includes(needle) ||
        targetStr.toLowerCase().includes(needle) ||
        t.toLowerCase().includes(needle)
      );
    });

    if (visible.length === 0) {
      const hasFilter = Boolean(curSearch.trim() || curTag);
      if (hasFilter) {
        tableHost.replaceChildren(
          el(
            "div",
            { className: "empty-state" },
            el("strong", null, "No matching servers"),
            el("p", null, "Try a different search or environment filter."),
          ),
        );
        return;
      }
      tableHost.replaceChildren(renderEmptyOnboarding(discoveredHosts, cb));
      return;
    }

    const tableBody = el("tbody", null);
    for (const entry of visible) {
      const { profile, connection, metrics } = entry;
      const isConn = connection.state === "connected";
      const isConnecting = connection.state === "connecting";
      const tag = tags[profile.id] ?? "";
      const pill = isConn
        ? statusPill("ok", "Connected")
        : isConnecting
          ? statusPill("accent", "Connecting")
          : connection.state === "unavailable"
            ? statusPill("warn", "Unavailable")
            : statusPill("muted", "Disconnected");
      const endpointSub = profile.direct
        ? `${profile.direct.user}@${profile.direct.host}:${profile.direct.port}`
        : profile.alias;

      tableBody.appendChild(
        el(
          "tr",
          null,
          el(
            "td",
            null,
            el(
              "div",
              { className: "row-actions" },
              el(
                "button",
                {
                  type: "button",
                  className: "btn ghost sm",
                  onClick: () => cb.onSelect(profile.id),
                },
                icon("server", 15),
                el("strong", null, profile.displayName),
              ),
              profile.direct ? statusPill("muted", "Direct") : null,
              tag ? statusPill(tag === "Production" ? "warn" : "accent", tag) : null,
            ),
            el("div", { className: "muted" }, el("code", null, endpointSub)),
          ),
          el("td", null, pill),
          el("td", null, metricCell(metrics?.cpuPercent, thresholds.cpuPercent)),
          el("td", null, metricCell(metrics?.memoryPercent, thresholds.memoryPercent)),
          el("td", null, metricCell(metrics?.diskPercent, thresholds.diskPercent)),
          el("td", { className: "muted" }, metrics ? formatAge(metrics.identity.observedAt) : "-"),
          el(
            "td",
            null,
            el(
              "div",
              { className: "row-actions" },
              el(
                "button",
                {
                  type: "button",
                  className: isConn ? "btn sm" : "btn primary sm",
                  disabled: isConnecting,
                  onClick: () => (isConn ? cb.onDisconnect(profile) : cb.onConnect(profile)),
                },
                isConn ? "Disconnect" : isConnecting ? "Connecting..." : "Connect",
              ),
              el(
                "button",
                {
                  type: "button",
                  className: "btn sm",
                  onClick: () => cb.onSelect(profile.id),
                },
                "Open",
              ),
            ),
          ),
        ),
      );
    }

    tableHost.replaceChildren(
      el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", null, "Server"),
              el("th", null, "Status"),
              el("th", null, "CPU"),
              el("th", null, "Memory"),
              el("th", null, "Disk"),
              el("th", null, "Observed"),
              el("th", null, "Actions"),
            ),
          ),
          tableBody,
        ),
      ),
    );
  };

  const searchInput = el("input", {
    type: "search",
    className: "input input-search",
    placeholder: t("fleet.searchPlaceholder"),
    title: t("fleet.searchPlaceholder"),
    "aria-label": "Filter servers",
    value: search,
    onInput: (ev: Event) => {
      curSearch = (ev.currentTarget as HTMLInputElement).value;
      onSearch(curSearch);
      renderRows();
    },
  });

  const tagSelect = allTags.length > 0
    ? el(
        "select",
        {
          className: "select",
          "aria-label": "Filter by environment tag",
          onChange: (ev: Event) => {
            curTag = (ev.currentTarget as HTMLSelectElement).value;
            onTagFilter(curTag);
            renderRows();
          },
        },
        el("option", { value: "", selected: tagFilter === "" }, "All environments"),
        ...allTags.map((t) => el("option", { value: t, selected: tagFilter === t }, t)),
      )
    : null;

  renderRows();

  const card = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("h2", null, "Server registry"),
      el(
        "div",
        { className: "row-actions" },
        searchInput,
        tagSelect,
        el(
          "button",
          { type: "button", className: "btn primary", onClick: () => cb.onAdd("discover") },
          icon("plus", 15),
          "Add server",
        ),
      ),
    ),
    tableHost,
  );

  return el("div", { className: "main-inner" }, kpis, card, extraBottomCard ?? null);
}

function renderEmptyOnboarding(discovered: DiscoveredSshHost[], cb: FleetCallbacks): HTMLElement {
  const unregistered = discovered.filter((d) => !d.alreadyRegistered && !d.managedBySshbay);
  const importButtons: HTMLButtonElement[] = [];
  let importing = false;
  const runImport = (job: () => Promise<void>) => {
    if (importing) return;
    importing = true;
    for (const b of importButtons) b.disabled = true;
    void job().finally(() => {
      importing = false;
      for (const b of importButtons) b.disabled = false;
    });
  };
  const importAllBtn = el(
    "button",
    {
      type: "button",
      className: "btn sm",
      onClick: () => runImport(() => cb.onImportAllDiscovered(unregistered)),
    },
    `Import all (${unregistered.length})`,
  );
  importButtons.push(importAllBtn);

  const discoveryBlock = unregistered.length > 0
    ? el(
        "div",
        { style: "display:flex;flex-direction:column;gap:10px;width:100%;max-width:760px;text-align:left;" },
        el(
          "div",
          { className: "card-head" },
          el("strong", null, `Found ${unregistered.length} server(s) in your OpenSSH config`),
          importAllBtn,
        ),
        el(
          "div",
          { className: "discovery-list" },
          ...unregistered.slice(0, 6).map((h) => {
            const addBtn = el(
              "button",
              {
                type: "button",
                className: "btn primary sm",
                onClick: () => runImport(() => cb.onQuickImport({ displayName: humanizeAlias(h.alias), alias: h.alias })),
              },
              "Add",
            );
            importButtons.push(addBtn);
            return el(
              "div",
              { className: "discovery-row" },
              el("div", null,
                el("div", null, el("strong", null, h.alias)),
                el("div", { className: "muted" }, discoveredSubtitle(h)),
              ),
              el(
                "div",
                { className: "row-actions" },
                h.hostKeyStatus === "pinned"
                  ? statusPill("ok", "Pinned key")
                  : h.hostKeyStatus === "hashed"
                    ? statusPill("accent", "Hashed key")
                    : statusPill("warn", "Key not pinned"),
                addBtn,
              ),
            );
          }),
        ),
      )
    : null;

  const methods: [AddServerTab, string, string][] = [
    ["discover", "From ~/.ssh/config", "Auto-detect Host entries across ~/.ssh/config and Include files"],
    ["direct", "Quick connect", "Enter host, user, port, or paste an existing ssh command"],
    ["alias", "OpenSSH alias", "Register a configured Host alias directly"],
    ["import", "Import CSV / JSON", "Bulk-import local server lists (no passwords or secrets)"],
  ];

  return el(
    "div",
    { className: "empty-state" },
    el("strong", null, "No servers registered yet"),
    el("p", null, "Import an existing OpenSSH entry, connect directly with Host/User/Port, or load a CSV/JSON fleet list."),
    discoveryBlock,
    el(
      "div",
      { className: "onboarding-grid", style: "width:100%;max-width:760px;margin-top:8px;" },
      ...methods.map(([tab, title, desc]) =>
        el(
          "button",
          { type: "button", className: "method-tile", onClick: () => cb.onAdd(tab) },
          el("strong", null, title),
          el("span", { className: "muted" }, desc),
        ),
      ),
    ),
    el(
      "div",
      { className: "row-actions", style: "margin-top:8px;" },
      el(
        "button",
        { type: "button", className: "btn primary", onClick: () => cb.onAdd(unregistered.length > 0 ? "discover" : "direct") },
        icon("plus", 15),
        "Add your first server",
      ),
    ),
  );
}

function metricCell(value: number | null | undefined, threshold: number): HTMLElement | string {
  if (value == null) return "-";
  const rounded = Math.round(value);
  return rounded >= threshold ? statusPill("warn", `${rounded} %`) : `${rounded} %`;
}

function kpiCard(label: string, value: string, sub: string): HTMLElement {
  return el(
    "div",
    { className: "kpi-card" },
    el("div", { className: "kpi-label" }, label),
    el("div", { className: "kpi-value" }, value),
    el("div", { className: "muted" }, sub),
  );
}
