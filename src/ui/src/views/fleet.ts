import { el, formatAge, icon, statusPill } from "../dom";
import type { AlertThresholds, LiveServerSnapshot, ServerProfile } from "../types";

export interface FleetCallbacks {
  onSelect: (serverId: string) => void;
  onAdd: () => void;
  onConnect: (profile: ServerProfile) => void;
  onDisconnect: (profile: ServerProfile) => void;
}

export function renderFleetView(
  entries: LiveServerSnapshot[],
  search: string,
  tagFilter: string,
  tags: Record<string, string>,
  thresholds: AlertThresholds,
  onSearch: (v: string) => void,
  onTagFilter: (v: string) => void,
  cb: FleetCallbacks,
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
    kpiCard("Registered servers", String(entries.length), "Native OpenSSH profiles"),
    kpiCard("Connected", String(connectedCount), connectedCount === entries.length && entries.length > 0 ? "All active" : "Ready to connect"),
    kpiCard("Pending updates", String(updatesTotal), "Unheld across connected hosts"),
    kpiCard("Architecture", "Local only", "No cloud relay · zero telemetry"),
  );

  const tableHost = el("div", null);
  const renderRows = () => {
    const needle = curSearch.trim().toLowerCase();
    const visible = entries.filter((e) => {
      const t = tags[e.profile.id] ?? "";
      if (curTag && t !== curTag) return false;
      return (
        e.profile.displayName.toLowerCase().includes(needle) ||
        e.profile.alias.toLowerCase().includes(needle) ||
        t.toLowerCase().includes(needle)
      );
    });

    if (visible.length === 0) {
      const hasFilter = Boolean(curSearch.trim() || curTag);
      tableHost.replaceChildren(
        el(
          "div",
          { className: "empty-state" },
          el("strong", null, hasFilter ? "No matching servers" : "No servers registered yet"),
          el(
            "p",
            null,
            hasFilter
              ? "Try a different search or environment filter."
              : "Click Add server to connect any Ubuntu VPS configured in ~/.ssh/config.",
          ),
          !hasFilter
            ? el(
                "button",
                { type: "button", className: "btn primary", onClick: cb.onAdd },
                icon("plus", 15),
                "Add your first server",
              )
            : null,
        ),
      );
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
              tag ? statusPill(tag === "Production" ? "warn" : "accent", tag) : null,
            ),
            el("div", { className: "muted" }, el("code", null, profile.alias)),
          ),
          el("td", null, pill),
          el("td", null, metricCell(metrics?.cpuPercent, thresholds.cpuPercent)),
          el("td", null, metricCell(metrics?.memoryPercent, thresholds.memoryPercent)),
          el("td", null, metricCell(metrics?.diskPercent, thresholds.diskPercent)),
          el("td", { className: "muted" }, metrics ? formatAge(metrics.identity.observedAt) : "—"),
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
    className: "input",
    placeholder: "Filter by name, alias, or tag...",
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
          { type: "button", className: "btn primary", onClick: cb.onAdd },
          icon("plus", 15),
          "Add server",
        ),
      ),
    ),
    tableHost,
  );

  return el("div", { className: "main-inner" }, kpis, card);
}

function metricCell(value: number | null | undefined, threshold: number): HTMLElement | string {
  if (value == null) return "—";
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

export function openProfileModal(
  existing: ServerProfile | null,
  sshAliases: string[],
  onSave: (displayName: string, alias: string) => Promise<void>,
): void {
  const nameInput = el("input", {
    className: "input",
    name: "name",
    required: true,
    maxLength: 80,
    placeholder: "e.g. Production EU",
    value: existing?.displayName ?? "",
  });
  const aliasInput = el("input", {
    className: "input",
    name: "alias",
    required: true,
    maxLength: 63,
    placeholder: "e.g. vps-prod",
    value: existing?.alias ?? "",
  });
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const saveBtn = el("button", { type: "submit", className: "btn primary" }, existing ? "Save changes" : "Add server");

  let aliasPicker: HTMLElement | null = null;
  if (!existing && sshAliases.length > 0) {
    const sel = el(
      "select",
      {
        className: "select",
        onChange: (ev: Event) => {
          const picked = (ev.currentTarget as HTMLSelectElement).value;
          if (picked) {
            aliasInput.value = picked;
            if (!nameInput.value.trim()) nameInput.value = picked;
          }
        },
      },
      el("option", { value: "" }, "Pick from ~/.ssh/config..."),
      ...sshAliases.map((a) => el("option", { value: a }, a)),
    );
    aliasPicker = el("label", { className: "field" }, "Detected ~/.ssh/config aliases", sel);
  }

  const onboarding = !existing
    ? el(
        "div",
        { className: "banner" },
        el(
          "div",
          null,
          el("strong", null, "Before connecting a new Ubuntu server:"),
          el(
            "ol",
            { style: "margin: 6px 0 0 18px; padding: 0; font-size: 12.5px; color: var(--ink-secondary);" },
            el("li", null, "Add the host alias to ", el("code", null, "~/.ssh/config"), " (Host, HostName, User, Port, IdentityFile)."),
            el("li", null, "Pin its host key in ", el("code", null, "~/.ssh/known_hosts"), " by connecting once with ", el("code", null, "ssh <alias>"), "."),
            el("li", null, "Save here and click Connect for live monitoring and optional SSH terminal; configure guided actions under Access & checks."),
          ),
        ),
      )
    : null;

  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": existing ? "Edit server profile" : "Add server" },
    el(
      "form",
      {
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          errBox.hidden = true;
          saveBtn.disabled = true;
          try {
            await onSave(nameInput.value.trim(), aliasInput.value.trim());
            dialog.close();
            dialog.remove();
          } catch (err) {
            errBox.textContent = err instanceof Error ? err.message : String(err);
            errBox.hidden = false;
          } finally {
            saveBtn.disabled = false;
          }
        },
      },
      el(
        "div",
        { className: "modal-head" },
        el("h3", null, existing ? "Edit server profile" : "Add server"),
        el("button", { type: "button", className: "icon-btn", "aria-label": "Close", onClick: () => { dialog.close(); dialog.remove(); } }, icon("close", 16)),
      ),
      el(
        "div",
        { className: "modal-body" },
        aliasPicker,
        el("label", { className: "field" }, "Server name", nameInput),
        el("label", { className: "field" }, "OpenSSH alias", aliasInput),
        onboarding,
        errBox,
      ),
      el(
        "div",
        { className: "modal-foot" },
        el("button", { type: "button", className: "btn", onClick: () => { dialog.close(); dialog.remove(); } }, "Cancel"),
        saveBtn,
      ),
    ),
  );

  dialog.addEventListener("cancel", () => dialog.remove());
  document.body.appendChild(dialog);
  dialog.showModal();
  nameInput.focus();
}
