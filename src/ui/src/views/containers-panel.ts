import { copyTextSafe } from "../app-actions";
import { el, formatAge, icon, statusPill } from "../dom";
import { t } from "../i18n";
import type { ContainerInspect, ContainerInventory, ContainerLogs } from "../types";

export type ContainerSubTab = "containers" | "stacks" | "images" | "volumes" | "networks";

export interface ContainerPanelState {
  tab: ContainerSubTab;
  search: string;
  inventory: ContainerInventory | null;
  loading: boolean;
  busyId: string | null;
  confirmKey: string | null;
  inspect: ContainerInspect | null;
  logs: ContainerLogs | null;
  logsTail: number;
  logsTimestamps: boolean;
  logsSearch: string;
}

export interface ContainerPanelCallbacks {
  isProd?: boolean;
  onRefresh: () => void;
  onTabChange: (tab: ContainerSubTab) => void;
  onInspect: (runtime: string, id: string) => void;
  onLogs: (runtime: string, id: string, tail: number, timestamps: boolean) => void;
  onFollowLogs?: (runtime: string, id: string) => void;
  onAction: (runtime: string, id: string, action: "start" | "stop" | "restart" | "pause" | "unpause" | "rm") => Promise<void>;
  onComposeAction?: (runtime: string, project: string, action: "up" | "restart" | "down", workingDir?: string | null) => Promise<void>;
  onExec: (runtime: string, id: string) => void;
  onCloseDrawer: () => void;
  onConfirmKey: (key: string | null) => void;
}

export function createInitialContainerState(): ContainerPanelState {
  return {
    tab: "containers",
    search: "",
    inventory: null,
    loading: false,
    busyId: null,
    confirmKey: null,
    inspect: null,
    logs: null,
    logsTail: 120,
    logsTimestamps: true,
    logsSearch: "",
  };
}

export function renderContainersPanel(
  connected: boolean,
  interactiveShell: boolean,
  state: ContainerPanelState,
  cb: ContainerPanelCallbacks,
): HTMLElement {
  if (!connected) {
    return el("div", { className: "card" }, el("div", { className: "empty-state" }, el("strong", null, "Server disconnected"), el("p", null, "Connect this server to manage Docker & Podman containers, stacks, images, volumes, and networks.")));
  }

  const inv = state.inventory;
  const header = el(
    "div",
    { className: "card-head" },
    el(
      "div",
      null,
      el("h2", null, "Docker & Podman runtime"),
      el("div", { className: "muted" }, inv ? `Runtimes: ${inv.runtimes.length ? inv.runtimes.join(", ") : "none detected"} · Observed ${formatAge(inv.observedAt)}` : "Portainer / Podman Desktop style single-host manager"),
    ),
    el(
      "div",
      { className: "row-actions" },
      ...(inv?.runtimes ?? []).map((rt) => statusPill("ok", rt)),
      el("button", { type: "button", className: "btn sm", disabled: state.loading, onClick: cb.onRefresh }, icon("refresh", 14), state.loading ? "Refreshing..." : "Refresh runtimes"),
    ),
  );

  if (!inv) {
    return el("section", { className: "card" }, header, el("p", { className: "muted" }, state.loading ? "Inspecting Docker & Podman runtimes..." : "Click Refresh runtimes to load containers, stacks, images, volumes, and networks."));
  }

  const subTabs: [ContainerSubTab, string, number][] = [
    ["containers", "Containers", inv.containers.length],
    ["stacks", "Compose stacks", inv.stacks.length],
    ["images", "Images", inv.images.length],
    ["volumes", "Volumes", inv.volumes.length],
    ["networks", "Networks", inv.networks.length],
  ];
  const filterIn = el("input", {
    id: "containers-search",
    "data-focus-key": "containers-search",
    type: "search",
    className: "input input-search",
    placeholder: "Filter containers or stacks...",
    title: "Filter containers or stacks...",
    "aria-label": "Filter containers",
    value: state.search,
    onInput: () => {
      state.search = filterIn.value;
      renderBody();
    },
  });
  const bodyHost = el("div", null);

  function renderBody(): void {
    const q = state.search.trim().toLowerCase();
    if (state.tab === "containers") {
      const rows = inv!.containers.filter((c) => !q || c.name.toLowerCase().includes(q) || c.image.toLowerCase().includes(q) || c.composeProject.toLowerCase().includes(q));
      if (rows.length === 0) {
        bodyHost.replaceChildren(el("p", { className: "muted" }, "No matching containers found."));
        return;
      }
      bodyHost.replaceChildren(
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Container"), el("th", null, "Image"), el("th", null, "State"), el("th", null, "Ports"), el("th", null, "Actions"))),
            el(
              "tbody",
              null,
              ...rows.map((c) => {
                const running = c.state === "running";
                const paused = c.state === "paused";
                const disabled = !interactiveShell || state.busyId === c.id;
                const stopKey = `stop:${c.runtime}:${c.id}`;
                const rmKey = `rm:${c.runtime}:${c.id}`;
                return el(
                  "tr",
                  null,
                  el("td", null, el("strong", null, el("code", null, c.name)), el("div", { className: "muted" }, `${c.runtime}${c.composeProject ? ` · ${c.composeProject}` : ""}`)),
                  el("td", null, el("code", null, c.image)),
                  el("td", null, statusPill(running ? "ok" : paused ? "warn" : "muted", c.state), el("div", { className: "muted" }, c.status)),
                  el("td", { className: "muted" }, c.ports || "-"),
                  el(
                    "td",
                    null,
                    el(
                      "div",
                      { className: "row-actions" },
                      !running && !paused ? el("button", { type: "button", className: "btn primary sm", disabled, onClick: () => { void cb.onAction(c.runtime, c.id, "start"); } }, "Start") : null,
                      running
                        ? state.confirmKey === stopKey
                          ? el("button", { type: "button", className: "btn danger sm", disabled, onClick: () => { void cb.onAction(c.runtime, c.id, "stop"); } }, cb.isProd ? "Confirm stop (Production)" : "Confirm stop")
                          : el("button", { type: "button", className: "btn sm", disabled, onClick: () => cb.onConfirmKey(stopKey) }, "Stop")
                        : null,
                      running ? el("button", { type: "button", className: "btn sm", disabled, onClick: () => { void cb.onAction(c.runtime, c.id, "restart"); } }, "Restart") : null,
                      running ? el("button", { type: "button", className: "btn sm", disabled, onClick: () => { void cb.onAction(c.runtime, c.id, "pause"); } }, "Pause") : null,
                      paused ? el("button", { type: "button", className: "btn primary sm", disabled, onClick: () => { void cb.onAction(c.runtime, c.id, "unpause"); } }, "Unpause") : null,
                      !running
                        ? state.confirmKey === rmKey
                          ? el("button", { type: "button", className: "btn danger sm", disabled, onClick: () => { void cb.onAction(c.runtime, c.id, "rm"); } }, cb.isProd ? "Confirm remove (Production)" : "Confirm remove")
                          : el("button", { type: "button", className: "btn danger sm", disabled, onClick: () => cb.onConfirmKey(rmKey) }, "Remove")
                        : null,
                      el("button", { type: "button", className: "btn sm", onClick: () => cb.onInspect(c.runtime, c.id) }, t("common.inspect")),
                      el("button", { type: "button", className: "btn sm", onClick: () => cb.onLogs(c.runtime, c.id, state.logsTail, state.logsTimestamps) }, t("common.logs")),
                      cb.onFollowLogs ? el("button", { type: "button", className: "btn sm", onClick: () => cb.onFollowLogs!(c.runtime, c.id) }, "Follow (-f)") : null,
                      running ? el("button", { type: "button", className: "btn sm", disabled: !interactiveShell, onClick: () => cb.onExec(c.runtime, c.id) }, "Exec shell") : null,
                    ),
                  ),
                );
              }),
            ),
          ),
        ),
      );
      return;
    }

    if (state.tab === "stacks") {
      const stacks = inv!.stacks.filter((s) => !q || s.name.toLowerCase().includes(q));
      const hasExternal = stacks.some((s) => Boolean(s.externalManager));
      const nodes: HTMLElement[] = [];
      if (cb.isProd) {
        nodes.push(el("div", { className: "banner warn", style: "margin-bottom:10px;" }, "Production server: verify Compose stack impact before running Down or Restart."));
      }
      if (hasExternal) {
        nodes.push(el("div", { className: "banner warn", style: "margin-bottom:10px;", role: "note" }, "Externally managed stacks (such as Coolify) detected. Manual Compose changes here may be reconciled or overwritten by the external orchestrator."));
      }
      nodes.push(
        stacks.length === 0
          ? el("p", { className: "muted" }, "No Compose stacks detected.")
          : el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Stack"), el("th", null, "Runtime"), el("th", null, "Services"), el("th", null, "Status"), el("th", null, "Actions"))),
                el(
                  "tbody",
                  null,
                  ...stacks.map((s) => {
                    const busyKey = `compose:${s.runtime}:${s.name}`;
                    const downKey = `compose-down:${s.runtime}:${s.name}`;
                    const disabled = !interactiveShell || state.busyId === busyKey || !cb.onComposeAction;
                    return el(
                      "tr",
                      null,
                      el(
                        "td",
                        null,
                        el("div", { className: "row-actions" }, el("strong", null, s.name), s.externalManager ? statusPill("warn", `Managed by ${s.externalManager}`) : null),
                        s.workingDir ? el("div", { className: "muted" }, el("code", null, s.workingDir)) : null,
                      ),
                      el("td", null, el("code", null, s.runtime)),
                      el("td", null, `${s.running}/${s.services} running`),
                      el("td", null, statusPill(s.status === "running" ? "ok" : s.status === "partial" ? "warn" : "muted", s.status)),
                      el(
                        "td",
                        null,
                        el(
                          "div",
                          { className: "row-actions" },
                          el("button", { type: "button", className: "btn primary sm", disabled, onClick: () => { void cb.onComposeAction?.(s.runtime, s.name, "up", s.workingDir); } }, "Up"),
                          el("button", { type: "button", className: "btn sm", disabled, onClick: () => { void cb.onComposeAction?.(s.runtime, s.name, "restart", s.workingDir); } }, "Restart"),
                          state.confirmKey === downKey
                            ? el("button", { type: "button", className: "btn danger sm", disabled, onClick: () => { void cb.onComposeAction?.(s.runtime, s.name, "down", s.workingDir); } }, cb.isProd ? "Confirm down (Production)" : "Confirm down")
                            : el("button", { type: "button", className: "btn danger sm", disabled, onClick: () => cb.onConfirmKey(downKey) }, "Down"),
                        ),
                      ),
                    );
                  }),
                ),
              ),
            ),
      );
      bodyHost.replaceChildren(...nodes);
      return;
    }

    if (state.tab === "images") {
      const imgs = inv!.images.filter((i) => !q || i.repository.toLowerCase().includes(q) || i.tag.toLowerCase().includes(q));
      bodyHost.replaceChildren(
        imgs.length === 0
          ? el("p", { className: "muted" }, "No images found.")
          : el("div", { className: "table-wrap" }, el("table", { className: "data-table" }, el("thead", null, el("tr", null, el("th", null, "Repository"), el("th", null, "Tag"), el("th", null, "Size"), el("th", null, "Runtime"))), el("tbody", null, ...imgs.map((i) => el("tr", null, el("td", null, el("code", null, i.repository)), el("td", null, el("code", null, i.tag)), el("td", null, i.size), el("td", { className: "muted" }, i.runtime)))))),
      );
      return;
    }

    if (state.tab === "volumes") {
      const vols = inv!.volumes.filter((v) => !q || v.name.toLowerCase().includes(q));
      bodyHost.replaceChildren(
        vols.length === 0
          ? el("p", { className: "muted" }, "No volumes found.")
          : el("div", { className: "table-wrap" }, el("table", { className: "data-table" }, el("thead", null, el("tr", null, el("th", null, "Volume"), el("th", null, "Driver"), el("th", null, "Mountpoint"), el("th", null, "Runtime"))), el("tbody", null, ...vols.map((v) => el("tr", null, el("td", null, el("code", null, v.name)), el("td", null, v.driver), el("td", { className: "muted" }, el("code", null, v.mountpoint)), el("td", { className: "muted" }, v.runtime)))))),
      );
      return;
    }

    const nets = inv!.networks.filter((n) => !q || n.name.toLowerCase().includes(q));
    bodyHost.replaceChildren(
      nets.length === 0
        ? el("p", { className: "muted" }, "No networks found.")
        : el("div", { className: "table-wrap" }, el("table", { className: "data-table" }, el("thead", null, el("tr", null, el("th", null, "Network"), el("th", null, "Driver"), el("th", null, "Scope"), el("th", null, "Runtime"))), el("tbody", null, ...nets.map((n) => el("tr", null, el("td", null, el("code", null, n.name)), el("td", null, n.driver), el("td", { className: "muted" }, n.scope), el("td", { className: "muted" }, n.runtime)))))),
    );
  }

  renderBody();

  const inspectDrawer = state.inspect
    ? el(
        "section",
        { className: "card" },
        el("div", { className: "card-head" }, el("div", null, el("h3", null, `Inspect: ${state.inspect.name} (${state.inspect.runtime})`), el("div", { className: "muted" }, `Image ${state.inspect.image} · Restart ${state.inspect.restartPolicy || "none"}`)), el("button", { type: "button", className: "btn ghost sm", onClick: cb.onCloseDrawer }, t("common.close"))),
        el("dl", { className: "kv-list" },
          el("div", { className: "kv-row" }, el("dt", null, "Ports"), el("dd", null, state.inspect.ports.join(", ") || "-")),
          el("div", { className: "kv-row" }, el("dt", null, "Networks"), el("dd", null, state.inspect.networks.join(", ") || "-")),
          el("div", { className: "kv-row" }, el("dt", null, "Mounts"), el("dd", null, el("code", null, state.inspect.mounts.join(" | ") || "-"))),
        ),
        el("div", { className: "muted", style: "margin-top:8px;" }, "Environment (secret keys auto-redacted):"),
        el("pre", { className: "log-box", style: "margin-top:6px;max-height:180px;" }, state.inspect.env.join("\n") || "(none)"),
      )
    : null;

  let logsDrawer: HTMLElement | null = null;
  if (state.logs) {
    const l = state.logs;
    const pre = el("pre", { className: "log-box" });
    const logSearchIn = el("input", {
      type: "search",
      className: "input input-search",
      placeholder: "Filter log lines...",
      title: "Filter log lines...",
      "aria-label": "Filter container log lines",
      value: state.logsSearch,
      onInput: () => { state.logsSearch = logSearchIn.value; renderLogLines(); },
    });
    const logCopyLbl = el("span", null, t("common.copy"));
    const renderLogLines = () => {
      const needle = state.logsSearch.trim().toLowerCase();
      const filtered = needle ? l.lines.filter((line) => line.toLowerCase().includes(needle)) : l.lines;
      pre.textContent = filtered.length > 0 ? filtered.join("\n") : "(No matching log lines)";
    };
    renderLogLines();
    logsDrawer = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", null, el("h3", null, `Container logs: ${l.containerId} (${l.runtime})`), el("div", { className: "muted" }, `Tail ${l.tail} lines · ${formatAge(l.observedAt)}`)),
        el(
          "div",
          { className: "row-actions" },
          logSearchIn,
          el("select", { className: "select", "aria-label": "Tail lines", onChange: (ev: Event) => { state.logsTail = Number((ev.currentTarget as HTMLSelectElement).value); cb.onLogs(l.runtime, l.containerId, state.logsTail, state.logsTimestamps); } }, ...[60, 120, 200, 500].map((n) => el("option", { value: n, selected: state.logsTail === n }, `${n} lines`))),
          el("button", { type: "button", className: "btn sm", onClick: () => { void copyTextSafe(l.lines.join("\n")).then((ok) => { if (ok) logCopyLbl.textContent = t("common.copied"); }); } }, icon("copy", 13), logCopyLbl),
          el("button", { type: "button", className: "btn sm", onClick: () => cb.onLogs(l.runtime, l.containerId, state.logsTail, state.logsTimestamps) }, icon("refresh", 13), t("common.reload")),
          el("button", { type: "button", className: "btn ghost sm", onClick: cb.onCloseDrawer }, t("common.close")),
        ),
      ),
      pre,
    );
  }

  return el(
    "div",
    { className: "main-inner" },
    !interactiveShell ? el("div", { className: "banner" }, "Container Start/Stop/Restart/Remove and Exec shell require Interactive shell permission under Access & checks.") : null,
    el(
      "section",
      { className: "card" },
      header,
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "tabs" }, ...subTabs.map(([id, label, count]) => el("button", { type: "button", className: "tab-btn", "aria-pressed": state.tab === id ? "true" : "false", onClick: () => cb.onTabChange(id) }, label, el("span", { className: "tab-count" }, String(count))))),
        filterIn,
      ),
      bodyHost,
    ),
    inspectDrawer,
    logsDrawer,
  );
}
