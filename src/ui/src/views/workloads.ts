import { copyTextSafe } from "../app-actions";
import { el, formatAge, icon, statusPill } from "../dom";
import { t } from "../i18n";
import type { ServerDetailPayload, WorkloadItem, WorkloadLogs } from "../types";
import type { ContextualSlotRenderer } from "../ui-extensions";
import { renderContainersPanel, type ContainerPanelCallbacks, type ContainerPanelState } from "./containers-panel";
import { renderInlineHelp } from "./help-panel";
import { renderLiveLogsPanel, type LiveLogCallbacks, type LiveLogState } from "./live-logs-panel";

export interface WorkloadsState {
  subtab?: "all" | "containers";
  filter: string;
  search: string;
  openIds: Set<string>;
  logsByTarget: Record<string, WorkloadLogs | "loading" | string>;
}

export interface WorkloadsCallbacks {
  onSubtab?: (tab: "all" | "containers") => void;
  onFilter: (filter: string) => void;
  onSearch: (search: string) => void;
  onLoadLogs: (item: WorkloadItem) => void;
  onFollowWorkload?: (item: WorkloadItem) => void;
  onPreviewRestart: (item: WorkloadItem) => void;
  onOpenAccess?: () => void;
  renderSlot?: ContextualSlotRenderer;
  containerState?: ContainerPanelState;
  containerCb?: ContainerPanelCallbacks;
  liveLogState?: LiveLogState;
  liveLogCb?: LiveLogCallbacks;
}

export function renderWorkloadsView(
  detail: ServerDetailPayload,
  state: WorkloadsState,
  cb: WorkloadsCallbacks,
): HTMLElement {
  const { snapshot } = detail;
  const subtab = state.subtab ?? "all";
  const switcher = cb.onSubtab
    ? el(
        "div",
        { className: "tabs", role: "tablist", "aria-label": "Workload views" },
        el(
          "button",
          {
            type: "button",
            role: "tab",
            "aria-selected": String(subtab === "all"),
            className: "tab-btn",
            onClick: () => cb.onSubtab?.("all"),
          },
          t("workloads.tabAll"),
        ),
        el(
          "button",
          {
            type: "button",
            role: "tab",
            "aria-selected": String(subtab === "containers"),
            className: "tab-btn",
            onClick: () => cb.onSubtab?.("containers"),
          },
          t("workloads.tabContainers"),
        ),
      )
    : null;
  const helpBox = renderInlineHelp("workloads");
  const livePanel = cb.liveLogState && cb.liveLogCb ? renderLiveLogsPanel(cb.liveLogState, cb.liveLogCb) : null;

  if (subtab === "containers" && cb.containerState && cb.containerCb) {
    return el(
      "div",
      { className: "main-inner" },
      switcher,
      livePanel,
      helpBox,
      renderContainersPanel(
        snapshot.connection.state === "connected",
        snapshot.profile.access.interactiveShell,
        cb.containerState,
        cb.containerCb,
      ),
    );
  }

  const w = snapshot.workloads;
  if (!w) {
    return el(
      "div",
      { className: "main-inner" },
      switcher,
      helpBox,
      el(
        "div",
        { className: "card" },
        el("div", { className: "empty-state" }, el("strong", null, "No workload inventory yet"), el("p", null, "Connect this server to inspect systemd services and Docker containers.")),
      ),
    );
  }

  const canGuide = snapshot.profile.access.guidedActions && snapshot.connection.state === "connected";
  const countHeading = el("h2", null, `Workload inventory (${w.items.length})`);
  const listHost = el("div", null);

  const renderList = () => {
    const needle = state.search.trim().toLowerCase();
    const filtered = w.items.filter((item) => {
      if (state.filter !== "all" && item.kind !== state.filter) return false;
      if (
        needle &&
        !item.name.toLowerCase().includes(needle) &&
        !item.owner.toLowerCase().includes(needle) &&
        !item.id.toLowerCase().includes(needle)
      ) {
        return false;
      }
      return true;
    });
    countHeading.textContent = `Workload inventory (${filtered.length})`;
    if (filtered.length === 0) {
      listHost.replaceChildren(el("div", { className: "empty-state" }, el("strong", null, "No matching workloads")));
      return;
    }

    const items: HTMLElement[] = [];
    for (const item of filtered) {
      const tone =
        item.runtime === "running"
          ? "ok"
          : item.runtime === "failed" || item.health === "failing"
            ? "err"
            : "muted";
      const logState = state.logsByTarget[item.id];
      const logPanel = renderLogSection(item, logState, () => cb.onLoadLogs(item), snapshot.profile.id, cb.renderSlot);
      const row = el(
        "details",
        { className: "workload-row", open: logState !== undefined || state.openIds.has(item.id) },
        el(
          "summary",
          null,
          el(
            "div",
            null,
            el("strong", null, el("code", null, item.name)),
            el("div", { className: "muted" }, `${item.kind} · ${item.owner}`),
          ),
          statusPill(tone, item.runtime),
          item.kind === "container"
            ? statusPill(
                item.health === "passing" ? "ok" : item.health === "failing" ? "err" : "muted",
                item.health === "passing"
                  ? t("workloads.healthy")
                  : item.health === "failing"
                    ? t("workloads.unhealthy")
                    : item.health === "starting"
                      ? t("workloads.starting")
                      : t("workloads.noHealthcheck"),
              )
            : item.guidedRestart
              ? statusPill("accent", t("workloads.allowlisted"))
              : el("span", { className: "muted" }, t("workloads.readOnly")),
          el("span", { className: "muted" }, item.restarts != null ? `${item.restarts} restarts` : ""),
        ),
        el(
          "div",
          { className: "workload-body" },
          el("p", { className: "muted" }, item.detail),
          el(
            "div",
            { className: "row-actions" },
            item.guidedRestart && canGuide
              ? el(
                  "button",
                  { type: "button", className: "btn primary sm", onClick: () => cb.onPreviewRestart(item) },
                  "Review restart",
                )
              : null,
            el(
              "button",
              {
                type: "button",
                className: "btn sm",
                disabled: logState === "loading",
                onClick: () => cb.onLoadLogs(item),
              },
              icon("logs", 14),
              logState === "loading" ? "Loading logs..." : logState && typeof logState === "object" ? "Refresh logs (60 lines)" : "View bounded logs (60 lines)",
            ),
            cb.onFollowWorkload && snapshot.connection.state === "connected"
              ? el(
                  "button",
                  {
                    type: "button",
                    className: "btn sm",
                    onClick: () => cb.onFollowWorkload!(item),
                  },
                  "Follow live (-f)",
                )
              : null,
          ),
          logPanel,
        ),
      );
      row.addEventListener("toggle", () => {
        if (row.open) state.openIds.add(item.id);
        else state.openIds.delete(item.id);
      });
      items.push(row);
    }
    listHost.replaceChildren(...items);
  };

  const toolbar = el(
    "div",
    { className: "card-head" },
    el(
      "div",
      null,
      countHeading,
      el("div", { className: "muted" }, `systemd: ${w.systemdState} · docker: ${w.dockerState} · Observed ${formatAge(w.identity.observedAt)}`),
    ),
    el(
      "div",
      { className: "row-actions" },
      el("input", {
        id: "workloads-search",
        "data-focus-key": "workloads-search",
        type: "search",
        className: "input input-search",
        placeholder: t("workloads.searchPlaceholder"),
        title: t("workloads.searchPlaceholder"),
        "aria-label": "Search workloads",
        value: state.search,
        onInput: (ev: Event) => {
          state.search = (ev.currentTarget as HTMLInputElement).value;
          cb.onSearch(state.search);
          renderList();
        },
      }),
      el(
        "select",
        {
          className: "select",
          "aria-label": "Runtime type",
          value: state.filter,
          onChange: (ev: Event) => {
            state.filter = (ev.currentTarget as HTMLSelectElement).value;
            cb.onFilter(state.filter);
            renderList();
          },
        },
        el("option", { value: "all", selected: state.filter === "all" }, t("workloads.allRuntimes")),
        el("option", { value: "systemd", selected: state.filter === "systemd" }, "systemd"),
        el("option", { value: "container", selected: state.filter === "container" }, "Docker containers"),
      ),
    ),
  );

  renderList();

  const helperHint = snapshot.connection.state === "connected" && !detail.capabilities && cb.onOpenAccess
    ? el(
        "div",
        { className: "banner" },
        el("span", null, "Monitoring is read-only. To enable guided service restarts without storing sudo passwords, configure the root action helper."),
        el("button", { type: "button", className: "btn sm", onClick: cb.onOpenAccess }, "Open helper setup"),
      )
    : null;

  return el("div", { className: "main-inner" }, switcher, livePanel, helperHint, el("section", { className: "card" }, toolbar, listHost), helpBox);
}

function renderLogSection(
  item: WorkloadItem,
  state: WorkloadLogs | "loading" | string | undefined,
  onReload: () => void,
  serverId: string,
  renderSlot?: ContextualSlotRenderer,
): HTMLElement | null {
  if (!state) return null;
  if (state === "loading") {
    return el("div", { className: "muted", role: "status" }, `Reading bounded logs for ${item.name}...`);
  }
  if (typeof state === "string") {
    return el("div", { className: "banner err", role: "alert" }, state);
  }
  const text = state.lines.length > 0 ? state.lines.join("\n") : "(No recent log lines returned.)";
  const contextSlot = renderSlot
    ? renderSlot(() => ({
        surface: "workload-logs",
        serverId,
        targetKind: item.kind === "container" ? "container" : "systemd",
        targetName: item.name,
        source: state.source,
        lines: state.lines,
      }))
    : null;
  return el(
    "div",
    { style: "display:flex;flex-direction:column;gap:6px;" },
    el(
      "div",
      { className: "card-head" },
      el("span", { className: "muted" }, `${state.source} · ${state.lines.length} lines · ${formatAge(state.observedAt)}`),
      el(
        "div",
        { className: "row-actions" },
        (() => {
          const lbl = el("span", null, t("common.copy"));
          return el(
            "button",
            {
              type: "button",
              className: "btn ghost sm",
              onClick: () => {
                void copyTextSafe(text).then((ok) => { if (ok) lbl.textContent = t("common.copied"); });
              },
            },
            icon("copy", 13),
            lbl,
          );
        })(),
        el("button", { type: "button", className: "btn ghost sm", onClick: onReload }, icon("refresh", 13), t("common.reload")),
      ),
    ),
    el("pre", { className: "log-box" }, text),
    contextSlot,
  );
}
