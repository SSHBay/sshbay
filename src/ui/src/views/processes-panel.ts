import { el, statusPill } from "../dom";
import { t } from "../i18n";
import type { ProcessDetail, ProcessStat } from "../types";

export interface ProcessPanelState {
  filter: string;
  sort: "cpu" | "mem" | "pid" | "user";
  inspectingPid: number | null;
  detail: ProcessDetail | null;
  loading: boolean;
  busy: boolean;
  confirmKillPid: number | null;
}

export interface ProcessPanelCallbacks {
  isProd?: boolean;
  onFilterChange: (filter: string) => void;
  onSortChange: (sort: ProcessPanelState["sort"]) => void;
  onInspect: (pid: number) => void;
  onCloseInspect: () => void;
  onSignal: (pid: number, action: "term" | "hup" | "kill" | "renice", niceValue?: number) => Promise<void>;
  onConfirmKillPid: (pid: number | null) => void;
}

export function createInitialProcessState(): ProcessPanelState {
  return { filter: "", sort: "cpu", inspectingPid: null, detail: null, loading: false, busy: false, confirmKillPid: null };
}

export function renderProcessesPanel(
  procs: ProcessStat[],
  interactiveShell: boolean,
  state: ProcessPanelState,
  cb: ProcessPanelCallbacks,
): HTMLElement {
  const tableHost = el("div", null);
  const filterIn = el("input", {
    type: "search",
    className: "input input-search",
    placeholder: t("network.filterProcesses"),
    title: t("network.filterProcesses"),
    "aria-label": "Filter processes",
    value: state.filter,
    onInput: () => {
      state.filter = filterIn.value;
      cb.onFilterChange(state.filter);
      renderTable();
    },
  });
  const sortSel = el(
    "select",
    {
      className: "select",
      "aria-label": "Sort processes",
      onChange: () => {
        state.sort = sortSel.value as ProcessPanelState["sort"];
        cb.onSortChange(state.sort);
        renderTable();
      },
    },
    el("option", { value: "cpu", selected: state.sort === "cpu" }, "Sort: CPU %"),
    el("option", { value: "mem", selected: state.sort === "mem" }, "Sort: Memory %"),
    el("option", { value: "pid", selected: state.sort === "pid" }, "Sort: PID"),
    el("option", { value: "user", selected: state.sort === "user" }, "Sort: User"),
  );

  function renderTable(): void {
    const needle = state.filter.trim().toLowerCase();
    const list = procs
      .filter((p) => !needle || p.command.toLowerCase().includes(needle) || p.user.toLowerCase().includes(needle) || String(p.pid).includes(needle))
      .slice()
      .sort((a, b) => {
        if (state.sort === "mem") return b.memPercent - a.memPercent;
        if (state.sort === "pid") return a.pid - b.pid;
        if (state.sort === "user") return a.user.localeCompare(b.user);
        return b.cpuPercent - a.cpuPercent;
      });

    if (list.length === 0) {
      tableHost.replaceChildren(el("p", { className: "muted" }, "No matching processes."));
      return;
    }

    tableHost.replaceChildren(
      el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
          el("thead", null, el("tr", null, el("th", null, "PID"), el("th", null, "Command"), el("th", null, "User"), el("th", null, "CPU"), el("th", null, "Mem"), el("th", null, el("span", { className: "sr-only" }, "Actions")))),
          el(
            "tbody",
            null,
            ...list.map((p) =>
              el(
                "tr",
                null,
                el("td", null, el("code", null, String(p.pid))),
                el("td", null, el("code", null, p.command)),
                el("td", { className: "muted" }, p.user),
                el("td", null, `${p.cpuPercent.toFixed(1)}%`),
                el("td", null, `${p.memPercent.toFixed(1)}%`),
                el(
                  "td",
                  null,
                  el(
                    "button",
                    {
                      type: "button",
                      className: state.inspectingPid === p.pid ? "btn primary sm" : "btn sm",
                      "aria-label": `Inspect PID ${p.pid} ${p.command}`,
                      onClick: () => cb.onInspect(p.pid),
                    },
                    t("common.inspect"),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  renderTable();

  let detailBox: HTMLElement | null = null;
  if (state.loading) {
    detailBox = el("div", { className: "banner", role: "status" }, `Inspecting PID ${state.inspectingPid}...`);
  } else if (state.detail) {
    const d = state.detail;
    const confirmingKill = state.confirmKillPid === d.pid;
    const actionDisabled = !interactiveShell || d.protected || state.busy;
    detailBox = el(
      "div",
      { className: "card", style: "background:var(--surface);padding:12px 14px;" },
      el(
        "div",
        { className: "card-head" },
        el("div", null, el("strong", null, `PID ${d.pid} - ${d.command}`), el("div", { className: "muted" }, `PPID ${d.ppid} · User ${d.user} · State ${d.state} · RSS ${Math.round(d.rssKb / 1024)} MiB · Up ${d.elapsed}`)),
        el("div", { className: "row-actions" },
          d.protected ? statusPill("warn", "Protected") : statusPill("ok", "Signalable"),
          el("button", { type: "button", className: "btn ghost sm", onClick: cb.onCloseInspect }, t("common.close")),
        ),
      ),
      el("pre", { className: "command-box" }, d.cmdline || d.command),
      d.cgroup ? el("div", { className: "muted", style: "margin-top:6px;" }, `cgroup: ${d.cgroup}`) : null,
      d.sockets.length > 0 ? el("pre", { className: "log-box", style: "margin-top:8px;max-height:110px;" }, d.sockets.join("\n")) : null,
      d.protectedReason
        ? el("div", { className: "banner warn", style: "margin-top:10px;" }, d.protectedReason)
        : !interactiveShell
          ? el("div", { className: "banner", style: "margin-top:10px;" }, "Enable Interactive shell under Access & checks to send signals or renice processes.")
          : null,
      el(
        "div",
        { className: "row-actions", style: "margin-top:10px;" },
        el("button", { type: "button", className: "btn sm", disabled: actionDisabled, onClick: () => { void cb.onSignal(d.pid, "term"); } }, "Send SIGTERM"),
        el("button", { type: "button", className: "btn sm", disabled: actionDisabled, onClick: () => { void cb.onSignal(d.pid, "hup"); } }, "Reload (SIGHUP)"),
        el("button", { type: "button", className: "btn sm", disabled: actionDisabled, onClick: () => { void cb.onSignal(d.pid, "renice", 5); } }, "Renice +5"),
        confirmingKill
          ? el(
              "span",
              { className: "row-actions" },
              el("button", { type: "button", className: "btn danger sm", disabled: actionDisabled, onClick: () => { void cb.onSignal(d.pid, "kill"); } }, cb.isProd ? "Confirm SIGKILL (Production)" : "Confirm SIGKILL"),
              el("button", { type: "button", className: "btn ghost sm", onClick: () => cb.onConfirmKillPid(null) }, t("common.cancel")),
            )
          : el("button", { type: "button", className: "btn danger sm", disabled: actionDisabled, onClick: () => cb.onConfirmKillPid(d.pid) }, "Force SIGKILL"),
      ),
    );
  }

  return el(
    "div",
    { className: "card", style: "background:var(--surface-subtle);padding:12px 14px;" },
    el(
      "div",
      { className: "card-head" },
      el("h3", null, `${t("network.processes")} (${procs.length})`),
      el("div", { className: "row-actions" }, filterIn, sortSel),
    ),
    tableHost,
    detailBox,
  );
}
