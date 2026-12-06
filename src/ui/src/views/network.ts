import {
  createNamedSlotGroup,
  renderFindingsStack,
  type DiagnosticJumpTarget,
  type DiagnosticSlotSpec,
} from "../diagnostic-cards";
import { buildNetworkPostureFindings } from "../diagnostic-nav";
import { el, formatAge, icon, statusPill } from "../dom";
import { matchesNetworkPortFilter } from "../focus-target-nav";
import { t } from "../i18n";
import type { HostDiagnostics, TunnelInfo, TunnelMode, TunnelPreset } from "../types";
import type { ContextualSlotRenderer } from "../ui-extensions";
import { renderInlineHelp } from "./help-panel";
import { renderProcessesPanel, type ProcessPanelCallbacks, type ProcessPanelState } from "./processes-panel";

export interface NetworkDiagOptions {
  serverId?: string | null;
  onJump?: (target: DiagnosticJumpTarget) => void;
  renderSlot?: ContextualSlotRenderer;
  portFilter?: string;
  onPortFilter?: (value: string) => void;
}

const NETWORK_DIAG_SLOTS = (): DiagnosticSlotSpec[] => [
  { id: "posture", label: t("diag.slotPosture"), pendingHint: t("diag.pendingCheck") },
  { id: "sockets", label: t("diag.slotSockets"), pendingHint: t("diag.pendingCheck") },
  { id: "processes", label: t("diag.slotProcesses"), pendingHint: t("diag.pendingCheck") },
  { id: "containers", label: t("diag.slotContainers"), pendingHint: t("diag.pendingCheck") },
];

export interface NetworkCallbacks {
  onRefreshDiag: () => void;
  onStartTunnel: (localPort: number, remoteHost: string, remotePort: number, label: string, mode: TunnelMode) => Promise<void>;
  onStopTunnel: (tunnelId: string) => Promise<void>;
  onSavePreset: (localPort: number, remoteHost: string, remotePort: number, label: string, mode: TunnelMode) => Promise<void>;
  onDeletePreset: (presetId: string) => Promise<void>;
}

function modeBadge(mode?: TunnelMode): string {
  return mode === "remote" ? "-R Remote" : mode === "dynamic" ? "-D SOCKS5" : "-L Local";
}

function formatPresetEndpoints(p: { mode?: TunnelMode; bindHost?: string; localPort: number; remoteHost: string; remotePort: number }): [string, string] {
  const bind = p.bindHost || "127.0.0.1";
  if (p.mode === "dynamic") return [`${bind}:${p.localPort}`, "SOCKS5 proxy"];
  if (p.mode === "remote") return [`local ${p.remoteHost}:${p.localPort}`, `remote 127.0.0.1:${p.remotePort}`];
  return [`${bind}:${p.localPort}`, `${p.remoteHost}:${p.remotePort}`];
}

function exportPresetsJson(presets: TunnelPreset[]): void {
  const clean = presets.map((p) => ({
    label: p.label,
    mode: p.mode ?? "local",
    localPort: p.localPort,
    remoteHost: p.remoteHost,
    remotePort: p.remotePort,
  }));
  const blob = new Blob([JSON.stringify(clean, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "sshbay-tunnel-presets.json";
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderPresetsCard(connected: boolean, tunnels: TunnelInfo[], presets: TunnelPreset[], cb: NetworkCallbacks): HTMLElement {
  const err = el("div", { className: "banner err", role: "alert", hidden: true });
  const guard = async (job: () => Promise<void>): Promise<void> => {
    err.hidden = true;
    try { await job(); } catch (e) { err.textContent = e instanceof Error ? e.message : String(e); err.hidden = false; }
  };
  const fileIn = el("input", {
    type: "file",
    accept: "application/json,.json",
    hidden: true,
    onChange: () => {
      const f = fileIn.files?.[0];
      fileIn.value = "";
      if (!f) return;
      void guard(async () => {
        const parsed: unknown = JSON.parse(await f.text());
        if (!Array.isArray(parsed)) throw new Error("Expected a JSON array of tunnel presets.");
        for (const item of parsed.slice(0, 32)) {
          if (!item || typeof item !== "object") continue;
          const rec = item as Record<string, unknown>;
          const mRaw = String(rec.mode ?? "local").toLowerCase();
          const mode: TunnelMode = mRaw === "remote" || mRaw === "dynamic" ? mRaw : "local";
          await cb.onSavePreset(Number(rec.localPort ?? 0), String(rec.remoteHost ?? "127.0.0.1"), Number(rec.remotePort ?? 0), String(rec.label ?? ""), mode);
        }
      });
    },
  });
  const rows = presets.map((p) => {
    const mode: TunnelMode = p.mode === "remote" || p.mode === "dynamic" ? p.mode : "local";
    const [srcCol, dstCol] = formatPresetEndpoints(p);
    const active = tunnels.find((t) => (t.mode ?? "local") === mode && (t.bindHost ?? "127.0.0.1") === "127.0.0.1" && t.localPort === p.localPort && t.remotePort === p.remotePort);
    const toggle = active
      ? el("button", { type: "button", className: "btn danger sm", "aria-label": `Stop preset ${p.label}`, onClick: () => { void guard(() => cb.onStopTunnel(active.id)); } }, "Stop")
      : el("button", { type: "button", className: "btn primary sm", "aria-label": `Start preset ${p.label}`, disabled: !connected, onClick: () => { void guard(() => cb.onStartTunnel(p.localPort, p.remoteHost, p.remotePort, p.label, mode)); } }, "Start");
    return el(
      "tr",
      null,
      el("td", null, el("strong", null, p.label), el("div", { className: "muted" }, el("code", null, modeBadge(mode)))),
      el("td", null, el("code", null, srcCol)),
      el("td", null, el("code", null, dstCol)),
      el("td", null, active ? statusPill("ok", "Active") : statusPill("muted", "Stopped")),
      el("td", null, el("div", { className: "row-actions" }, toggle, el("button", { type: "button", className: "btn ghost sm", "aria-label": `Delete preset ${p.label}`, onClick: () => { void guard(() => cb.onDeletePreset(p.id)); } }, "Delete"))),
    );
  });
  return el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("div", null, el("h2", null, `Saved tunnel presets (${presets.length})`), el("div", { className: "muted" }, connected ? "Start favourite forwards in one click or export/import JSON." : "Connect this server to start a preset.")),
      el(
        "div",
        { className: "row-actions" },
        presets.length > 0 ? el("button", { type: "button", className: "btn sm", onClick: () => exportPresetsJson(presets) }, "Export JSON") : null,
        el("button", { type: "button", className: "btn sm", onClick: () => fileIn.click() }, "Import JSON"),
        statusPill("ok", "Loopback only"),
      ),
    ),
    fileIn,
    presets.length > 0
      ? el("div", { className: "table-wrap" }, el("table", { className: "data-table" }, el("thead", null, el("tr", null, el("th", null, "Preset"), el("th", null, "Local"), el("th", null, "Remote"), el("th", null, "Status"), el("th", null, el("span", { className: "sr-only" }, "Actions")))), el("tbody", null, ...rows)))
      : el("p", { className: "muted" }, "No saved tunnel presets for this server yet."),
    err,
  );
}

export function renderNetworkView(
  connected: boolean,
  interactiveShell: boolean,
  diag: HostDiagnostics | null,
  diagLoading: boolean,
  tunnels: TunnelInfo[],
  presets: TunnelPreset[],
  procState: ProcessPanelState,
  cb: NetworkCallbacks,
  procCb: ProcessPanelCallbacks,
  extraHeaderAction?: HTMLElement | null,
  extraBottomCard?: HTMLElement | null,
  rdpCard?: HTMLElement | null,
  diagOpts?: NetworkDiagOptions,
): HTMLElement {
  const helpBox = renderInlineHelp("network");
  if (!connected) {
    return el(
      "div",
      { className: "main-inner" },
      helpBox,
      el("section", { className: "card" }, el("div", { className: "empty-state" }, el("strong", null, "Server disconnected"), el("p", null, "Connect this server to inspect listening ports, live processes, Docker stats, and manage SSH tunnels."))),
      presets.length > 0 ? renderPresetsCard(false, tunnels, presets, cb) : null,
      rdpCard ?? null,
    );
  }

  const modeSel = el(
    "select",
    { className: "select", "aria-label": "Tunnel mode", style: "width:165px;" },
    el("option", { value: "local" }, "Local (-L)"),
    el("option", { value: "remote" }, "Remote (-R)"),
    el("option", { value: "dynamic" }, "Dynamic SOCKS5 (-D)"),
  );
  const localIn = el("input", { className: "input", type: "number", min: "1", max: "65535", placeholder: "Local port (e.g. 15432)", title: "Local port on Windows", "aria-label": "Local port", style: "width:175px;" });
  const rHostIn = el("input", { className: "input", value: "127.0.0.1", placeholder: "127.0.0.1", title: "Target host (127.0.0.1)", "aria-label": "Remote host", style: "width:140px;" });
  const rPortIn = el("input", { className: "input", type: "number", min: "1", max: "65535", placeholder: "Remote port (e.g. 5432)", title: "Remote service port", "aria-label": "Remote port", style: "width:175px;" });
  const labelIn = el("input", { className: "input", placeholder: "Label (e.g. Postgres)", title: "Human label for tunnel", "aria-label": "Tunnel label", maxLength: 60, style: "width:160px;" });
  modeSel.addEventListener("change", () => {
    const mode = modeSel.value as TunnelMode;
    const isDyn = mode === "dynamic";
    rHostIn.disabled = isDyn;
    rPortIn.disabled = isDyn;
    localIn.placeholder = isDyn ? "SOCKS5 port (e.g. 1080)" : mode === "remote" ? "Local target port" : "Local port (e.g. 15432)";
    rHostIn.placeholder = "127.0.0.1";
    rPortIn.placeholder = mode === "remote" ? "Remote bind port (>=1024)" : "Remote port (e.g. 5432)";
  });
  const tunnelErr = el("div", { className: "banner err", role: "alert", hidden: true });
  const readMode = (): TunnelMode => (modeSel.value === "remote" || modeSel.value === "dynamic" ? modeSel.value : "local");
  const savePreset = async (): Promise<void> => {
    tunnelErr.hidden = true;
    try {
      const mode = readMode();
      await cb.onSavePreset(Number(localIn.value), mode === "dynamic" ? "socks5" : rHostIn.value.trim(), mode === "dynamic" ? 0 : Number(rPortIn.value), labelIn.value.trim(), mode);
      localIn.value = "";
      rPortIn.value = "";
      labelIn.value = "";
    } catch (err) {
      tunnelErr.textContent = err instanceof Error ? err.message : String(err);
      tunnelErr.hidden = false;
    }
  };

  const tunnelsCard = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("div", null, el("h2", null, `${t("network.tunnels")} (${tunnels.length})`), el("div", { className: "muted" }, "Loopback-only (-L, -R, or SOCKS5 -D) over pinned OpenSSH with local port-conflict preflight.")),
      el("div", { className: "row-actions" }, statusPill("ok", "Loopback only"), extraHeaderAction ?? null),
    ),
    tunnels.length > 0
      ? el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Tunnel"), el("th", null, "Local"), el("th", null, "Remote"), el("th", null, "Status"), el("th", null, el("span", { className: "sr-only" }, "Actions")))),
            el(
              "tbody",
              null,
              ...tunnels.map((t) => {
                const [srcCol, dstCol] = formatPresetEndpoints(t);
                return el(
                  "tr",
                  null,
                  el("td", null, el("strong", null, t.label), el("div", { className: "muted" }, el("code", null, modeBadge(t.mode)))),
                  el("td", null, el("code", null, srcCol)),
                  el("td", null, el("code", null, dstCol)),
                  el("td", null, statusPill("ok", "Active")),
                  el("td", null, el("button", { type: "button", className: "btn danger sm", onClick: () => { void cb.onStopTunnel(t.id); } }, "Stop")),
                );
              }),
            ),
          ),
        )
      : el("p", { className: "muted" }, "No active SSH tunnels for this server."),
    el(
      "form",
      {
        className: "row-actions",
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          tunnelErr.hidden = true;
          try {
            const mode = readMode();
            await cb.onStartTunnel(Number(localIn.value), mode === "dynamic" ? "socks5" : rHostIn.value.trim(), mode === "dynamic" ? 0 : Number(rPortIn.value), labelIn.value.trim(), mode);
            localIn.value = "";
            rPortIn.value = "";
            labelIn.value = "";
          } catch (err) {
            tunnelErr.textContent = err instanceof Error ? err.message : String(err);
            tunnelErr.hidden = false;
          }
        },
      },
      modeSel,
      localIn,
      rHostIn,
      rPortIn,
      labelIn,
      el("button", { type: "submit", className: "btn primary sm" }, icon("plus", 14), "Start tunnel"),
      el("button", { type: "button", className: "btn sm", onClick: () => { void savePreset(); } }, "Save preset"),
    ),
    tunnelErr,
  );

  const diagHeader = el(
    "div",
    { className: "card-head" },
    el("div", null, el("h2", null, "Network, security & live processes"), el("div", { className: "muted" }, diag ? `Firewall: ${diag.firewall} · Observed ${formatAge(diag.observedAt)}` : "On-demand read-only snapshot (ss, ps, who, docker stats)")),
    el("button", { type: "button", className: "btn sm", disabled: diagLoading, onClick: cb.onRefreshDiag }, icon("refresh", 14), diagLoading ? "Collecting..." : "Refresh diagnostics"),
  );

  let diagBody: HTMLElement;
  if (!diag && diagLoading) {
    diagBody = createNamedSlotGroup(NETWORK_DIAG_SLOTS()).element;
  } else if (!diag) {
    diagBody = el("p", { className: "muted" }, "Click Refresh diagnostics to inspect listening ports, top processes, and container stats.");
  } else {
    const slots = createNamedSlotGroup(NETWORK_DIAG_SLOTS());
    const postureFindings = buildNetworkPostureFindings(diag, diagOpts?.serverId ?? null);
    if (diag.sessions.length > 0 || postureFindings.length > 0) {
      slots.resolveSlot(
        "posture",
        el(
          "div",
          { style: "display:flex;flex-direction:column;gap:10px;" },
          diag.sessions.length > 0
            ? el("div", { className: "banner" }, el("div", null, el("strong", null, `Active SSH sessions (${diag.sessions.length}): `), diag.sessions.join(" · ")))
            : null,
          postureFindings.length > 0
            ? renderFindingsStack(postureFindings, diagOpts?.onJump, diagOpts?.renderSlot)
            : null,
        ),
      );
    } else {
      slots.resolveSlot("posture", null);
    }

    const portFilter = diagOpts?.portFilter ?? "";
    const filteredPorts = portFilter.trim()
      ? diag.ports.filter((p) => matchesNetworkPortFilter(p, portFilter))
      : diag.ports;
    slots.resolveSlot(
      "sockets",
      el(
        "div",
        { id: "ports-card", tabIndex: -1, className: "card", style: "background:var(--surface-subtle);padding:12px 14px;" },
        el(
          "div",
          { className: "card-head" },
          el("h3", null, portFilter.trim() ? `Listening sockets (${filteredPorts.length} of ${diag.ports.length})` : `Listening sockets (${diag.ports.length})`),
          el(
            "div",
            { className: "row-actions" },
            el("input", {
              id: "network-port-filter",
              "data-focus-key": "network-port-filter",
              type: "search",
              className: "input input-search",
              placeholder: "Filter port, bind, or wildcard...",
              "aria-label": "Filter listening sockets",
              value: portFilter,
              onInput: (ev: Event) => {
                diagOpts?.onPortFilter?.((ev.currentTarget as HTMLInputElement).value);
              },
            }),
            portFilter.trim()
              ? el("button", { type: "button", className: "btn ghost sm", onClick: () => diagOpts?.onPortFilter?.("") }, "Clear")
              : null,
          ),
        ),
        filteredPorts.length > 0
          ? el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Proto"), el("th", null, "Bind"), el("th", null, "Port"))),
                el("tbody", null, ...filteredPorts.slice(0, 30).map((p) => el("tr", null, el("td", null, el("code", null, p.proto)), el("td", null, el("code", null, p.address)), el("td", null, el("strong", null, el("code", null, p.port)))))),
              ),
            )
          : el("p", { className: "muted" }, portFilter.trim() ? `No listening sockets match "${portFilter.trim()}".` : "No listening sockets returned."),
      ),
    );

    slots.resolveSlot("processes", renderProcessesPanel(diag.topProcesses, interactiveShell, procState, procCb));

    slots.resolveSlot(
      "containers",
      diag.containerStats.length > 0
        ? el(
            "div",
            { className: "card", style: "background:var(--surface-subtle);padding:12px 14px;" },
            el("h3", null, `Docker container resource stats (${diag.containerStats.length})`),
            el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Container"), el("th", null, "CPU"), el("th", null, "Memory"), el("th", null, "Net I/O"))),
                el("tbody", null, ...diag.containerStats.map((c) => el("tr", null, el("td", null, el("code", null, c.name)), el("td", null, c.cpuPercent), el("td", null, `${c.memUsage} (${c.memPercent})`), el("td", { className: "muted" }, c.netIo)))),
              ),
            ),
          )
        : null,
    );

    diagBody = slots.element;
  }

  return el("div", { className: "main-inner" }, helpBox, tunnelsCard, renderPresetsCard(true, tunnels, presets, cb), rdpCard ?? null, el("section", { id: "network-diag-card", tabIndex: -1, className: "card" }, diagHeader, diagBody), extraBottomCard ?? null);
}
