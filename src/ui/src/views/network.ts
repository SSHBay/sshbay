import { el, formatAge, icon, statusPill } from "../dom";
import type { HostDiagnostics, TunnelInfo, TunnelPreset } from "../types";

export interface NetworkCallbacks {
  onRefreshDiag: () => void;
  onStartTunnel: (localPort: number, remoteHost: string, remotePort: number, label: string) => Promise<void>;
  onStopTunnel: (tunnelId: string) => Promise<void>;
  onSavePreset: (localPort: number, remoteHost: string, remotePort: number, label: string) => Promise<void>;
  onDeletePreset: (presetId: string) => Promise<void>;
}

function renderPresetsCard(connected: boolean, tunnels: TunnelInfo[], presets: TunnelPreset[], cb: NetworkCallbacks): HTMLElement {
  const err = el("div", { className: "banner err", role: "alert", hidden: true });
  const guard = async (job: () => Promise<void>): Promise<void> => {
    err.hidden = true;
    try { await job(); } catch (e) { err.textContent = e instanceof Error ? e.message : String(e); err.hidden = false; }
  };
  const rows = presets.map((p) => {
    const active = tunnels.find((t) => t.localPort === p.localPort && t.remoteHost === p.remoteHost && t.remotePort === p.remotePort);
    const toggle = active
      ? el("button", { type: "button", className: "btn danger sm", "aria-label": `Stop preset ${p.label}`, onClick: () => { void guard(() => cb.onStopTunnel(active.id)); } }, "Stop")
      : el("button", { type: "button", className: "btn primary sm", "aria-label": `Start preset ${p.label}`, disabled: !connected, onClick: () => { void guard(() => cb.onStartTunnel(p.localPort, p.remoteHost, p.remotePort, p.label)); } }, "Start");
    return el(
      "tr",
      null,
      el("td", null, el("strong", null, p.label)),
      el("td", null, el("code", null, `127.0.0.1:${p.localPort}`)),
      el("td", null, el("code", null, `${p.remoteHost}:${p.remotePort}`)),
      el("td", null, active ? statusPill("ok", "Active") : statusPill("muted", "Stopped")),
      el("td", null, el("div", { className: "row-actions" }, toggle, el("button", { type: "button", className: "btn ghost sm", "aria-label": `Delete preset ${p.label}`, onClick: () => { void guard(() => cb.onDeletePreset(p.id)); } }, "Delete"))),
    );
  });
  return el(
    "section",
    { className: "card" },
    el("div", { className: "card-head" }, el("div", null, el("h2", null, `Saved tunnel presets (${presets.length})`), el("div", { className: "muted" }, connected ? "Start favourite forwards in one click." : "Connect this server to start a preset.")), statusPill("ok", "Loopback only")),
    presets.length > 0
      ? el("div", { className: "table-wrap" }, el("table", { className: "data-table" }, el("thead", null, el("tr", null, ...["Label", "Local", "Remote", "Status", ""].map((h) => el("th", null, h)))), el("tbody", null, ...rows)))
      : el("p", { className: "muted" }, "No saved tunnel presets for this server yet."),
    err,
  );
}

export function renderNetworkView(
  connected: boolean,
  diag: HostDiagnostics | null,
  diagLoading: boolean,
  tunnels: TunnelInfo[],
  presets: TunnelPreset[],
  cb: NetworkCallbacks,
): HTMLElement {
  if (!connected) {
    return el(
      "div",
      { className: "main-inner" },
      el("section", { className: "card" }, el("div", { className: "empty-state" }, el("strong", null, "Server disconnected"), el("p", null, "Connect this server to inspect listening ports, live processes, Docker stats, and manage SSH tunnels."))),
      presets.length > 0 ? renderPresetsCard(false, tunnels, presets, cb) : null,
    );
  }

  const localIn = el("input", { className: "input", type: "number", min: "1024", max: "65535", placeholder: "Local port (e.g. 15432)", "aria-label": "Local port", style: "width:170px;" });
  const rHostIn = el("input", { className: "input", value: "127.0.0.1", placeholder: "Remote host", "aria-label": "Remote host", style: "width:150px;" });
  const rPortIn = el("input", { className: "input", type: "number", min: "1", max: "65535", placeholder: "Remote port (e.g. 5432)", "aria-label": "Remote port", style: "width:175px;" });
  const labelIn = el("input", { className: "input", placeholder: "Label (e.g. Postgres)", "aria-label": "Tunnel label", maxLength: 60, style: "width:160px;" });
  const tunnelErr = el("div", { className: "banner err", role: "alert", hidden: true });
  const savePreset = async (): Promise<void> => {
    tunnelErr.hidden = true;
    try {
      await cb.onSavePreset(Number(localIn.value), rHostIn.value.trim(), Number(rPortIn.value), labelIn.value.trim());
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
      el("div", null, el("h2", null, `Local SSH tunnels (${tunnels.length})`), el("div", { className: "muted" }, "Bind remote private ports safely to 127.0.0.1 over pinned OpenSSH (-N -L).")),
      statusPill("ok", "Loopback only"),
    ),
    tunnels.length > 0
      ? el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Label"), el("th", null, "Local"), el("th", null, "Remote"), el("th", null, "Status"), el("th", null, ""))),
            el(
              "tbody",
              null,
              ...tunnels.map((t) =>
                el(
                  "tr",
                  null,
                  el("td", null, el("strong", null, t.label)),
                  el("td", null, el("code", null, `127.0.0.1:${t.localPort}`)),
                  el("td", null, el("code", null, `${t.remoteHost}:${t.remotePort}`)),
                  el("td", null, statusPill("ok", "Active")),
                  el("td", null, el("button", { type: "button", className: "btn danger sm", onClick: () => { void cb.onStopTunnel(t.id); } }, "Stop")),
                ),
              ),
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
            await cb.onStartTunnel(Number(localIn.value), rHostIn.value.trim(), Number(rPortIn.value), labelIn.value.trim());
            localIn.value = "";
            rPortIn.value = "";
            labelIn.value = "";
          } catch (err) {
            tunnelErr.textContent = err instanceof Error ? err.message : String(err);
            tunnelErr.hidden = false;
          }
        },
      },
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

  const diagBody = !diag
    ? el("p", { className: "muted" }, diagLoading ? "Collecting host diagnostics..." : "Click Refresh diagnostics to inspect listening ports, top processes, and container stats.")
    : el(
        "div",
        { style: "display:flex;flex-direction:column;gap:14px;" },
        diag.sessions.length > 0
          ? el("div", { className: "banner" }, el("div", null, el("strong", null, `Active SSH sessions (${diag.sessions.length}): `), diag.sessions.join(" · ")))
          : null,
        el(
          "div",
          { className: "two-col" },
          el(
            "div",
            { className: "card", style: "background:var(--surface-subtle);padding:12px 14px;" },
            el("h3", null, `Listening sockets (${diag.ports.length})`),
            diag.ports.length > 0
              ? el(
                  "div",
                  { className: "table-wrap" },
                  el(
                    "table",
                    { className: "data-table" },
                    el("thead", null, el("tr", null, el("th", null, "Proto"), el("th", null, "Bind"), el("th", null, "Port"))),
                    el("tbody", null, ...diag.ports.slice(0, 30).map((p) => el("tr", null, el("td", null, el("code", null, p.proto)), el("td", null, el("code", null, p.address)), el("td", null, el("strong", null, el("code", null, p.port)))))),
                  ),
                )
              : el("p", { className: "muted" }, "No listening sockets returned."),
          ),
          el(
            "div",
            { className: "card", style: "background:var(--surface-subtle);padding:12px 14px;" },
            el("h3", null, "Top CPU processes"),
            diag.topProcesses.length > 0
              ? el(
                  "div",
                  { className: "table-wrap" },
                  el(
                    "table",
                    { className: "data-table" },
                    el("thead", null, el("tr", null, el("th", null, "Command"), el("th", null, "User"), el("th", null, "CPU"), el("th", null, "Mem"))),
                    el("tbody", null, ...diag.topProcesses.map((p) => el("tr", null, el("td", null, el("code", null, p.command)), el("td", { className: "muted" }, p.user), el("td", null, `${p.cpuPercent.toFixed(1)}%`), el("td", null, `${p.memPercent.toFixed(1)}%`)))),
                  ),
                )
              : el("p", { className: "muted" }, "No process data returned."),
          ),
        ),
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

  return el("div", { className: "main-inner" }, tunnelsCard, renderPresetsCard(true, tunnels, presets, cb), el("section", { className: "card" }, diagHeader, diagBody));
}
