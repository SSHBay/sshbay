/** OS-13 Remote Desktop (RDP & 1-Click SSH -L Tunnel) workspace card. */

import { el, formatTimestamp, icon, isProductionTag, statusPill } from "../dom";
import { t } from "../i18n";
import type { LiveServerSnapshot, RdpProfile, RdpProfileInput, RdpSessionInfo } from "../types";

export interface RdpPanelCallbacks {
  onToggleForm: (open: boolean, editId?: string | null) => void;
  onSaveProfile: (input: RdpProfileInput, id?: string) => Promise<void>;
  onDeleteProfile: (id: string, name: string) => Promise<void>;
  onLaunch: (profileId: string) => Promise<void>;
  onFocus: (sessionId: string) => Promise<void>;
  onDisconnect: (sessionId: string) => Promise<void>;
}

export interface RdpPanelProps {
  profiles: RdpProfile[];
  sessions: RdpSessionInfo[];
  fleet: LiveServerSnapshot[];
  serverTags: Record<string, string>;
  scopedServerId?: string | null;
  formOpen: boolean;
  editingId: string | null;
  cb: RdpPanelCallbacks;
}

const DISPLAY_PRESETS: { value: string; label: string; screenMode: "windowed" | "fullscreen"; width: number; height: number }[] = [
  { value: "1600x900", label: "Windowed (1600x900)", screenMode: "windowed", width: 1600, height: 900 },
  { value: "1920x1080", label: "Windowed (1920x1080)", screenMode: "windowed", width: 1920, height: 1080 },
  { value: "1280x800", label: "Windowed (1280x800)", screenMode: "windowed", width: 1280, height: 800 },
  { value: "fullscreen", label: "Full screen", screenMode: "fullscreen", width: 1920, height: 1080 },
];

function matchDisplayPreset(p: RdpProfile | null): string {
  if (!p) return "1600x900";
  if (p.screenMode === "fullscreen") return "fullscreen";
  return `${p.width}x${p.height}`;
}

function renderRdpForm(props: RdpPanelProps): HTMLElement {
  const editing = props.editingId ? props.profiles.find((p) => p.id === props.editingId) ?? null : null;
  const defaultBastion = editing ? (editing.bastionServerId ?? "") : (props.scopedServerId ?? "");

  const nameIn = el("input", {
    className: "input",
    type: "text",
    required: true,
    maxLength: 80,
    value: editing?.name ?? "",
    placeholder: "Profile name (e.g. Win-AD-01 or Ubuntu xrdp)",
    "aria-label": "RDP profile name",
    style: "min-width:210px;flex:1;",
  });

  const bastionSel = el(
    "select",
    { className: "select", "aria-label": "RDP transport mode", style: "min-width:230px;" },
    el("option", { value: "", selected: defaultBastion === "" }, "Direct RDP (VPN / LAN, no SSH tunnel)"),
    ...props.fleet.map((s) =>
      el(
        "option",
        { value: s.profile.id, selected: defaultBastion === s.profile.id },
        `SSH -L via ${s.profile.displayName} (${s.profile.alias})`,
      ),
    ),
  );

  const hostIn = el("input", {
    className: "input",
    type: "text",
    required: true,
    value: editing?.targetHost ?? (defaultBastion ? "127.0.0.1" : ""),
    placeholder: defaultBastion ? "127.0.0.1 or internal LAN IP (e.g. 10.0.1.25)" : "Windows host or IP (e.g. 10.0.1.25)",
    "aria-label": "Target RDP host",
    style: "min-width:210px;flex:1;",
  });

  const portIn = el("input", {
    className: "input",
    type: "number",
    min: "1",
    max: "65535",
    value: String(editing?.targetPort ?? 3389),
    "aria-label": "Target RDP port",
    style: "width:110px;",
  });

  const localPortIn = el("input", {
    className: "input",
    type: "number",
    min: "0",
    max: "65535",
    value: String(editing?.localPort ?? 0),
    placeholder: "0 (Auto)",
    title: "0 picks a free 127.0.0.1 port automatically, or enter 1024-65535",
    "aria-label": "Local tunnel port",
    disabled: defaultBastion === "",
    style: "width:130px;",
  });

  const userIn = el("input", {
    className: "input",
    type: "text",
    maxLength: 104,
    value: editing?.username ?? "",
    placeholder: "Username (optional, e.g. Administrator)",
    "aria-label": "RDP username",
    style: "min-width:190px;flex:1;",
  });

  const domainIn = el("input", {
    className: "input",
    type: "text",
    maxLength: 128,
    value: editing?.domain ?? "",
    placeholder: "Domain (optional, e.g. CORP)",
    "aria-label": "RDP domain",
    style: "min-width:150px;",
  });

  const curDisplay = matchDisplayPreset(editing);
  const displayOptions =
    editing &&
    editing.screenMode !== "fullscreen" &&
    !DISPLAY_PRESETS.some((d) => d.value === curDisplay)
      ? [
          {
            value: curDisplay,
            label: `Windowed (${editing.width}x${editing.height})`,
            screenMode: "windowed" as const,
            width: editing.width,
            height: editing.height,
          },
          ...DISPLAY_PRESETS,
        ]
      : DISPLAY_PRESETS;
  const displaySel = el(
    "select",
    { className: "select", "aria-label": "RDP display mode", style: "min-width:175px;" },
    ...displayOptions.map((d) => el("option", { value: d.value, selected: curDisplay === d.value }, d.label)),
  );

  const clipChk = el("input", { type: "checkbox", checked: editing ? editing.clipboard : true });
  const adminChk = el("input", { type: "checkbox", checked: editing ? editing.adminSession : false });
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });

  bastionSel.addEventListener("change", () => {
    const isDirect = bastionSel.value === "";
    localPortIn.disabled = isDirect;
    if (isDirect) {
      localPortIn.value = "0";
      hostIn.placeholder = "Windows host or IP (e.g. 10.0.1.25)";
    } else {
      hostIn.placeholder = "127.0.0.1 or internal LAN IP (e.g. 10.0.1.25)";
      if (!hostIn.value.trim()) hostIn.value = "127.0.0.1";
    }
  });

  return el(
    "form",
    {
      className: "card",
      style: "background:var(--surface-subtle);padding:14px;display:flex;flex-direction:column;gap:10px;",
      onSubmit: async (ev: Event) => {
        ev.preventDefault();
        errBox.hidden = true;
        const chosen = displayOptions.find((d) => d.value === displaySel.value) ?? DISPLAY_PRESETS[0]!;
        const bastionId = bastionSel.value.trim() || null;
        const input: RdpProfileInput = {
          name: nameIn.value.trim(),
          bastionServerId: bastionId,
          targetHost: hostIn.value.trim(),
          targetPort: Number(portIn.value) || 3389,
          localPort: bastionId ? (Number(localPortIn.value) || 0) : 0,
          username: userIn.value.trim() || null,
          domain: domainIn.value.trim() || null,
          screenMode: chosen.screenMode,
          width: chosen.width,
          height: chosen.height,
          adminSession: adminChk.checked,
          clipboard: clipChk.checked,
        };
        try {
          await props.cb.onSaveProfile(input, editing?.id);
        } catch (err) {
          errBox.textContent = err instanceof Error ? err.message : String(err);
          errBox.hidden = false;
        }
      },
    },
    el("strong", null, editing ? `Edit RDP profile: ${editing.name}` : "New native RDP profile"),
    el("div", { className: "row-actions", style: "flex-wrap:wrap;" }, nameIn, bastionSel),
    el("div", { className: "row-actions", style: "flex-wrap:wrap;" }, hostIn, portIn, localPortIn),
    el("div", { className: "row-actions", style: "flex-wrap:wrap;" }, userIn, domainIn, displaySel),
    el(
      "div",
      { className: "row-actions", style: "flex-wrap:wrap;justify-content:space-between;" },
      el(
        "div",
        { className: "row-actions" },
        el("label", { className: "check-item", style: "padding:4px 8px;" }, clipChk, "Clipboard sharing"),
        el("label", { className: "check-item", style: "padding:4px 8px;" }, adminChk, "Admin / console session"),
      ),
      el(
        "div",
        { className: "row-actions" },
        el("button", { type: "button", className: "btn sm", onClick: () => props.cb.onToggleForm(false, null) }, t("common.cancel")),
        el("button", { type: "submit", className: "btn primary sm" }, editing ? "Update RDP profile" : "Save RDP profile"),
      ),
    ),
    el("div", { className: "muted", style: "font-size:12px;" }, t("rdp.securityNote")),
    errBox,
  );
}

export function renderRdpWorkspaceCard(props: RdpPanelProps): HTMLElement {
  const scoped = props.scopedServerId ?? null;
  const visibleProfiles = scoped
    ? props.profiles.filter((p) => p.bastionServerId === scoped || p.bastionServerId === null)
    : props.profiles;
  const visibleSessions = scoped
    ? props.sessions.filter((s) => s.bastionServerId === scoped || s.bastionServerId === null)
    : props.sessions;

  const sessionByProfile = new Map<string, RdpSessionInfo>();
  for (const s of visibleSessions) sessionByProfile.set(s.profileId, s);

  const activeBlock =
    visibleSessions.length > 0
      ? el(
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
                el("th", null, "Active RDP session"),
                el("th", null, "Transport / Endpoint"),
                el("th", null, "Started"),
                el("th", null, "Status"),
                el("th", null, el("span", { className: "sr-only" }, "Actions")),
              ),
            ),
            el(
              "tbody",
              null,
              ...visibleSessions.map((s) =>
                el(
                  "tr",
                  null,
                  el(
                    "td",
                    null,
                    el("strong", null, s.profileName),
                    s.bastionName ? el("div", { className: "muted" }, `SSH -L via ${s.bastionName}`) : el("div", { className: "muted" }, "Direct RDP"),
                  ),
                  el(
                    "td",
                    null,
                    el("code", null, s.localPort ? `127.0.0.1:${s.localPort} -> ${s.targetHost}:${s.targetPort}` : s.connectAddress),
                  ),
                  el("td", { className: "muted" }, formatTimestamp(s.startedAt)),
                  el("td", null, statusPill("ok", s.pid ? `Active (PID ${s.pid})` : "Active")),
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
                          className: "btn sm",
                          "aria-label": `Focus RDP ${s.profileName}`,
                          onClick: () => { void props.cb.onFocus(s.sessionId); },
                        },
                        icon("external", 13),
                        t("rdp.focus"),
                      ),
                      el(
                        "button",
                        {
                          type: "button",
                          className: "btn danger sm",
                          "aria-label": `Disconnect RDP ${s.profileName}`,
                          onClick: () => { void props.cb.onDisconnect(s.sessionId); },
                        },
                        t("rdp.disconnect"),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        )
      : null;

  const profilesBlock =
    visibleProfiles.length > 0
      ? el(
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
                el("th", null, "RDP profile"),
                el("th", null, "Transport"),
                el("th", null, "Target"),
                el("th", null, "User"),
                el("th", null, el("span", { className: "sr-only" }, "Actions")),
              ),
            ),
            el(
              "tbody",
              null,
              ...visibleProfiles.map((p) => {
                const bastion = p.bastionServerId ? props.fleet.find((s) => s.profile.id === p.bastionServerId) : null;
                const isProd = Boolean(bastion && isProductionTag(props.serverTags[bastion.profile.id]));
                const active = sessionByProfile.get(p.id);
                const userLabel = p.username ? (p.domain ? `${p.domain}\\${p.username}` : p.username) : "Windows CredSSP prompt";
                const portNote = p.bastionServerId ? (p.localPort > 0 ? `127.0.0.1:${p.localPort}` : "Auto local port") : "Direct";
                return el(
                  "tr",
                  null,
                  el(
                    "td",
                    null,
                    el("div", { className: "row-actions" }, el("strong", null, p.name), isProd ? statusPill("warn", t("topbar.prodBadge")) : null),
                    el("div", { className: "muted" }, `${p.screenMode === "fullscreen" ? "Full screen" : `${p.width}x${p.height}`}${p.adminSession ? " · Admin" : ""}`),
                  ),
                  el(
                    "td",
                    null,
                    bastion
                      ? el("span", null, el("code", null, `SSH -L · ${bastion.profile.alias}`), el("div", { className: "muted" }, portNote))
                      : el("span", null, el("code", null, "Direct RDP"), el("div", { className: "muted" }, "VPN / LAN")),
                  ),
                  el("td", null, el("code", null, `${p.targetHost}:${p.targetPort}`)),
                  el("td", { className: "muted" }, userLabel),
                  el(
                    "td",
                    null,
                    el(
                      "div",
                      { className: "row-actions" },
                      active
                        ? el(
                            "button",
                            {
                              type: "button",
                              className: "btn sm",
                              "aria-label": `Focus RDP ${p.name}`,
                              onClick: () => { void props.cb.onFocus(active.sessionId); },
                            },
                            t("rdp.focus"),
                          )
                        : el(
                            "button",
                            {
                              type: "button",
                              className: "btn primary sm",
                              "aria-label": `Launch RDP ${p.name}`,
                              onClick: () => { void props.cb.onLaunch(p.id); },
                            },
                            icon("external", 13),
                            t("rdp.launch"),
                          ),
                      el(
                        "button",
                        {
                          type: "button",
                          className: "btn sm",
                          "aria-label": `Edit RDP profile ${p.name}`,
                          onClick: () => props.cb.onToggleForm(true, p.id),
                        },
                        "Edit",
                      ),
                      el(
                        "button",
                        {
                          type: "button",
                          className: "btn ghost sm",
                          "aria-label": `Delete RDP profile ${p.name}`,
                          onClick: () => { void props.cb.onDeleteProfile(p.id, p.name); },
                        },
                        "Delete",
                      ),
                    ),
                  ),
                );
              }),
            ),
          ),
        )
      : !props.formOpen
        ? el("p", { className: "muted" }, t("rdp.emptyHint"))
        : null;

  return el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("h2", null, `${t("rdp.title")} (${visibleProfiles.length})`),
        el("div", { className: "muted" }, t("rdp.subtitle")),
      ),
      el(
        "div",
        { className: "row-actions" },
        statusPill("ok", t("rdp.securityPill")),
        el(
          "button",
          {
            type: "button",
            className: props.formOpen ? "btn sm" : "btn primary sm",
            onClick: () => props.cb.onToggleForm(!props.formOpen, null),
          },
          icon("plus", 14),
          props.formOpen ? t("common.close") : t("rdp.newProfile"),
        ),
      ),
    ),
    activeBlock,
    props.formOpen ? renderRdpForm(props) : null,
    profilesBlock,
  );
}
