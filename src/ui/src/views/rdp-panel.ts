/** OS-13 + Wave 3 Remote Desktop (RDP & 1-Click SSH -L Tunnel) workspace card. */

import { el, formatTimestamp, icon, isProductionTag, statusPill } from "../dom";
import { t } from "../i18n";
import type { IdentityProfile, LiveServerSnapshot, RdpProfile, RdpProfileInput, RdpSessionInfo } from "../types";
import { openRdpProfileModal } from "./rdp-modal";

export interface RdpPanelCallbacks {
  onSaveProfile: (input: RdpProfileInput, id?: string) => Promise<void>;
  onDeleteProfile: (id: string, name: string) => Promise<void>;
  onLaunch: (profileId: string) => Promise<void>;
  onFocus: (sessionId: string) => Promise<void>;
  onDisconnect: (sessionId: string) => Promise<void>;
  onExportCatalog?: () => Promise<void>;
  onImportCatalog?: (jsonText: string) => Promise<void>;
}

export interface RdpPanelProps {
  profiles: RdpProfile[];
  sessions: RdpSessionInfo[];
  fleet: LiveServerSnapshot[];
  identities: IdentityProfile[];
  serverTags: Record<string, string>;
  scopedServerId?: string | null;
  cb: RdpPanelCallbacks;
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

  const openModal = (editing: RdpProfile | null) =>
    openRdpProfileModal({
      editing,
      scopedServerId: scoped,
      fleet: props.fleet,
      identities: props.identities,
      onSave: props.cb.onSaveProfile,
    });

  const importFileIn = el("input", {
    type: "file",
    accept: "application/json,.json",
    hidden: true,
    onChange: () => {
      const f = importFileIn.files?.[0];
      importFileIn.value = "";
      if (!f || !props.cb.onImportCatalog) return;
      void f.text().then((txt) => props.cb.onImportCatalog?.(txt));
    },
  }) as HTMLInputElement;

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
                  el("td", null, el("code", null, s.localPort ? `${s.connectAddress} -> ${s.targetHost}:${s.targetPort}` : s.connectAddress)),
                  el("td", { className: "muted" }, formatTimestamp(s.startedAt)),
                  el("td", null, statusPill("ok", s.pid ? `Active (PID ${s.pid})` : "Active")),
                  el(
                    "td",
                    null,
                    el(
                      "div",
                      { className: "row-actions" },
                      el("button", { type: "button", className: "btn sm", "aria-label": `Focus RDP ${s.profileName}`, onClick: () => { void props.cb.onFocus(s.sessionId); } }, icon("external", 13), t("rdp.focus")),
                      el("button", { type: "button", className: "btn danger sm", "aria-label": `Disconnect RDP ${s.profileName}`, onClick: () => { void props.cb.onDisconnect(s.sessionId); } }, t("rdp.disconnect")),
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
                const bindHost = p.dedicatedLoopbackIp || "127.0.0.1";
                const portNote = p.bastionServerId
                  ? (p.localPort > 0 ? `${bindHost}:${p.localPort}` : (p.dedicatedLoopbackIp ? `${p.dedicatedLoopbackIp}:auto` : "Auto local port"))
                  : "Direct";
                const modeLabel = p.screenMode === "multimon" ? "Multi-monitor" : p.screenMode === "fullscreen" ? "Full screen" : `${p.width}x${p.height}`;
                const flags = [
                  modeLabel,
                  p.adminSession ? "Admin" : null,
                  p.authLevel === 1 ? "Warn L1" : null,
                  p.driveRedirection ? "Drives" : null,
                ].filter(Boolean).join(" · ");
                return el(
                  "tr",
                  null,
                  el(
                    "td",
                    null,
                    el("div", { className: "row-actions" }, el("strong", null, p.name), isProd ? statusPill("warn", t("topbar.prodBadge")) : null),
                    el("div", { className: "muted" }, flags),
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
                        ? el("button", { type: "button", className: "btn sm", "aria-label": `Focus RDP ${p.name}`, onClick: () => { void props.cb.onFocus(active.sessionId); } }, t("rdp.focus"))
                        : el("button", { type: "button", className: "btn primary sm", "aria-label": `Launch RDP ${p.name}`, onClick: () => { void props.cb.onLaunch(p.id); } }, icon("external", 13), t("rdp.launch")),
                      el("button", { type: "button", className: "btn sm", "aria-label": `Edit RDP profile ${p.name}`, onClick: () => openModal(p) }, "Edit"),
                      el("button", { type: "button", className: "btn ghost sm", "aria-label": `Delete RDP profile ${p.name}`, onClick: () => { void props.cb.onDeleteProfile(p.id, p.name); } }, "Delete"),
                    ),
                  ),
                );
              }),
            ),
          ),
        )
      : el("p", { className: "muted" }, t("rdp.emptyHint"));

  return el(
    "section",
    { className: "card" },
    importFileIn,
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
        props.cb.onExportCatalog
          ? el("button", { type: "button", className: "btn sm", onClick: () => { void props.cb.onExportCatalog?.(); } }, t("rdp.exportJson"))
          : null,
        props.cb.onImportCatalog
          ? el("button", { type: "button", className: "btn sm", onClick: () => importFileIn.click() }, t("rdp.importJson"))
          : null,
        el("button", { type: "button", className: "btn primary sm", onClick: () => openModal(null) }, icon("plus", 14), t("rdp.newProfile")),
      ),
    ),
    activeBlock,
    profilesBlock,
  );
}
