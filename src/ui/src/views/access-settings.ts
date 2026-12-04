import type { DiagnosticJumpTarget } from "../diagnostic-cards";
import { el, icon, isProductionTag, statusPill } from "../dom";
import { t } from "../i18n";
import type {
  LocalProbeResult,
  ProductionHelperInstallResult,
  ProductionHelperStatus,
  ServerAccess,
  ServerChecksDoc,
  ServerDetailPayload,
  ServerProfile,
  SshAgentInspectResult,
} from "../types";
import { renderChecksCard, renderRecoveryCard, type ChecksCallbacks } from "./access-checks";
import { renderInlineHelp } from "./help-panel";
import { renderHelperWizardCard } from "./helper-wizard";
import { renderSshAgentInspectorCard } from "./inspectors-panel";
import { createConnectionTester } from "./ssh-diag-panel";

export interface AccessViewData {
  detail: ServerDetailPayload;
  tag: string;
  accessDraft: ServerAccess | null;
  helper: ProductionHelperStatus | null;
  helperLoading: boolean;
  helperBusy: boolean;
  helperSelected: string[];
  helperAllowSshdPqKex?: boolean;
  helperResult: ProductionHelperInstallResult | null;
  checks: ServerChecksDoc | null;
  localProbeResult?: LocalProbeResult | null;
  localProbeUrl?: string | null;
  localProbeBusy?: boolean;
  sshAgentReport?: SshAgentInspectResult | null;
  sshAgentLoading?: boolean;
}

export interface AccessCallbacks extends ChecksCallbacks {
  onEditProfile: (p: ServerProfile) => void;
  onSetTag: (serverId: string, tag: string) => Promise<void>;
  onDeleteServer: (p: ServerProfile) => Promise<void>;
  onAccessDraft: (draft: ServerAccess | null) => void;
  onSaveAccess: (p: ServerProfile, access: ServerAccess) => Promise<void>;
  onHelperToggle: (unit: string) => void;
  onHelperSelectAll: (units: string[]) => void;
  onHelperToggleSshdPqKex?: (allow: boolean) => void;
  onHelperRefresh: () => void;
  onHelperInstall: () => void;
  onPreviewSshdPqKex?: () => void;
  onInspectSshAgent?: () => void;
  onJump?: (target: DiagnosticJumpTarget) => void;
}

export function renderAccessView(data: AccessViewData, cb: AccessCallbacks): HTMLElement {
  const { profile, connection } = data.detail.snapshot;
  const draft: ServerAccess = data.accessDraft ? { ...data.accessDraft } : { ...profile.access };
  const isDirty = () =>
    draft.view !== profile.access.view ||
    draft.guidedActions !== profile.access.guidedActions ||
    draft.interactiveShell !== profile.access.interactiveShell;
  const savePermBtn = el("button", { type: "button", className: "btn primary sm", disabled: !isDirty() }, "Save permissions");
  const syncSave = () => {
    const dirty = isDirty();
    savePermBtn.disabled = !dirty;
    cb.onAccessDraft(dirty ? { ...draft } : null);
  };
  savePermBtn.addEventListener("click", () => { void cb.onSaveAccess(profile, { ...draft }); });

  const tagSelect = el(
    "select",
    {
      className: "select",
      "aria-label": "Server environment tag",
      onChange: (ev: Event) => {
        void cb.onSetTag(profile.id, (ev.currentTarget as HTMLSelectElement).value);
      },
    },
    ...["", "Production", "Staging", "Dev", "Homelab"].map((t) =>
      el("option", { value: t, selected: data.tag === t }, t || "None"),
    ),
  );

  const diag = createConnectionTester(() => ({ alias: profile.alias, direct: profile.direct }), undefined, cb.onJump);
  const isProd = isProductionTag(data.tag);
  const removeSlot = el("span", { className: "row-actions" });
  const renderRemoveControls = (confirming: boolean) => {
    if (!confirming) {
      removeSlot.replaceChildren(
        el(
          "button",
          {
            type: "button",
            className: "btn danger sm",
            onClick: () => renderRemoveControls(true),
          },
          icon("trash", 14),
          t("access.deleteServer"),
        ),
      );
      return;
    }
    removeSlot.replaceChildren(
      el("span", { className: "muted", style: "font-size:12px;" }, "Dependent bastion RDP profiles prompt to detach or delete."),
      el(
        "button",
        {
          type: "button",
          className: "btn danger sm",
          onClick: () => { void cb.onDeleteServer(profile); },
        },
        `${t("access.confirmDelete")} ${profile.displayName}`,
      ),
      el(
        "button",
        { type: "button", className: "btn ghost sm", onClick: () => renderRemoveControls(false) },
        t("common.cancel"),
      ),
    );
  };
  renderRemoveControls(false);

  const sshdKex = data.detail.capabilities?.sshdKex ?? null;
  const sshdKexRow = sshdKex?.available
    ? el(
        "div",
        { className: "kv-row" },
        el("dt", null, t("kex.sshdLabel")),
        el(
          "dd",
          { style: "display:flex;flex-wrap:wrap;align-items:center;gap:6px;" },
          statusPill(
            sshdKex.status === "pqEnabled" ? "ok" : sshdKex.status === "classicalOnly" ? "warn" : "muted",
            sshdKex.status === "pqEnabled"
              ? t("kex.sshdPqEnabled")
              : sshdKex.status === "classicalOnly"
                ? t("kex.sshdClassical")
                : t("kex.statusUnknown"),
          ),
          sshdKex.sshdVersion ? el("code", null, sshdKex.sshdVersion) : null,
          sshdKex.pqAlgorithms.length > 0 ? el("code", null, sshdKex.pqAlgorithms.join(", ")) : null,
          sshdKex.status === "classicalOnly" && sshdKex.reason === "configOverride"
            ? data.detail.capabilities?.sshdPqKexDropIn && profile.access.guidedActions && cb.onPreviewSshdPqKex
              ? el("button", { type: "button", className: "btn sm", onClick: cb.onPreviewSshdPqKex }, t("kex.sshdPreviewBtn"))
              : el("span", { className: "muted", style: "font-size:12px;" }, t("kex.sshdOptInHint"))
            : null,
          sshdKex.status === "classicalOnly" && sshdKex.reason === "unsupportedVersion"
            ? el("span", { className: "muted", style: "font-size:12px;" }, t("kex.causeServerOld"))
            : null,
        ),
      )
    : null;

  const profileCard = el(
    "section",
    { className: isProd ? "card env-prod" : "card" },
    el(
      "div",
      { className: "card-head" },
      el("div", { className: "row-actions" }, el("h2", null, "Server profile"), isProd ? statusPill("warn", t("topbar.prodBadge")) : null),
      el(
        "div",
        { className: "row-actions" },
        diag.button,
        el("button", { type: "button", className: "btn sm", onClick: () => cb.onEditProfile(profile) }, "Edit"),
        removeSlot,
      ),
    ),
    el(
      "dl",
      { className: "kv-list" },
      kv(profile.direct ? "Profile handle" : "OpenSSH alias", profile.alias),
      profile.direct
        ? kv("Direct OpenSSH", `${profile.direct.user}@${profile.direct.host}:${profile.direct.port}${profile.direct.identityFile ? ` · ${profile.direct.identityFile}` : ""}`)
        : null,
      profile.direct?.proxyJump ? kv("Jump host (-J)", profile.direct.proxyJump) : null,
      kv("Target", [connection.account ?? profile.target?.account, connection.endpoint ?? profile.target?.endpoint].filter(Boolean).join("@") || "Not yet verified"),
      kv("Host key", connection.hostKey ?? profile.target?.hostKey ?? "Pending first verified connection"),
      sshdKexRow,
      kv("Generation / policy", `gen ${profile.generation} · rev ${profile.policyRevision}`),
      el("div", { className: "kv-row" }, el("dt", null, "Environment tag"), el("dd", null, tagSelect)),
    ),
    diag.resultHost,
    connection.diagnosticDetail ? el("div", { className: "banner warn" }, connection.diagnosticDetail) : null,
  );

  const permCard = el(
    "section",
    { className: "card" },
    el("div", { className: "card-head" }, el("h2", null, "Permissions"), savePermBtn),
    permRow("View", "Live metrics, history, workloads, bounded & live (-f) logs, APT inventory, host inspectors, and read-only Commander browsing/downloads.", draft.view, (v) => { draft.view = v; syncSave(); }),
    permRow("Guided actions", "Two-step SHA-256 previewed systemd restarts, APT package list refreshes, version-pinned APT upgrades, and the opt-in sshd PQ-KEX drop-in via /usr/local/libexec/sshbay-action.", draft.guidedActions, (v) => { draft.guidedActions = v; syncSave(); }),
    permRow("Interactive shell", "Native ConPTY SSH terminal, container & Compose actions, process signals, remote Commander writes, and drag-and-drop uploads.", draft.interactiveShell, (v) => { draft.interactiveShell = v; syncSave(); }),
    el("p", { className: "muted" }, "Toggling Guided actions or Interactive shell keeps live monitoring connected as long as View stays enabled."),
  );

  const helperCard = renderHelperWizardCard({
    profile,
    connected: connection.state === "connected",
    helper: data.helper,
    helperLoading: data.helperLoading,
    helperBusy: data.helperBusy,
    helperSelected: data.helperSelected,
    helperAllowSshdPqKex: data.helperAllowSshdPqKex,
    helperResult: data.helperResult,
  }, cb);
  const checksCard = renderChecksCard(data.checks, cb, {
    allowedLocalProbes: data.detail.capabilities?.allowedLocalProbes ?? [],
    result: data.localProbeResult ?? null,
    activeUrl: data.localProbeUrl ?? null,
    busy: Boolean(data.localProbeBusy),
  });
  const workloadNames = profileWorkloadNames(data);
  const recoveryCard = renderRecoveryCard(data.checks, workloadNames, cb.onSaveRecovery);
  const agentCard = cb.onInspectSshAgent
    ? renderSshAgentInspectorCard(data.sshAgentReport ?? null, Boolean(data.sshAgentLoading), cb.onInspectSshAgent)
    : null;

  return el("div", { className: "main-inner" }, el("div", { className: "two-col" }, profileCard, permCard), agentCard, helperCard, renderInlineHelp("access"), checksCard, recoveryCard);
}

function profileWorkloadNames(data: AccessViewData): string[] {
  return data.detail.snapshot.workloads?.items.map((w) => w.id) ?? [];
}

function permRow(label: string, desc: string, checked: boolean, onChange: (v: boolean) => void): HTMLElement {
  return el(
    "label",
    { className: "check-item", style: "padding:10px 12px;align-items:flex-start;" },
    el("input", { type: "checkbox", checked, onChange: (ev: Event) => onChange((ev.currentTarget as HTMLInputElement).checked) }),
    el("div", null, el("strong", { style: "display:block;" }, label), el("span", { className: "muted" }, desc)),
  );
}

function kv(label: string, value: string): HTMLElement {
  return el("div", { className: "kv-row" }, el("dt", null, label), el("dd", null, el("code", null, value)));
}
