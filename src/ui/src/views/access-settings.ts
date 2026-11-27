import { copyTextSafe } from "../app-actions";
import { el, icon, statusPill } from "../dom";
import type {
  ProductionHelperInstallResult,
  ProductionHelperStatus,
  ServerAccess,
  ServerChecksDoc,
  ServerDetailPayload,
  ServerProfile,
} from "../types";
import { renderChecksCard, renderRecoveryCard, type ChecksCallbacks } from "./access-checks";

export interface AccessViewData {
  detail: ServerDetailPayload;
  tag: string;
  accessDraft: ServerAccess | null;
  helper: ProductionHelperStatus | null;
  helperLoading: boolean;
  helperBusy: boolean;
  helperSelected: string[];
  helperResult: ProductionHelperInstallResult | null;
  checks: ServerChecksDoc | null;
}

export interface AccessCallbacks extends ChecksCallbacks {
  onEditProfile: (p: ServerProfile) => void;
  onSetTag: (serverId: string, tag: string) => Promise<void>;
  onDeleteServer: (p: ServerProfile) => Promise<void>;
  onAccessDraft: (draft: ServerAccess | null) => void;
  onSaveAccess: (p: ServerProfile, access: ServerAccess) => Promise<void>;
  onHelperToggle: (unit: string) => void;
  onHelperSelectAll: (units: string[]) => void;
  onHelperRefresh: () => void;
  onHelperInstall: () => void;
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

  const profileCard = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("h2", null, "Server profile"),
      el(
        "div",
        { className: "row-actions" },
        el("button", { type: "button", className: "btn sm", onClick: () => cb.onEditProfile(profile) }, "Edit"),
        el(
          "button",
          {
            type: "button",
            className: "btn danger sm",
            onClick: () => openDeleteConfirm(profile, () => cb.onDeleteServer(profile)),
          },
          icon("trash", 14),
          "Remove",
        ),
      ),
    ),
    el(
      "dl",
      { className: "kv-list" },
      kv(profile.direct ? "Profile handle" : "OpenSSH alias", profile.alias),
      profile.direct
        ? kv("Direct OpenSSH", `${profile.direct.user}@${profile.direct.host}:${profile.direct.port}${profile.direct.identityFile ? ` · ${profile.direct.identityFile}` : ""}`)
        : null,
      kv("Target", [connection.account ?? profile.target?.account, connection.endpoint ?? profile.target?.endpoint].filter(Boolean).join("@") || "Not yet verified"),
      kv("Host key", connection.hostKey ?? profile.target?.hostKey ?? "Pending first verified connection"),
      kv("Generation / policy", `gen ${profile.generation} · rev ${profile.policyRevision}`),
      el("div", { className: "kv-row" }, el("dt", null, "Environment tag"), el("dd", null, tagSelect)),
    ),
    connection.diagnosticDetail ? el("div", { className: "banner warn" }, connection.diagnosticDetail) : null,
  );

  const permCard = el(
    "section",
    { className: "card" },
    el("div", { className: "card-head" }, el("h2", null, "Permissions"), savePermBtn),
    permRow("View", "Live metrics, workloads, bounded logs, and APT package evidence.", draft.view, (v) => { draft.view = v; syncSave(); }),
    permRow("Guided actions", "Two-step previewed systemd restarts and version-pinned APT upgrades.", draft.guidedActions, (v) => { draft.guidedActions = v; syncSave(); }),
    permRow("Interactive shell", "Native ConPTY OpenSSH terminal inheriting your SSH account permissions.", draft.interactiveShell, (v) => { draft.interactiveShell = v; syncSave(); }),
    el("p", { className: "muted" }, "Toggling Guided actions or Interactive shell keeps live monitoring connected as long as View stays enabled."),
  );

  const helperCard = renderHelperCard(data, cb);
  const checksCard = renderChecksCard(data.checks, cb);
  const workloadNames = profileWorkloadNames(data);
  const recoveryCard = renderRecoveryCard(data.checks, workloadNames, cb.onSaveRecovery);

  return el("div", { className: "main-inner" }, el("div", { className: "two-col" }, profileCard, permCard), helperCard, checksCard, recoveryCard);
}

function profileWorkloadNames(data: AccessViewData): string[] {
  return data.detail.snapshot.workloads?.items.map((w) => w.id) ?? [];
}

function renderHelperCard(data: AccessViewData, cb: AccessCallbacks): HTMLElement {
  const { profile, connection } = data.detail.snapshot;
  const h = data.helper;
  const connected = connection.state === "connected";
  const allUnits = h ? Array.from(new Set([...h.allowedServices, ...h.candidateServices])).sort() : [];

  let body: HTMLElement;
  if (!connected) {
    body = el("p", { className: "muted" }, "Connect this server to inspect or configure the Ubuntu production action helper.");
  } else if (data.helperLoading && !h) {
    body = el("p", { className: "muted", role: "status" }, "Checking remote helper status...");
  } else if (!h) {
    body = el("button", { type: "button", className: "btn sm", onClick: cb.onHelperRefresh }, "Check helper status");
  } else {
    body = el(
      "div",
      { style: "display:flex;flex-direction:column;gap:12px;" },
      h.installed
        ? el(
            "dl",
            { className: "kv-list" },
            kv("APT refresh / updates", `${h.aptRefresh ? "Enabled" : "Disabled"} / ${h.packageUpdate ? `Enabled (max ${h.maxPackagesPerOperation} pkgs)` : "Disabled"}`),
            kv("Root policy SHA-256", h.policyHash ?? "Unknown"),
          )
        : null,
      el(
        "div",
        { className: "card-head" },
        el("strong", null, `Allowlisted systemd services (${data.helperSelected.length} selected)`),
        allUnits.length > 0
          ? el(
              "div",
              { className: "row-actions" },
              el("button", { type: "button", className: "btn sm", onClick: () => cb.onHelperSelectAll(allUnits) }, "Select all"),
              el("button", { type: "button", className: "btn ghost sm", disabled: data.helperSelected.length === 0, onClick: () => cb.onHelperSelectAll([]) }, "Clear"),
            )
          : null,
      ),
      allUnits.length > 0
        ? el(
            "div",
            { className: "service-grid" },
            ...allUnits.map((u) =>
              el(
                "label",
                { className: "check-item" },
                el("input", { type: "checkbox", checked: data.helperSelected.includes(u), onChange: () => cb.onHelperToggle(u) }),
                el("code", null, u),
              ),
            ),
          )
        : el("p", { className: "muted" }, "No eligible systemd units discovered yet."),
      el("p", { className: "muted" }, "Includes running, failed, and stopped non-protected units. Protected units (ssh, tailscaled, containerd, networking, dbus) are never eligible."),
      !profile.access.guidedActions
        ? el("div", { className: "banner warn" }, "Enable Guided actions in Permissions above and save before installing or updating the helper.")
        : null,
      el(
        "div",
        { className: "row-actions" },
        el(
          "button",
          {
            type: "button",
            className: "btn primary",
            disabled: !profile.access.guidedActions || data.helperBusy || data.helperSelected.length === 0,
            onClick: cb.onHelperInstall,
          },
          data.helperBusy ? "Installing..." : h.installed ? "Update helper allowlist" : "Install action helper",
        ),
        el("button", { type: "button", className: "btn", disabled: data.helperLoading || data.helperBusy, onClick: cb.onHelperRefresh }, icon("refresh", 14), "Refresh helper status"),
      ),
      data.helperResult ? renderInstallResult(data.helperResult) : null,
    );
  }

  return el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("div", null, el("h2", null, "Ubuntu production action helper"), el("div", { className: "muted" }, "Read-only monitoring & SSH terminal need no helper. Guided actions use a root-owned helper so SSHBay never handles sudo passwords.")),
      h ? statusPill(h.installed ? "ok" : "muted", h.installed ? "Installed" : "Not installed") : null,
    ),
    body,
  );
}

function renderInstallResult(res: ProductionHelperInstallResult): HTMLElement {
  const copyBtn = el("button", { type: "button", className: "btn sm" }, icon("copy", 13), "Copy PowerShell command");
  if (res.command) {
    const cmd = res.command;
    copyBtn.addEventListener("click", async () => {
      if (await copyTextSafe(cmd)) copyBtn.textContent = "Copied";
    });
  }
  return el(
    "div",
    { className: res.installed ? "banner ok" : "banner warn", style: "flex-direction:column;align-items:stretch;" },
    el("div", null, res.detail),
    res.requiresInteractiveSudo && res.command ? el("pre", { className: "command-box" }, res.command) : null,
    res.requiresInteractiveSudo && res.command ? el("div", { className: "row-actions" }, copyBtn) : null,
  );
}

function permRow(label: string, desc: string, checked: boolean, onChange: (v: boolean) => void): HTMLElement {
  return el(
    "label",
    { className: "check-item", style: "padding:10px 12px;align-items:flex-start;" },
    el("input", { type: "checkbox", checked, onChange: (ev: Event) => onChange((ev.currentTarget as HTMLInputElement).checked) }),
    el("div", null, el("strong", { style: "display:block;" }, label), el("span", { className: "muted" }, desc)),
  );
}

function openDeleteConfirm(profile: ServerProfile, onConfirm: () => Promise<void>): void {
  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": "Remove server" },
    el("div", { className: "modal-head" }, el("h3", null, "Remove server profile")),
    el(
      "div",
      { className: "modal-body" },
      el("p", null, "Remove ", el("strong", null, `${profile.displayName} (${profile.alias})`), " from SSHBay?"),
      el("p", { className: "muted" }, "This only removes the local profile and cached history. Your ~/.ssh/config and remote server are untouched."),
    ),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn", onClick: () => { dialog.close(); dialog.remove(); } }, "Cancel"),
      el(
        "button",
        {
          type: "button",
          className: "btn danger",
          onClick: async () => {
            dialog.close();
            dialog.remove();
            await onConfirm();
          },
        },
        "Remove server",
      ),
    ),
  );
  dialog.addEventListener("cancel", () => dialog.remove());
  document.body.appendChild(dialog);
  dialog.showModal();
}

function kv(label: string, value: string): HTMLElement {
  return el("div", { className: "kv-row" }, el("dt", null, label), el("dd", null, el("code", null, value)));
}
