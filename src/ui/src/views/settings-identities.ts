/** Zero-Secret Identity Profiles manager & Backup v2 section checkboxes for Settings. */

import { api, errMsg } from "../app-actions";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import { fieldWithHelp } from "../info-popover";
import type { BackupSections, IdentityKind, IdentityProfile, IdentityProfileInput } from "../types";

export interface IdentityCallbacks {
  onSaveIdentity: (input: IdentityProfileInput, id?: string) => Promise<void>;
  onDeleteIdentity: (id: string, name: string) => Promise<void>;
}

export function defaultBackupSections(): BackupSections {
  return {
    servers: true,
    identities: true,
    rdpProfiles: true,
    assets: true,
    snippets: true,
    tunnelPresets: true,
    checksAndRecovery: true,
    commanderHotlist: true,
    uiAndThresholds: true,
  };
}

export function renderIdentitiesSettingsGroup(
  identities: IdentityProfile[],
  cb: IdentityCallbacks,
): HTMLElement {
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true, style: "margin:8px 16px;" });
  const nameIn = el("input", { className: "input", type: "text", required: true, maxLength: 80, placeholder: "e.g. Ops Ed25519 or CORP Admin" }) as HTMLInputElement;
  const kindSel = el(
    "select",
    { className: "select" },
    el("option", { value: "ssh" }, "SSH"),
    el("option", { value: "rdp" }, "RDP"),
  ) as HTMLSelectElement;
  const userIn = el("input", { className: "input", type: "text", maxLength: 104, placeholder: "e.g. ops or Administrator" }) as HTMLInputElement;
  const domainIn = el("input", { className: "input", type: "text", maxLength: 128, placeholder: "RDP domain (optional)" }) as HTMLInputElement;
  const keyIn = el("input", { className: "input", type: "text", maxLength: 260, placeholder: "~/.ssh/id_ed25519 (optional)" }) as HTMLInputElement;
  const authSel = el("select", { className: "select" }) as HTMLSelectElement;

  const syncKindFields = (): void => {
    const isSsh = kindSel.value === "ssh";
    domainIn.disabled = isSsh;
    keyIn.disabled = !isSsh;
    if (isSsh) {
      domainIn.value = "";
      authSel.replaceChildren(
        el("option", { value: "agent" }, "Windows ssh-agent"),
        el("option", { value: "keyFile" }, "Explicit key path (-i)"),
        el("option", { value: "openSshDefault" }, "OpenSSH default"),
      );
    } else {
      keyIn.value = "";
      authSel.replaceChildren(
        el("option", { value: "credssp" }, "Windows CredSSP / Credential Manager"),
        el("option", { value: "restrictedAdmin" }, "Restricted Admin"),
        el("option", { value: "smartcard" }, "Smartcard / WebAuthn"),
      );
    }
  };
  kindSel.addEventListener("change", syncKindFields);
  syncKindFields();

  const browseBtn = el("button", {
    type: "button",
    className: "btn sm",
    onClick: async () => {
      try {
        const res = await api.browseSshKeyFile();
        if (res.path) { keyIn.value = res.path; authSel.value = "keyFile"; }
      } catch (err) {
        errBox.textContent = errMsg(err);
        errBox.hidden = false;
      }
    },
  }, t("ssh.keyBrowse"));

  const rows = identities.map((item) =>
    el(
      "tr",
      null,
      el("td", null, el("strong", null, item.name)),
      el("td", null, statusPill(item.kind === "ssh" ? "accent" : "ok", item.kind.toUpperCase())),
      el("td", null, item.username ? (item.domain ? `${item.domain}\\${item.username}` : item.username) : "-"),
      el("td", { className: "muted" }, item.identityFile ?? item.authMode),
      el(
        "td",
        null,
        el(
          "button",
          {
            type: "button",
            className: "btn ghost sm",
            "aria-label": `Delete identity ${item.name}`,
            onClick: () => { void cb.onDeleteIdentity(item.id, item.name); },
          },
          icon("trash", 13),
        ),
      ),
    ),
  );

  const tableBlock = identities.length > 0
    ? el(
        "div",
        { className: "table-wrap", style: "margin:0 16px 12px;" },
        el(
          "table",
          { className: "data-table" },
          el("thead", null, el("tr", null, el("th", { scope: "col" }, "Name"), el("th", { scope: "col" }, "Kind"), el("th", { scope: "col" }, "Account"), el("th", { scope: "col" }, "Auth / Key"), el("th", { scope: "col" }, ""))),
          el("tbody", null, ...rows),
        ),
      )
    : el("p", { className: "muted", style: "margin:0 16px 12px;font-size:12.5px;" }, t("identities.empty"));

  const form = el(
    "form",
    {
      style: "padding:12px 16px;display:flex;flex-direction:column;gap:10px;border-top:1px solid var(--border);",
      onSubmit: async (ev: Event) => {
        ev.preventDefault();
        errBox.hidden = true;
        try {
          await cb.onSaveIdentity({
            name: nameIn.value.trim(),
            kind: kindSel.value as IdentityKind,
            username: userIn.value.trim() || null,
            domain: domainIn.value.trim() || null,
            identityFile: keyIn.value.trim() || null,
            authMode: authSel.value,
          });
          nameIn.value = "";
          userIn.value = "";
          domainIn.value = "";
          keyIn.value = "";
        } catch (err) {
          errBox.textContent = errMsg(err);
          errBox.hidden = false;
        }
      },
    },
    el(
      "div",
      { className: "form-grid" },
      fieldWithHelp("Identity name", nameIn),
      fieldWithHelp("Protocol", kindSel),
      fieldWithHelp("Username", userIn),
      fieldWithHelp("Domain (RDP)", domainIn),
      fieldWithHelp("Auth mode", authSel),
      fieldWithHelp("SSH key path", el("div", { className: "row-actions" }, keyIn, browseBtn)),
    ),
    el("div", { className: "row-actions" }, el("button", { type: "submit", className: "btn primary sm" }, icon("plus", 14), t("identities.newBtn"))),
  );

  return el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, t("identities.title")),
    el("p", { className: "muted", style: "padding:8px 16px;font-size:12.5px;" }, t("identities.subtitle")),
    tableBlock,
    form,
    errBox,
  );
}
