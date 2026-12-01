/** Shared 5-page Royal-TS-style RDP modal component used by + New RDP profile, Edit, and + Add server -> RDP. */

import { el, icon, showManagedModal } from "../dom";
import { t } from "../i18n";
import type { IdentityProfile, LiveServerSnapshot, RdpProfile, RdpProfileInput } from "../types";
import {
  createInitialRdpDraft,
  draftToRdpInput,
  renderConnectionSection,
  renderDisplaySection,
  renderNotesSection,
  renderRedirectionSection,
  renderSecuritySection,
  type RdpFormDraft,
} from "./rdp-modal-sections";

type RdpSectionId = "connection" | "display" | "security" | "redirection" | "notes";

export interface RdpTabbedFormOptions {
  editing: RdpProfile | null;
  scopedServerId?: string | null;
  fleet: LiveServerSnapshot[];
  identities: IdentityProfile[];
  onSave: (input: RdpProfileInput, id?: string) => Promise<void>;
  onCancel: () => void;
  onError?: (err: unknown) => void;
}

export function createRdpTabbedForm(opts: RdpTabbedFormOptions): {
  body: HTMLElement;
  footer: HTMLElement;
} {
  const draft: RdpFormDraft = createInitialRdpDraft(opts.editing, opts.scopedServerId);
  let section: RdpSectionId = "connection";
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const tabBar = el("div", { className: "tabs" });
  const panelHost = el("div", null);

  const tabs: [RdpSectionId, string][] = [
    ["connection", t("rdp.tabConnection")],
    ["display", t("rdp.tabDisplay")],
    ["security", t("rdp.tabSecurity")],
    ["redirection", t("rdp.tabRedirection")],
    ["notes", t("rdp.tabNotes")],
  ];

  function renderSection(): void {
    tabBar.replaceChildren(
      ...tabs.map(([id, label]) =>
        el(
          "button",
          {
            type: "button",
            className: "tab-btn",
            "aria-pressed": section === id ? "true" : "false",
            onClick: () => {
              section = id;
              renderSection();
            },
          },
          label,
        ),
      ),
    );
    if (section === "connection") panelHost.replaceChildren(renderConnectionSection(draft, opts.fleet, opts.identities));
    else if (section === "display") panelHost.replaceChildren(renderDisplaySection(draft));
    else if (section === "security") panelHost.replaceChildren(renderSecuritySection(draft));
    else if (section === "redirection") panelHost.replaceChildren(renderRedirectionSection(draft));
    else panelHost.replaceChildren(renderNotesSection(draft));
  }

  renderSection();

  const submitBtn = el(
    "button",
    { type: "submit", className: "btn primary" },
    opts.editing ? "Update RDP profile" : "Save RDP profile",
  ) as HTMLButtonElement;
  const formId = `sshbay-rdp-modal-form-${Math.random().toString(36).slice(2, 8)}`;
  submitBtn.setAttribute("form", formId);

  const form = el(
    "form",
    {
      id: formId,
      style: "display:flex;flex-direction:column;gap:12px;",
      onSubmit: async (ev: Event) => {
        ev.preventDefault();
        errBox.hidden = true;
        if (!draft.name.trim() || !draft.targetHost.trim()) {
          section = "connection";
          renderSection();
          errBox.textContent = "Enter both a profile name and a target RDP host.";
          errBox.hidden = false;
          return;
        }
        submitBtn.disabled = true;
        try {
          await opts.onSave(draftToRdpInput(draft), opts.editing?.id);
        } catch (err) {
          if (opts.onError) opts.onError(err);
          errBox.textContent = err instanceof Error ? err.message : String(err);
          errBox.hidden = false;
          submitBtn.disabled = false;
        }
      },
    },
    tabBar,
    panelHost,
    errBox,
  );

  const footer = el(
    "div",
    { className: "modal-foot" },
    el("button", { type: "button", className: "btn", onClick: opts.onCancel }, t("common.cancel")),
    submitBtn,
  );

  return { body: form, footer };
}

export function openRdpProfileModal(opts: {
  editing: RdpProfile | null;
  scopedServerId?: string | null;
  fleet: LiveServerSnapshot[];
  identities: IdentityProfile[];
  onSave: (input: RdpProfileInput, id?: string) => Promise<void>;
}): void {
  document.querySelectorAll("dialog.modal").forEach((d) => d.remove());
  let closeManaged = () => {};
  const title = opts.editing ? `${t("rdp.modalEditTitle")}: ${opts.editing.name}` : t("rdp.modalNewTitle");
  const { body, footer } = createRdpTabbedForm({
    editing: opts.editing,
    scopedServerId: opts.scopedServerId,
    fleet: opts.fleet,
    identities: opts.identities,
    onSave: async (input, id) => {
      await opts.onSave(input, id);
      closeManaged();
    },
    onCancel: () => closeManaged(),
  });

  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": title },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, title),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeManaged() }, icon("close", 16)),
    ),
    el("div", { className: "modal-body" }, body),
    footer,
  );
  closeManaged = showManagedModal(dialog);
}
