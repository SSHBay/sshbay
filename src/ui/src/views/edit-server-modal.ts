import { el, icon, showManagedModal } from "../dom";
import type {
  DirectSshConfig,
  IdentityProfile,
  ServerProfile,
  ServerSshOptions,
  SshAuthMode,
  TransferProtocolPref,
} from "../types";
import { createSshExtraControls } from "./add-server-ssh-extra";

export function openEditProfileDialog(
  existing: ServerProfile,
  sshAliases: string[],
  onSave: (
    displayName: string,
    alias: string,
    direct: DirectSshConfig | null,
    notes: string,
    sshOptions: ServerSshOptions,
    authMode: SshAuthMode,
    transferProtocol: TransferProtocolPref,
  ) => Promise<void>,
  identities: IdentityProfile[] = [],
  initialAuthMode: SshAuthMode = "auto",
  initialTransferProtocol: TransferProtocolPref = "autoSftp",
): void {
  const nameIn = el("input", { className: "input", required: true, maxLength: 80, value: existing.displayName }) as HTMLInputElement;
  const aliasIn = el("input", { className: "input", required: true, maxLength: 63, value: existing.alias }) as HTMLInputElement;
  const hostIn = existing.direct ? (el("input", { className: "input", required: true, maxLength: 253, value: existing.direct.host }) as HTMLInputElement) : null;
  const userIn = existing.direct ? (el("input", { className: "input", required: true, maxLength: 64, value: existing.direct.user }) as HTMLInputElement) : null;
  const portIn = existing.direct ? (el("input", { className: "input", type: "number", min: 1, max: 65535, required: true, value: String(existing.direct.port) }) as HTMLInputElement) : null;
  const keyIn = existing.direct ? (el("input", { className: "input", maxLength: 260, value: existing.direct.identityFile ?? "", placeholder: "Optional key path" }) as HTMLInputElement) : null;
  const jumpIn = existing.direct ? (el("input", { className: "input", maxLength: 253, value: existing.direct.proxyJump ?? "", placeholder: "Optional jump host (-J)" }) as HTMLInputElement) : null;
  const extras = createSshExtraControls({
    initialNotes: existing.notes,
    initialSshOptions: existing.sshOptions,
    initialAuthMode,
    initialTransferProtocol,
    identities,
    keyInput: keyIn,
    userInput: userIn,
  });
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const saveBtn = el("button", { type: "submit", className: "btn primary" }, "Save changes") as HTMLButtonElement;

  const picker = !existing.direct && sshAliases.length > 0
    ? el("label", { className: "field" }, "Pick from ~/.ssh/config",
        el("select", { className: "select", onChange: (ev: Event) => {
          const v = (ev.currentTarget as HTMLSelectElement).value;
          if (v) aliasIn.value = v;
        } }, el("option", { value: "" }, "Keep or choose alias..."), ...sshAliases.map((a) => el("option", { value: a }, a))))
    : null;

  let closeDialog = () => {};
  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": "Edit server profile" },
    el("form", {
      onSubmit: async (ev: Event) => {
        ev.preventDefault();
        errBox.hidden = true;
        saveBtn.disabled = true;
        try {
          let nextDirect: DirectSshConfig | null = null;
          if (existing.direct && hostIn && userIn && portIn && keyIn && jumpIn) {
            const port = Number(portIn.value);
            if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Port must be between 1 and 65535.");
            nextDirect = { host: hostIn.value.trim(), user: userIn.value.trim(), port, identityFile: keyIn.value.trim() || null, proxyJump: jumpIn.value.trim() || null };
          }
          const extraVals = extras.getValues();
          await onSave(
            nameIn.value.trim(),
            aliasIn.value.trim(),
            nextDirect,
            extraVals.notes,
            extraVals.sshOptions,
            extraVals.authMode,
            extraVals.transferProtocol,
          );
          closeDialog();
        } catch (err) {
          errBox.textContent = err instanceof Error ? err.message : String(err);
          errBox.hidden = false;
          saveBtn.disabled = false;
        }
      },
    },
    el("div", { className: "modal-head" }, el("h3", null, "Edit server profile"),
      el("button", { type: "button", className: "icon-btn", "aria-label": "Close", onClick: () => closeDialog() }, icon("close", 16))),
    el("div", { className: "modal-body" },
      picker,
      el("div", { className: "form-grid" },
        el("label", { className: "field" }, "Server name", nameIn),
        el("label", { className: "field" }, existing.direct ? "Profile handle" : "OpenSSH alias", aliasIn),
      ),
      hostIn && userIn && portIn && keyIn
        ? el("div", { className: "form-grid" },
            el("label", { className: "field" }, "Host or IP", hostIn),
            el("label", { className: "field" }, "SSH user", userIn),
            el("label", { className: "field" }, "Port", portIn),
            el("label", { className: "field" }, "Identity file", keyIn),
            el("label", { className: "field" }, "Jump host (-J)", jumpIn),
          )
        : null,
      extras.element,
      errBox,
    ),
    el("div", { className: "modal-foot" },
      el("button", { type: "button", className: "btn", onClick: () => closeDialog() }, "Cancel"),
      saveBtn,
    )),
  );
  closeDialog = showManagedModal(dialog);
  nameIn.focus();
}
