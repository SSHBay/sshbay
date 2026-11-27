import { el, icon } from "../dom";
import type { DirectSshConfig, ServerProfile } from "../types";

export function openEditProfileDialog(
  existing: ServerProfile,
  sshAliases: string[],
  onSave: (displayName: string, alias: string, direct: DirectSshConfig | null) => Promise<void>,
): void {
  const nameIn = el("input", { className: "input", required: true, maxLength: 80, value: existing.displayName });
  const aliasIn = el("input", { className: "input", required: true, maxLength: 63, value: existing.alias });
  const hostIn = existing.direct ? el("input", { className: "input", required: true, maxLength: 253, value: existing.direct.host }) : null;
  const userIn = existing.direct ? el("input", { className: "input", required: true, maxLength: 64, value: existing.direct.user }) : null;
  const portIn = existing.direct ? el("input", { className: "input", type: "number", min: 1, max: 65535, required: true, value: String(existing.direct.port) }) : null;
  const keyIn = existing.direct ? el("input", { className: "input", maxLength: 260, value: existing.direct.identityFile ?? "", placeholder: "Optional key path" }) : null;
  const jumpIn = existing.direct ? el("input", { className: "input", maxLength: 253, value: existing.direct.proxyJump ?? "", placeholder: "Optional jump host (-J)" }) : null;
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const saveBtn = el("button", { type: "submit", className: "btn primary" }, "Save changes");

  const picker = !existing.direct && sshAliases.length > 0
    ? el("label", { className: "field" }, "Pick from ~/.ssh/config",
        el("select", { className: "select", onChange: (ev: Event) => {
          const v = (ev.currentTarget as HTMLSelectElement).value;
          if (v) aliasIn.value = v;
        } }, el("option", { value: "" }, "Keep or choose alias..."), ...sshAliases.map((a) => el("option", { value: a }, a))))
    : null;

  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": "Edit server profile" },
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
          await onSave(nameIn.value.trim(), aliasIn.value.trim(), nextDirect);
          dialog.close();
          dialog.remove();
        } catch (err) {
          errBox.textContent = err instanceof Error ? err.message : String(err);
          errBox.hidden = false;
          saveBtn.disabled = false;
        }
      },
    },
    el("div", { className: "modal-head" }, el("h3", null, "Edit server profile"),
      el("button", { type: "button", className: "icon-btn", "aria-label": "Close", onClick: () => { dialog.close(); dialog.remove(); } }, icon("close", 16))),
    el("div", { className: "modal-body" },
      picker,
      el("label", { className: "field" }, "Server name", nameIn),
      el("label", { className: "field" }, existing.direct ? "Profile handle" : "OpenSSH alias", aliasIn),
      hostIn && userIn && portIn && keyIn
        ? el("div", { className: "form-grid" },
            el("label", { className: "field" }, "Host or IP", hostIn),
            el("label", { className: "field" }, "SSH user", userIn),
            el("label", { className: "field" }, "Port", portIn),
            el("label", { className: "field" }, "Identity file", keyIn),
            el("label", { className: "field" }, "Jump host (-J)", jumpIn),
          )
        : null,
      errBox,
    ),
    el("div", { className: "modal-foot" },
      el("button", { type: "button", className: "btn", onClick: () => { dialog.close(); dialog.remove(); } }, "Cancel"),
      saveBtn,
    )),
  );
  dialog.addEventListener("cancel", () => dialog.remove());
  document.body.appendChild(dialog);
  dialog.showModal();
  nameIn.focus();
}
