import { el, icon, showManagedModal } from "../dom";
import { t } from "../i18n";
import { humanizeAlias, parseSshCommand, slugifyHandle, type AddServerTab } from "../server-import";
import type {
  DiscoveredSshHost,
  IdentityProfile,
  ImportServersResult,
  LiveServerSnapshot,
  RdpProfileInput,
  ServerImportDraft,
} from "../types";
import { renderPuttyModalTab } from "./add-server-putty";
import { createSshExtraControls } from "./add-server-ssh-extra";
import { renderDiscoverModalTab, renderImportModalTab } from "./add-server-tabs";
import { createRdpTabbedForm } from "./rdp-modal";
import { createConnectionTester } from "./ssh-diag-panel";

export interface AddServerCallbacks {
  fleet?: LiveServerSnapshot[];
  identities?: IdentityProfile[];
  runtimeMode?: "desktop" | "browser";
  onAddOne: (draft: ServerImportDraft) => Promise<void>;
  onImportBatch: (items: ServerImportDraft[]) => Promise<ImportServersResult>;
  onSaveRdp?: (input: RdpProfileInput) => Promise<void>;
  onRefreshDiscovery?: () => Promise<DiscoveredSshHost[]>;
}

const ENV_TAGS = ["", "Production", "Staging", "Dev", "Homelab"];

export function openAddServerDialog(
  initialDiscovered: DiscoveredSshHost[],
  aliases: string[],
  initialTab: AddServerTab,
  cb: AddServerCallbacks,
): void {
  document.querySelectorAll("dialog.modal").forEach((d) => d.remove());
  let discovered = [...initialDiscovered];
  const hasUnregistered = discovered.some((d) => !d.alreadyRegistered && !d.managedBySshbay);
  let activeTab: AddServerTab = initialTab === "discover" && !hasUnregistered && aliases.length === 0 ? "direct" : initialTab;

  const selected = new Set<string>(
    discovered.filter((d) => !d.alreadyRegistered && !d.managedBySshbay).slice(0, 10).map((d) => d.alias),
  );
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const tabBar = el("div", { className: "tabs" });
  const bodyHost = el("div", { style: "display:flex;flex-direction:column;gap:12px;" });
  const allowShell = el("input", { type: "checkbox", checked: true }) as HTMLInputElement;
  const shellRow = el(
    "label",
    { className: "row-actions", style: "cursor:pointer;padding:6px 2px;" },
    allowShell,
    el("span", null, "Allow interactive SSH terminal"),
    el("span", { className: "muted" }, "(Guided actions stay opt-in under Access & checks.)"),
  );
  const footHost = el("div", { className: "modal-foot" });
  let closeManaged = () => {};
  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": "Add server" },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, "Add server"),
      el("button", { type: "button", className: "icon-btn", "aria-label": "Close", onClick: () => closeDialog() }, icon("close", 16)),
    ),
    el("div", { className: "modal-body" }, tabBar, bodyHost, shellRow, errBox),
    footHost,
  );

  function closeDialog(): void {
    closeManaged();
  }

  function showErr(err: unknown): void {
    errBox.textContent = err instanceof Error ? err.message : String(err);
    errBox.hidden = false;
  }

  const pasteCmd = el("input", { className: "input", style: "flex:1;", placeholder: "ssh -p 2222 -i ~/.ssh/id_ed25519 ops@203.0.113.10", "aria-label": "Paste ssh command" }) as HTMLInputElement;
  const dName = el("input", { className: "input", required: true, maxLength: 80, placeholder: "e.g. Production EU" }) as HTMLInputElement;
  const dHandle = el("input", { className: "input", required: true, maxLength: 63, placeholder: "e.g. prod-eu" }) as HTMLInputElement;
  const dHost = el("input", { className: "input", required: true, maxLength: 253, placeholder: "e.g. 203.0.113.10 or vps.example.com" }) as HTMLInputElement;
  const dUser = el("input", { className: "input", required: true, maxLength: 64, placeholder: "e.g. root, ubuntu, ops" }) as HTMLInputElement;
  const dPort = el("input", { className: "input", type: "number", min: 1, max: 65535, required: true, value: "22" }) as HTMLInputElement;
  const dKey = el("input", { className: "input", maxLength: 260, placeholder: "Optional, e.g. ~/.ssh/id_ed25519" }) as HTMLInputElement;
  const dJump = el("input", { className: "input", maxLength: 253, placeholder: "Optional, e.g. bastion or ops@jump:22" }) as HTMLInputElement;
  const dTag = tagSelect("Direct connection environment tag");
  let handleEdited = false;
  let nameEdited = false;
  dName.addEventListener("input", () => { nameEdited = Boolean(dName.value.trim()); });
  dHandle.addEventListener("input", () => { handleEdited = Boolean(dHandle.value.trim()); });
  dHost.addEventListener("input", () => {
    const val = dHost.value.trim();
    if (!handleEdited && val) dHandle.value = slugifyHandle(val);
    if (!nameEdited && val) dName.value = humanizeAlias(val);
    updatePinPreview();
  });
  dUser.addEventListener("input", updatePinPreview);
  dPort.addEventListener("input", updatePinPreview);
  const pinPreview = el("code", null, "ssh <user>@<host>");
  function updatePinPreview(): void {
    const h = dHost.value.trim() || "<host>";
    const u = dUser.value.trim() || "<user>";
    const p = Number(dPort.value) || 22;
    pinPreview.textContent = p === 22 ? `ssh ${u}@${h}` : `ssh -p ${p} ${u}@${h}`;
  }

  const aName = el("input", { className: "input", required: true, maxLength: 80, placeholder: "e.g. Production EU" }) as HTMLInputElement;
  const aAlias = el("input", { className: "input", required: true, maxLength: 63, placeholder: "e.g. prod-web-01" }) as HTMLInputElement;
  const aTag = tagSelect("OpenSSH alias environment tag");
  const discTag = tagSelect("Discovered hosts environment tag");
  let importRaw = "";

  const identities = cb.identities ?? [];
  const directExtras = createSshExtraControls({ identities, keyInput: dKey, userInput: dUser });
  const aliasExtras = createSshExtraControls({ identities });

  function renderTabs(): void {
    const unregCount = discovered.filter((d) => !d.alreadyRegistered && !d.managedBySshbay).length;
    const defs: [AddServerTab, string][] = [
      ["discover", `From ~/.ssh/config${unregCount > 0 ? ` (${unregCount})` : ""}`],
      ["direct", "Quick connect"],
      ["alias", "OpenSSH alias"],
      ["putty", t("add.tabPutty")],
      ["import", "Import CSV / JSON"],
      ["rdp", t("add.tabRdp")],
    ];
    tabBar.replaceChildren(
      ...defs.map(([id, label]) =>
        el("button", {
          type: "button",
          className: "tab-btn",
          "aria-pressed": activeTab === id ? "true" : "false",
          onClick: () => {
            errBox.hidden = true;
            activeTab = id;
            renderTab();
          },
        }, label),
      ),
    );
  }

  function renderTab(): void {
    renderTabs();
    shellRow.hidden = activeTab === "rdp";
    if (activeTab === "discover") {
      renderDiscoverModalTab({
        discovered, selected, discTag, getInteractiveShell: () => allowShell.checked,
        onAddOne: cb.onAddOne, onImportBatch: cb.onImportBatch,
        onRefresh: async () => {
          if (!cb.onRefreshDiscovery) return;
          try { discovered = await cb.onRefreshDiscovery(); renderTab(); } catch (err) { showErr(err); }
        },
        onClose: closeDialog, onClearErr: () => { errBox.hidden = true; }, onError: showErr, bodyHost, footHost,
      });
    } else if (activeTab === "direct") renderDirectTab();
    else if (activeTab === "alias") renderAliasTab();
    else if (activeTab === "putty") {
      renderPuttyModalTab({
        getInteractiveShell: () => allowShell.checked,
        onAddOne: cb.onAddOne, onImportBatch: cb.onImportBatch,
        onClose: closeDialog, onClearErr: () => { errBox.hidden = true; }, onError: showErr, bodyHost, footHost,
      });
    } else if (activeTab === "rdp") {
      const rdpForm = createRdpTabbedForm({
        editing: null,
        fleet: cb.fleet ?? [],
        identities,
        onSave: async (input) => {
          if (cb.onSaveRdp) await cb.onSaveRdp(input);
          closeDialog();
        },
        onCancel: closeDialog,
        onError: showErr,
      });
      bodyHost.replaceChildren(rdpForm.body);
      footHost.replaceChildren(...Array.from(rdpForm.footer.childNodes));
    } else {
      renderImportModalTab({
        getRaw: () => importRaw, setRaw: (r) => { importRaw = r; }, getInteractiveShell: () => allowShell.checked,
        onImportBatch: cb.onImportBatch, onClose: closeDialog, onClearErr: () => { errBox.hidden = true; }, onError: showErr, bodyHost, footHost,
      });
    }
  }

  function renderDirectTab(): void {
    const parseBtn = el("button", {
      type: "button",
      className: "btn sm",
      onClick: () => {
        errBox.hidden = true;
        const parsed = parseSshCommand(pasteCmd.value);
        if (!parsed.ok) { showErr(parsed.error); return; }
        if (parsed.value.kind === "alias") {
          aAlias.value = parsed.value.alias;
          aName.value = parsed.value.displayName;
          activeTab = "alias";
          renderTab();
          return;
        }
        dName.value = parsed.value.displayName; nameEdited = true;
        dHandle.value = parsed.value.alias; handleEdited = true;
        dHost.value = parsed.value.direct.host;
        dUser.value = parsed.value.direct.user;
        dPort.value = String(parsed.value.direct.port);
        dKey.value = parsed.value.direct.identityFile ?? "";
        dJump.value = parsed.value.direct.proxyJump ?? "";
        updatePinPreview();
      },
    }, "Parse");

    const diag = createConnectionTester(() => ({
      alias: dHandle.value.trim() || "direct-probe",
      direct: {
        host: dHost.value.trim(), user: dUser.value.trim(), port: Number(dPort.value) || 22,
        identityFile: dKey.value.trim() || null, proxyJump: dJump.value.trim() || null,
      },
      authMode: directExtras.getValues().authMode,
      runtimeMode: cb.runtimeMode,
    }));

    const submitBtn = el("button", { type: "submit", className: "btn primary" }, "Add server") as HTMLButtonElement;
    const form = el(
      "form",
      {
        id: "sshbay-direct-form",
        style: "display:flex;flex-direction:column;gap:12px;",
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          errBox.hidden = true;
          submitBtn.disabled = true;
          try {
            const port = Number(dPort.value);
            if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Port must be between 1 and 65535.");
            const extra = directExtras.getValues();
            await cb.onAddOne({
              displayName: dName.value.trim(),
              alias: dHandle.value.trim(),
              direct: {
                host: dHost.value.trim(), user: dUser.value.trim(), port,
                identityFile: dKey.value.trim() || null, proxyJump: dJump.value.trim() || null,
              },
              ...(dTag.value ? { tag: dTag.value } : {}),
              interactiveShell: allowShell.checked,
              notes: extra.notes || null,
              sshOptions: extra.sshOptions,
              authMode: extra.authMode,
              transferProtocol: extra.transferProtocol,
            });
            closeDialog();
          } catch (err) {
            showErr(err);
            submitBtn.disabled = false;
          }
        },
      },
      el("div", { className: "field" }, "Paste existing ssh command (optional)", el("div", { className: "row-actions" }, pasteCmd, parseBtn)),
      el("div", { className: "form-grid" },
        el("label", { className: "field" }, "Server name", dName),
        el("label", { className: "field" }, "Profile handle", dHandle),
        el("label", { className: "field" }, "Host or IP", dHost),
        el("label", { className: "field" }, "SSH user", dUser),
        el("label", { className: "field" }, "Port", dPort),
        el("label", { className: "field" }, "Identity file (optional)", dKey),
        el("label", { className: "field" }, "Jump host -J (optional)", dJump),
        el("label", { className: "field" }, "Environment tag (optional)", dTag),
      ),
      directExtras.element,
      el("div", { className: "row-actions" }, diag.button),
      diag.resultHost,
      el("div", { className: "banner" },
        el("div", null,
          el("strong", null, "Native OpenSSH · ~/.ssh/config stays untouched"),
          el("p", { className: "muted", style: "margin-top:4px;" }, "Pin the host key once before connecting via ", pinPreview, ". Key authentication delegates to OpenSSH / ssh-agent; passwords are never stored."),
        ),
      ),
    );
    updatePinPreview();
    bodyHost.replaceChildren(form);
    submitBtn.setAttribute("form", "sshbay-direct-form");
    footHost.replaceChildren(el("button", { type: "button", className: "btn", onClick: closeDialog }, "Cancel"), submitBtn);
  }

  function renderAliasTab(): void {
    const picker = aliases.length > 0
      ? el("label", { className: "field" }, "Detected ~/.ssh/config aliases",
          el("select", {
            className: "select",
            onChange: (ev: Event) => {
              const picked = (ev.currentTarget as HTMLSelectElement).value;
              if (picked) {
                aAlias.value = picked;
                if (!aName.value.trim()) aName.value = humanizeAlias(picked);
              }
            },
          }, el("option", { value: "" }, "Pick an alias..."), ...aliases.map((a) => el("option", { value: a }, a))))
      : null;

    const diag = createConnectionTester(() => ({
      alias: aAlias.value.trim(),
      authMode: aliasExtras.getValues().authMode,
      runtimeMode: cb.runtimeMode,
    }));
    const saveBtn = el("button", { type: "submit", className: "btn primary" }, "Add server") as HTMLButtonElement;
    const form = el(
      "form",
      {
        id: "sshbay-alias-form",
        style: "display:flex;flex-direction:column;gap:12px;",
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          errBox.hidden = true;
          saveBtn.disabled = true;
          try {
            const extra = aliasExtras.getValues();
            await cb.onAddOne({
              displayName: aName.value.trim(),
              alias: aAlias.value.trim(),
              ...(aTag.value ? { tag: aTag.value } : {}),
              interactiveShell: allowShell.checked,
              notes: extra.notes || null,
              sshOptions: extra.sshOptions,
              authMode: extra.authMode,
              transferProtocol: extra.transferProtocol,
            });
            closeDialog();
          } catch (err) {
            showErr(err);
            saveBtn.disabled = false;
          }
        },
      },
      picker,
      el("div", { className: "form-grid" },
        el("label", { className: "field" }, "Server name", aName),
        el("label", { className: "field" }, "OpenSSH alias", aAlias),
      ),
      el("label", { className: "field" }, "Environment tag (optional)", aTag),
      aliasExtras.element,
      el("div", { className: "row-actions" }, diag.button),
      diag.resultHost,
      el("div", { className: "banner" },
        el("div", null,
          el("strong", null, "Before connecting via OpenSSH alias:"),
          el("p", { className: "muted", style: "margin-top:4px;" }, "Ensure Host/User/Key exist in ~/.ssh/config and its host key is pinned in ~/.ssh/known_hosts via ", el("code", null, "ssh <alias>"), "."),
        ),
      ),
    );
    bodyHost.replaceChildren(form);
    saveBtn.setAttribute("form", "sshbay-alias-form");
    footHost.replaceChildren(el("button", { type: "button", className: "btn", onClick: closeDialog }, "Cancel"), saveBtn);
  }

  renderTab();
  closeManaged = showManagedModal(dialog);
}

function tagSelect(ariaLabel: string): HTMLSelectElement {
  return el(
    "select",
    { className: "select", "aria-label": ariaLabel },
    ...ENV_TAGS.map((tVal) => el("option", { value: tVal }, tVal || "None")),
  ) as HTMLSelectElement;
}
