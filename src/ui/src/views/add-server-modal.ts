import { el, icon, statusPill } from "../dom";
import {
  discoveredSubtitle,
  humanizeAlias,
  parseServerImportText,
  parseSshCommand,
  slugifyHandle,
  type AddServerTab,
} from "../server-import";
import type {
  DiscoveredSshHost,
  ImportServersResult,
  ServerImportDraft,
} from "../types";
import { createConnectionTester } from "./ssh-diag-panel";

export interface AddServerCallbacks {
  onAddOne: (draft: ServerImportDraft) => Promise<void>;
  onImportBatch: (items: ServerImportDraft[]) => Promise<ImportServersResult>;
  onRefreshDiscovery?: () => Promise<DiscoveredSshHost[]>;
}

const ENV_TAGS = ["", "Production", "Staging", "Dev", "Homelab"];

export function openAddServerDialog(
  initialDiscovered: DiscoveredSshHost[],
  aliases: string[],
  initialTab: AddServerTab,
  cb: AddServerCallbacks,
): void {
  let discovered = [...initialDiscovered];
  const hasUnregistered = discovered.some((d) => !d.alreadyRegistered);
  let activeTab: AddServerTab = initialTab === "discover" && !hasUnregistered && aliases.length === 0 ? "direct" : initialTab;

  const selected = new Set<string>(discovered.filter((d) => !d.alreadyRegistered).slice(0, 10).map((d) => d.alias));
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
  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": "Add server" },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, "Add server"),
      el("button", { type: "button", className: "icon-btn", "aria-label": "Close", onClick: closeDialog }, icon("close", 16)),
    ),
    el("div", { className: "modal-body" }, tabBar, bodyHost, shellRow, errBox),
    footHost,
  );

  function closeDialog(): void {
    dialog.close();
    dialog.remove();
  }

  function showErr(err: unknown): void {
    errBox.textContent = err instanceof Error ? err.message : String(err);
    errBox.hidden = false;
  }

  function buildDraft(displayName: string, alias: string, tag: string, direct?: ServerImportDraft["direct"]): ServerImportDraft {
    return { displayName, alias, ...(direct ? { direct } : {}), ...(tag ? { tag } : {}), interactiveShell: allowShell.checked };
  }

  // Shared direct-mode inputs
  const pasteCmd = el("input", { className: "input", style: "flex:1;", placeholder: "ssh -p 2222 -i ~/.ssh/id_ed25519 ops@203.0.113.10", "aria-label": "Paste ssh command" });
  const dName = el("input", { className: "input", required: true, maxLength: 80, placeholder: "e.g. Production EU" });
  const dHandle = el("input", { className: "input", required: true, maxLength: 63, placeholder: "e.g. prod-eu" });
  const dHost = el("input", { className: "input", required: true, maxLength: 253, placeholder: "e.g. 203.0.113.10 or vps.example.com" });
  const dUser = el("input", { className: "input", required: true, maxLength: 64, placeholder: "e.g. ops", value: "ubuntu" });
  const dPort = el("input", { className: "input", type: "number", min: 1, max: 65535, required: true, value: "22" });
  const dKey = el("input", { className: "input", maxLength: 260, placeholder: "Optional, e.g. ~/.ssh/id_ed25519" });
  const dJump = el("input", { className: "input", maxLength: 253, placeholder: "Optional, e.g. bastion or ops@jump:22" });
  const dTag = tagSelect("Direct connection environment tag");
  let handleEdited = false;
  dHandle.addEventListener("input", () => { handleEdited = Boolean(dHandle.value.trim()); });
  dHost.addEventListener("input", () => {
    if (!handleEdited && dHost.value.trim()) dHandle.value = slugifyHandle(dHost.value);
    if (!dName.value.trim() && dHost.value.trim()) dName.value = humanizeAlias(dHost.value);
    updatePinPreview();
  });
  dUser.addEventListener("input", updatePinPreview);
  dPort.addEventListener("input", updatePinPreview);
  const pinPreview = el("code", null, "ssh ubuntu@<host>");
  function updatePinPreview(): void {
    const h = dHost.value.trim() || "<host>";
    const u = dUser.value.trim() || "ubuntu";
    const p = Number(dPort.value) || 22;
    pinPreview.textContent = p === 22 ? `ssh ${u}@${h}` : `ssh -p ${p} ${u}@${h}`;
  }

  // Shared alias-mode inputs
  const aName = el("input", { className: "input", required: true, maxLength: 80, placeholder: "e.g. Production EU" });
  const aAlias = el("input", { className: "input", required: true, maxLength: 63, placeholder: "e.g. prod-web-01" });
  const aTag = tagSelect("OpenSSH alias environment tag");

  // Shared bulk-import state
  let importRaw = "";
  let parsedImport = parseServerImportText("");

  function renderTabs(): void {
    const defs: [AddServerTab, string][] = [
      ["discover", `From ~/.ssh/config${discovered.filter((d) => !d.alreadyRegistered).length > 0 ? ` (${discovered.filter((d) => !d.alreadyRegistered).length})` : ""}`],
      ["direct", "Quick connect"],
      ["alias", "OpenSSH alias"],
      ["import", "Import CSV / JSON"],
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
    if (activeTab === "discover") renderDiscoverTab();
    else if (activeTab === "direct") renderDirectTab();
    else if (activeTab === "alias") renderAliasTab();
    else renderImportTab();
  }

  function renderDiscoverTab(): void {
    const discTag = tagSelect("Discovered hosts environment tag");
    const unregistered = discovered.filter((d) => !d.alreadyRegistered);
    const refreshBtn = el("button", {
      type: "button",
      className: "btn sm",
      onClick: async () => {
        if (!cb.onRefreshDiscovery) return;
        refreshBtn.disabled = true;
        try {
          discovered = await cb.onRefreshDiscovery();
          renderTab();
        } catch (err) {
          showErr(err);
        } finally {
          refreshBtn.disabled = false;
        }
      },
    }, icon("refresh", 14), "Rescan ~/.ssh/config");

    const listEl = discovered.length > 0
      ? el(
          "div",
          { className: "discovery-list" },
          ...discovered.map((host) => {
            const keyPill = host.hostKeyStatus === "pinned"
              ? statusPill("ok", "Pinned key")
              : host.hostKeyStatus === "hashed"
                ? statusPill("accent", "Hashed key")
                : statusPill("warn", "Key not pinned");
            const check = el("input", {
              type: "checkbox",
              disabled: host.alreadyRegistered,
              checked: !host.alreadyRegistered && selected.has(host.alias),
              "aria-label": `Select ${host.alias}`,
              onChange: () => {
                if (check.checked) selected.add(host.alias);
                else selected.delete(host.alias);
                renderDiscoverFoot();
              },
            });
            let actionCell: HTMLElement;
            if (host.alreadyRegistered) {
              actionCell = statusPill("muted", "Added");
            } else {
              const addOneBtn = el("button", {
                type: "button",
                className: "btn primary sm",
                onClick: async () => {
                  errBox.hidden = true;
                  addOneBtn.disabled = true;
                  try {
                    await cb.onAddOne(buildDraft(humanizeAlias(host.alias), host.alias, discTag.value));
                    closeDialog();
                  } catch (err) {
                    showErr(err);
                    addOneBtn.disabled = false;
                  }
                },
              }, "Add");
              actionCell = addOneBtn;
            }
            return el(
              "div",
              { className: "discovery-row" },
              el("label", { className: "row-actions", style: "cursor:pointer;min-width:0;flex:1;" },
                check,
                el("div", { style: "min-width:0;" },
                  el("div", null, el("strong", null, host.alias)),
                  el("div", { className: "muted" }, discoveredSubtitle(host)),
                ),
              ),
              el("div", { className: "row-actions" }, keyPill, actionCell),
            );
          }),
        )
      : el(
          "div",
          { className: "banner" },
          el("span", null, "No literal Host entries were found in ~/.ssh/config or Include files yet. Use Quick connect for instant host:port setup, or switch to Import CSV / JSON."),
        );

    const tagRow = unregistered.length > 0 ? [el("label", { className: "field" }, "Assign tag on import (optional)", discTag)] : [];
    bodyHost.replaceChildren(
      el("div", { className: "row-actions", style: "justify-content:space-between;" },
        el("span", { className: "muted" }, unregistered.length > 0 ? "Detected literal OpenSSH Host entries (read-only)." : "Configure hosts in ~/.ssh/config or add a Direct OpenSSH profile."),
        refreshBtn,
      ),
      listEl,
      ...tagRow,
    );

    const bulkBtn = el("button", { type: "button", className: "btn primary" }, "Import selected");
    function renderDiscoverFoot(): void {
      const picks = unregistered.filter((h) => selected.has(h.alias));
      bulkBtn.disabled = picks.length === 0;
      bulkBtn.textContent = picks.length > 0 ? `Import selected (${picks.length})` : "Import selected";
    }
    bulkBtn.addEventListener("click", async () => {
      const picks = unregistered.filter((h) => selected.has(h.alias));
      if (picks.length === 0) return;
      errBox.hidden = true;
      bulkBtn.disabled = true;
      try {
        await cb.onImportBatch(picks.map((h) => buildDraft(humanizeAlias(h.alias), h.alias, discTag.value)));
        closeDialog();
      } catch (err) {
        showErr(err);
        bulkBtn.disabled = false;
      }
    });
    renderDiscoverFoot();
    footHost.replaceChildren(el("button", { type: "button", className: "btn", onClick: closeDialog }, "Cancel"), bulkBtn);
  }

  function renderDirectTab(): void {
    const parseBtn = el("button", {
      type: "button",
      className: "btn sm",
      onClick: () => {
        errBox.hidden = true;
        const parsed = parseSshCommand(pasteCmd.value);
        if (!parsed.ok) {
          showErr(parsed.error);
          return;
        }
        if (parsed.value.kind === "alias") {
          aAlias.value = parsed.value.alias;
          aName.value = parsed.value.displayName;
          activeTab = "alias";
          renderTab();
          return;
        }
        dName.value = parsed.value.displayName;
        dHandle.value = parsed.value.alias;
        handleEdited = true;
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
        host: dHost.value.trim(),
        user: dUser.value.trim() || "ubuntu",
        port: Number(dPort.value) || 22,
        identityFile: dKey.value.trim() || null,
        proxyJump: dJump.value.trim() || null,
      },
    }));

    const submitBtn = el("button", { type: "submit", className: "btn primary" }, "Add server");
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
            await cb.onAddOne(buildDraft(dName.value.trim(), dHandle.value.trim(), dTag.value, {
              host: dHost.value.trim(),
              user: dUser.value.trim(),
              port,
              identityFile: dKey.value.trim() || null,
              proxyJump: dJump.value.trim() || null,
            }));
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

    const diag = createConnectionTester(() => ({ alias: aAlias.value.trim() }));
    const saveBtn = el("button", { type: "submit", className: "btn primary" }, "Add server");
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
            await cb.onAddOne(buildDraft(aName.value.trim(), aAlias.value.trim(), aTag.value));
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

  function renderImportTab(): void {
    const fileInput = el("input", {
      type: "file",
      accept: ".csv,.json,.txt",
      className: "input",
      "aria-label": "Choose CSV or JSON server file",
      onChange: async () => {
        const f = fileInput.files?.[0];
        if (!f) return;
        importRaw = await f.text();
        textArea.value = importRaw;
        refreshPreview();
      },
    });
    const textArea = el("textarea", {
      className: "input textarea",
      value: importRaw,
      placeholder: "name,host,user,port,tag\nProduction EU,203.0.113.10,ops,2222,Production\nStaging EU,203.0.113.20,deploy,22,Staging",
      onInput: () => {
        importRaw = textArea.value;
        refreshPreview();
      },
    });
    const previewHost = el("div", null);
    const importBtn = el("button", { type: "button", className: "btn primary" }, "Import servers");

    function refreshPreview(): void {
      parsedImport = importRaw.trim() ? parseServerImportText(importRaw) : { items: [], warnings: [], errors: [] };
      const nodes: HTMLElement[] = [];
      for (const w of parsedImport.warnings) nodes.push(el("div", { className: "banner warn" }, w));
      for (const e of parsedImport.errors) nodes.push(el("div", { className: "banner err" }, e));
      if (parsedImport.items.length > 0) {
        nodes.push(
          el("div", { className: "banner ok" },
            `${parsedImport.items.length} server(s) ready to import (${parsedImport.items.filter((i) => i.direct).length} direct OpenSSH, ${parsedImport.items.filter((i) => !i.direct).length} alias).`),
        );
      }
      previewHost.replaceChildren(...nodes);
      importBtn.disabled = parsedImport.items.length === 0 || parsedImport.errors.length > 0;
      importBtn.textContent = parsedImport.items.length > 0 ? `Import ${parsedImport.items.length} servers` : "Import servers";
    }

    importBtn.addEventListener("click", async () => {
      if (parsedImport.items.length === 0) return;
      errBox.hidden = true;
      importBtn.disabled = true;
      try {
        await cb.onImportBatch(parsedImport.items.map((i) => ({ ...i, interactiveShell: allowShell.checked })));
        closeDialog();
      } catch (err) {
        showErr(err);
        importBtn.disabled = false;
      }
    });

    bodyHost.replaceChildren(
      el("label", { className: "field" }, "Load local .csv or .json file", fileInput),
      el("label", { className: "field" }, "Or paste CSV / JSON server list (passwords/secrets are always ignored)", textArea),
      previewHost,
    );
    footHost.replaceChildren(el("button", { type: "button", className: "btn", onClick: closeDialog }, "Cancel"), importBtn);
    refreshPreview();
  }

  dialog.addEventListener("cancel", () => dialog.remove());
  document.body.appendChild(dialog);
  renderTab();
  dialog.showModal();
}

function tagSelect(ariaLabel: string): HTMLSelectElement {
  return el(
    "select",
    { className: "select", "aria-label": ariaLabel },
    ...ENV_TAGS.map((t) => el("option", { value: t }, t || "None")),
  ) as HTMLSelectElement;
}
