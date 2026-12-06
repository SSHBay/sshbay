import { el, statusPill } from "../dom";
import { t } from "../i18n";
import {
  discoveredSubtitle,
  humanizeAlias,
  parseServerImportText,
} from "../server-import";
import type { DiscoveredSshHost, ServerImportDraft } from "../types";

type ImportParseResult = ReturnType<typeof parseServerImportText>;

export interface DiscoverTabContext {
  discovered: DiscoveredSshHost[];
  selected: Set<string>;
  discTag: HTMLSelectElement;
  getInteractiveShell: () => boolean;
  onAddOne: (draft: ServerImportDraft) => Promise<void>;
  onImportBatch: (items: ServerImportDraft[]) => Promise<unknown>;
  onRefresh: () => Promise<void>;
  onClose: () => void;
  onClearErr: () => void;
  onError: (err: unknown) => void;
  bodyHost: HTMLElement;
  footHost: HTMLElement;
}

export function renderDiscoverModalTab(c: DiscoverTabContext): void {
  const unregistered = c.discovered.filter((h) => !h.alreadyRegistered && !h.managedBySshbay);
  const refreshBtn = el("button", {
    type: "button",
    className: "btn sm",
    onClick: async () => {
      refreshBtn.disabled = true;
      try { await c.onRefresh(); } finally { refreshBtn.disabled = false; }
    },
  }, "Rescan ~/.ssh/config");

  const buildDraft = (displayName: string, alias: string, tag: string): ServerImportDraft => ({
    displayName,
    alias,
    ...(tag ? { tag } : {}),
    interactiveShell: c.getInteractiveShell(),
  });

  const bulkBtn = el("button", { type: "button", className: "btn primary" }, "Import selected");
  const renderDiscoverFoot = (): void => {
    const picks = unregistered.filter((h) => c.selected.has(h.alias));
    bulkBtn.disabled = picks.length === 0;
    bulkBtn.textContent = picks.length > 0 ? `Import selected (${picks.length})` : "Import selected";
  };

  const listEl = c.discovered.length > 0
    ? el(
        "div",
        { className: "discovery-list" },
        ...c.discovered.map((host) => {
          const keyPill = host.hostKeyStatus === "pinned"
            ? statusPill("ok", "Pinned key")
            : host.hostKeyStatus === "hashed"
              ? statusPill("accent", "Hashed key")
              : statusPill("warn", "Key not pinned");
          const locked = Boolean(host.alreadyRegistered || host.managedBySshbay);
          const check = el("input", {
            type: "checkbox",
            disabled: locked,
            checked: !locked && c.selected.has(host.alias),
            "aria-label": `Select ${host.alias}`,
            onChange: () => {
              if (check.checked) c.selected.add(host.alias);
              else c.selected.delete(host.alias);
              renderDiscoverFoot();
            },
          });
          let actionCell: HTMLElement;
          if (host.managedBySshbay) {
            actionCell = statusPill("accent", t("opensshSync.managedBadge"));
          } else if (host.alreadyRegistered) {
            actionCell = statusPill("muted", "Added");
          } else {
            const addOneBtn = el("button", {
              type: "button",
              className: "btn primary sm",
              onClick: async () => {
                c.onClearErr();
                addOneBtn.disabled = true;
                try {
                  await c.onAddOne(buildDraft(humanizeAlias(host.alias), host.alias, c.discTag.value));
                  c.onClose();
                } catch (err) {
                  c.onError(err);
                  addOneBtn.disabled = false;
                }
              },
            }, "Add");
            actionCell = addOneBtn;
          }
          return el(
            "div",
            { className: "discovery-row" },
            el(
              "label",
              { className: "row-actions", style: "cursor:pointer;min-width:0;flex:1;" },
              check,
              el(
                "div",
                { style: "min-width:0;" },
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

  const tagRow = unregistered.length > 0 ? [el("label", { className: "field" }, "Assign tag on import (optional)", c.discTag)] : [];
  c.bodyHost.replaceChildren(
    el(
      "div",
      { className: "row-actions", style: "justify-content:space-between;" },
      el("span", { className: "muted" }, unregistered.length > 0 ? "Detected literal OpenSSH Host entries (read-only)." : "Configure hosts in ~/.ssh/config or add a Direct OpenSSH profile."),
      refreshBtn,
    ),
    listEl,
    ...tagRow,
  );

  bulkBtn.addEventListener("click", async () => {
    const picks = unregistered.filter((h) => c.selected.has(h.alias));
    if (picks.length === 0) return;
    c.onClearErr();
    bulkBtn.disabled = true;
    try {
      await c.onImportBatch(picks.map((h) => buildDraft(humanizeAlias(h.alias), h.alias, c.discTag.value)));
      c.onClose();
    } catch (err) {
      c.onError(err);
      bulkBtn.disabled = false;
    }
  });
  renderDiscoverFoot();
  c.footHost.replaceChildren(el("button", { type: "button", className: "btn", onClick: c.onClose }, "Cancel"), bulkBtn);
}

export interface ImportTabContext {
  getRaw: () => string;
  setRaw: (raw: string) => void;
  getInteractiveShell: () => boolean;
  onImportBatch: (items: ServerImportDraft[]) => Promise<unknown>;
  onClose: () => void;
  onClearErr: () => void;
  onError: (err: unknown) => void;
  bodyHost: HTMLElement;
  footHost: HTMLElement;
}

export function renderImportModalTab(c: ImportTabContext): void {
  let parsed: ImportParseResult = { items: [], warnings: [], errors: [] };
  const previewHost = el("div", null);
  const importBtn = el("button", { type: "button", className: "btn primary" }, "Import servers");

  const textArea = el("textarea", {
    className: "input textarea",
    value: c.getRaw(),
    placeholder: "name,host,user,port,tag\nProduction EU,203.0.113.10,ops,2222,Production\nStaging EU,203.0.113.20,deploy,22,Staging",
    onInput: () => {
      c.setRaw(textArea.value);
      refreshPreview();
    },
  });
  const fileInput = el("input", {
    type: "file",
    accept: ".csv,.json,.txt",
    className: "input",
    "aria-label": "Choose CSV or JSON server file",
    onChange: async () => {
      const f = fileInput.files?.[0];
      if (!f) return;
      const next = await f.text();
      c.setRaw(next);
      textArea.value = next;
      refreshPreview();
    },
  });

  function refreshPreview(): void {
    const raw = c.getRaw();
    parsed = raw.trim() ? parseServerImportText(raw) : { items: [], warnings: [], errors: [] };
    const nodes: HTMLElement[] = [];
    for (const w of parsed.warnings) nodes.push(el("div", { className: "banner warn" }, w));
    for (const e of parsed.errors) nodes.push(el("div", { className: "banner err", role: "alert" }, e));
    if (parsed.items.length > 0) {
      nodes.push(
        el("div", { className: "banner ok" },
          `${parsed.items.length} server(s) ready to import (${parsed.items.filter((i) => i.direct).length} direct OpenSSH, ${parsed.items.filter((i) => !i.direct).length} alias).`),
      );
    }
    previewHost.replaceChildren(...nodes);
    importBtn.disabled = parsed.items.length === 0 || parsed.errors.length > 0;
    importBtn.textContent = parsed.items.length > 0 ? `Import ${parsed.items.length} servers` : "Import servers";
  }

  importBtn.addEventListener("click", async () => {
    if (parsed.items.length === 0) return;
    c.onClearErr();
    importBtn.disabled = true;
    try {
      await c.onImportBatch(parsed.items.map((i) => ({ ...i, interactiveShell: c.getInteractiveShell() })));
      c.onClose();
    } catch (err) {
      c.onError(err);
      importBtn.disabled = false;
    }
  });

  c.bodyHost.replaceChildren(
    el("label", { className: "field" }, "Load local .csv or .json file", fileInput),
    el("label", { className: "field" }, "Or paste CSV / JSON server list (passwords/secrets are always ignored)", textArea),
    previewHost,
  );
  c.footHost.replaceChildren(el("button", { type: "button", className: "btn", onClick: c.onClose }, "Cancel"), importBtn);
  refreshPreview();
}
