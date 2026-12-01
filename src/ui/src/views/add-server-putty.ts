/** Read-only PuTTY registry session discovery & import tab for + Add server. */

import { api } from "../app-actions";
import { el, statusPill } from "../dom";
import { t } from "../i18n";
import type { PuttyDiscoveryResult, PuttySessionCandidate, ServerImportDraft } from "../types";

export interface PuttyTabContext {
  getInteractiveShell: () => boolean;
  onAddOne: (draft: ServerImportDraft) => Promise<void>;
  onImportBatch: (items: ServerImportDraft[]) => Promise<unknown>;
  onClose: () => void;
  onClearErr: () => void;
  onError: (err: unknown) => void;
  bodyHost: HTMLElement;
  footHost: HTMLElement;
}

function candidateToDraft(s: PuttySessionCandidate, interactiveShell: boolean): ServerImportDraft {
  return {
    displayName: s.name,
    alias: s.alias,
    direct: { host: s.host, user: s.user, port: s.port, identityFile: null, proxyJump: null },
    interactiveShell,
    sshOptions: {
      closeOnExit: "always",
      keepaliveInterval: s.keepaliveInterval > 0 ? s.keepaliveInterval : 15,
    },
  };
}

export function renderPuttyModalTab(c: PuttyTabContext): void {
  const selected = new Set<string>();
  let data: PuttyDiscoveryResult | null = null;
  const listHost = el("div", null, el("div", { className: "muted" }, t("common.loading")));
  const importBtn = el("button", { type: "button", className: "btn primary", disabled: true }, "Import selected") as HTMLButtonElement;

  const updateFoot = (): void => {
    const count = data ? data.sessions.filter((s) => selected.has(s.alias)).length : 0;
    importBtn.disabled = count === 0;
    importBtn.textContent = count > 0 ? `Import selected (${count})` : "Import selected";
  };

  const renderList = (): void => {
    if (!data || data.sessions.length === 0) {
      const skipped = data && data.skippedUnsupported.length > 0
        ? el("div", { className: "banner warn", style: "margin-top:8px;" }, `${t("add.puttySkipped")} ${data.skippedUnsupported.map((s) => `${s.name} (${s.protocol})`).join(", ")}`)
        : null;
      listHost.replaceChildren(el("div", { className: "banner" }, t("add.puttyEmpty")), skipped ?? el("span", null));
      updateFoot();
      return;
    }
    const rows = data.sessions.map((s) => {
      const chk = el("input", {
        type: "checkbox",
        checked: selected.has(s.alias),
        "aria-label": `Select PuTTY session ${s.name}`,
        onChange: () => {
          if (chk.checked) selected.add(s.alias);
          else selected.delete(s.alias);
          updateFoot();
        },
      }) as HTMLInputElement;
      const addOneBtn = el("button", {
        type: "button",
        className: "btn primary sm",
        onClick: async () => {
          c.onClearErr();
          addOneBtn.disabled = true;
          try {
            await c.onAddOne(candidateToDraft(s, c.getInteractiveShell()));
            c.onClose();
          } catch (err) {
            c.onError(err);
            addOneBtn.disabled = false;
          }
        },
      }, "Add") as HTMLButtonElement;
      return el(
        "div",
        { className: "discovery-row" },
        el(
          "label",
          { className: "row-actions", style: "cursor:pointer;min-width:0;flex:1;" },
          chk,
          el(
            "div",
            { style: "min-width:0;" },
            el("div", null, el("strong", null, s.name)),
            el("div", { className: "muted" }, `${s.user}@${s.host}:${s.port}`),
          ),
        ),
        el(
          "div",
          { className: "row-actions" },
          s.ppkNotice ? statusPill("warn", t("add.puttyPpkBadge")) : null,
          s.agentFwdStripped ? statusPill("accent", t("add.puttyAgentStripped")) : null,
          addOneBtn,
        ),
      );
    });
    const hasPpk = data.sessions.some((s) => s.ppkNotice);
    const skippedBox = data.skippedUnsupported.length > 0
      ? el("div", { className: "banner warn" }, `${t("add.puttySkipped")} ${data.skippedUnsupported.map((s) => `${s.name} (${s.protocol})`).join(", ")}`)
      : null;
    listHost.replaceChildren(
      el("div", { className: "discovery-list" }, ...rows),
      hasPpk ? el("div", { className: "muted", style: "font-size:12px;margin-top:6px;" }, t("add.puttyPpkHint")) : el("span", null),
      skippedBox ?? el("span", null),
    );
    updateFoot();
  };

  const scan = async (): Promise<void> => {
    c.onClearErr();
    listHost.replaceChildren(el("div", { className: "muted" }, t("common.loading")));
    try {
      data = await api.discoverPuttySessions();
      selected.clear();
      for (const s of data.sessions.slice(0, 10)) selected.add(s.alias);
      renderList();
    } catch (err) {
      c.onError(err);
      listHost.replaceChildren(el("div", { className: "banner" }, t("add.puttyEmpty")));
      updateFoot();
    }
  };

  const rescanBtn = el("button", { type: "button", className: "btn sm", onClick: () => { void scan(); } }, t("add.puttyRescan"));
  importBtn.addEventListener("click", async () => {
    if (!data) return;
    const picks = data.sessions.filter((s) => selected.has(s.alias));
    if (picks.length === 0) return;
    c.onClearErr();
    importBtn.disabled = true;
    try {
      await c.onImportBatch(picks.map((s) => candidateToDraft(s, c.getInteractiveShell())));
      c.onClose();
    } catch (err) {
      c.onError(err);
      importBtn.disabled = false;
    }
  });

  c.bodyHost.replaceChildren(
    el("div", { className: "row-actions", style: "justify-content:space-between;" }, el("span", { className: "muted" }, t("add.puttyIntro")), rescanBtn),
    listHost,
  );
  c.footHost.replaceChildren(el("button", { type: "button", className: "btn", onClick: c.onClose }, t("common.cancel")), importBtn);
  void scan();
}
