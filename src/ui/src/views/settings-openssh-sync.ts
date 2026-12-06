/**
 * Opt-in Managed OpenSSH Config Integration Settings card (`WP-B9` / `ADR-009` / `Decision 1A`).
 * Shows Windows vs WSL separation, sync status, external-edit warning, diff preview + explicit
 * one-time Include approval modal, and clean removal. Desktop-only for security.
 */

import { errMsg } from "../app-actions";
import { uxApi } from "../app-actions-ux";
import { el, icon, showManagedModal, statusPill } from "../dom";
import { t } from "../i18n";
import { isDesktopRuntime } from "../ipc";
import type { OpenSshSyncPreview, OpenSshSyncStatus } from "../types";

export interface OpenSshSyncCallbacks {
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  onSynced?: () => void;
}

export function renderOpenSshSyncSettingsGroup(cb: OpenSshSyncCallbacks): HTMLElement {
  const desktop = isDesktopRuntime();
  const bodySlot = el("div", { style: "display:flex;flex-direction:column;" });
  const section = el(
    "section",
    { id: "settings-openssh-sync", className: "settings-group" },
    el("div", { className: "settings-group-title" }, t("opensshSync.title")),
    bodySlot,
  );

  if (!desktop) {
    bodySlot.replaceChildren(
      el(
        "div",
        { className: "settings-row" },
        el(
          "div",
          { className: "settings-meta" },
          el("strong", null, t("opensshSync.title")),
          el("small", null, t("opensshSync.webOnlyNote")),
        ),
        statusPill("muted", t("opensshSync.desktopOnly")),
      ),
    );
    return section;
  }

  let confirmingRemove = false;

  const renderStatus = (st: OpenSshSyncStatus | null, loading: boolean, loadErr: string | null) => {
    const rows: HTMLElement[] = [];
    const pill = st?.dropInExists
      ? statusPill(st.externalModified ? "warn" : "ok", t("opensshSync.statusSynced", { count: st.syncedAliases.length }))
      : statusPill("muted", t("opensshSync.statusNotSynced"));

    const previewBtn = el(
      "button",
      {
        type: "button",
        className: "btn primary sm",
        disabled: loading,
        onClick: async () => {
          previewBtn.disabled = true;
          try {
            const preview = await uxApi.previewOpensshConfigSync();
            openPreviewModal(preview, () => {
              void loadStatus();
              cb.onSynced?.();
            }, cb.onFlash);
          } catch (err) {
            cb.onFlash("err", errMsg(err), err);
          } finally {
            previewBtn.disabled = false;
          }
        },
      },
      t("opensshSync.previewBtn"),
    ) as HTMLButtonElement;

    const removeControls: HTMLElement[] = [];
    if (st && (st.dropInExists || st.includePresent)) {
      if (!confirmingRemove) {
        removeControls.push(
          el(
            "button",
            {
              type: "button",
              className: "btn danger sm",
              onClick: () => {
                confirmingRemove = true;
                renderStatus(st, false, null);
              },
            },
            t("opensshSync.removeBtn"),
          ),
        );
      } else {
        removeControls.push(
          el(
            "button",
            {
              type: "button",
              className: "btn danger sm",
              onClick: async () => {
                try {
                  await uxApi.removeOpensshConfigSync(Boolean(st.externalModified));
                  confirmingRemove = false;
                  cb.onFlash("ok", t("opensshSync.removedOk"));
                  void loadStatus();
                  cb.onSynced?.();
                } catch (err) {
                  cb.onFlash("err", errMsg(err), err);
                }
              },
            },
            t("opensshSync.confirmRemove"),
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn ghost sm",
              onClick: () => {
                confirmingRemove = false;
                renderStatus(st, false, null);
              },
            },
            t("common.cancel"),
          ),
        );
      }
    }

    rows.push(
      el(
        "div",
        { className: "settings-row" },
        el(
          "div",
          { className: "settings-meta" },
          el("strong", null, t("opensshSync.subtitle")),
          el("small", null, st?.wslNote ?? t("opensshSync.wslNote")),
          st
            ? el("small", null, `${st.dropInPath} · ${t("opensshSync.directCount", { count: st.directServerCount })}`)
            : null,
        ),
        el("div", { className: "settings-ctrl" }, pill, previewBtn, ...removeControls),
      ),
    );
    if (st?.externalModified) {
      rows.push(
        el("div", { className: "banner warn", role: "alert", style: "margin:0 16px 12px;" }, t("opensshSync.externalWarn")),
      );
    }
    if (loadErr) {
      rows.push(
        el("div", { className: "banner err", role: "alert", style: "margin:0 16px 12px;" }, loadErr),
      );
    }
    bodySlot.replaceChildren(...rows);
  };

  const loadStatus = async () => {
    renderStatus(null, true, null);
    try {
      const st = await uxApi.getOpensshConfigSyncStatus();
      renderStatus(st, false, null);
    } catch (err) {
      renderStatus(null, false, errMsg(err));
    }
  };

  void loadStatus();
  return section;
}

function openPreviewModal(
  preview: OpenSshSyncPreview,
  onApplied: () => void,
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void,
): void {
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const includeChk = el("input", { type: "checkbox", checked: false }) as HTMLInputElement;
  const overwriteChk = el("input", { type: "checkbox", checked: false }) as HTMLInputElement;
  const applyBtn = el("button", { type: "button", className: "btn primary" }, t("opensshSync.applyBtn")) as HTMLButtonElement;

  const syncApplyEnabled = () => {
    const blockedByConflict = preview.conflicts.length > 0;
    const blockedByInclude = preview.needsIncludeApproval && !includeChk.checked;
    const blockedByExt = preview.externalModified && !overwriteChk.checked;
    applyBtn.disabled = blockedByConflict || blockedByInclude || blockedByExt;
  };
  includeChk.addEventListener("change", syncApplyEnabled);
  overwriteChk.addEventListener("change", syncApplyEnabled);
  syncApplyEnabled();

  let closeDlg = () => {};
  applyBtn.addEventListener("click", async () => {
    errBox.hidden = true;
    applyBtn.disabled = true;
    try {
      const res = await uxApi.applyOpensshConfigSync(
        includeChk.checked,
        overwriteChk.checked,
      );
      closeDlg();
      onFlash("ok", t("opensshSync.appliedOk", { count: res.exportedAliases.length }));
      onApplied();
    } catch (err) {
      errBox.textContent = errMsg(err);
      errBox.hidden = false;
      syncApplyEnabled();
    }
  });

  const conflictList = preview.conflicts.map((c) => `${c.alias} (${c.sourceFile})`).join(", ");
  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": t("opensshSync.modalTitle") },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, t("opensshSync.modalTitle")),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeDlg() }, icon("close", 15)),
    ),
    el(
      "div",
      { className: "modal-body" },
      el("div", { className: "muted" }, preview.wslNote),
      el("div", { className: "muted" }, t("opensshSync.configPathLabel", { path: preview.configPath })),
      el("div", { className: "muted" }, t("opensshSync.dropInPathLabel", { path: preview.dropInPath })),
      preview.conflicts.length > 0
        ? el("div", { className: "banner err", role: "alert" }, t("opensshSync.conflictWarn", { conflicts: conflictList }))
        : null,
      el("strong", null, t("opensshSync.configDiffHeading")),
      el("pre", { className: "command-box" }, preview.configDiff),
      el("strong", null, t("opensshSync.dropInHeading", { count: preview.exportedAliases.length })),
      el("pre", { className: "command-box" }, preview.dropInContent),
      preview.needsIncludeApproval
        ? el("label", { className: "check-item" }, includeChk, el("span", null, t("opensshSync.includeApprove")))
        : null,
      preview.externalModified
        ? el("label", { className: "check-item" }, overwriteChk, el("span", null, t("opensshSync.overwriteExternal")))
        : null,
      errBox,
    ),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn", onClick: () => closeDlg() }, t("common.cancel")),
      applyBtn,
    ),
  );
  closeDlg = showManagedModal(dialog);
}
