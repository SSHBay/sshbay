/** Unified Asset dialogs: create/edit, delete, merge and link transport (ADR-008). Errors stay inside the open dialog. */

import { errMsg } from "../app-actions";
import { assetApi } from "../asset-ops";
import { type Child, el, showManagedModal } from "../dom";
import { extractErrorCode, showInlineError } from "../error-guidance";
import { t } from "../i18n";
import type { AssetTransport, ManagedAsset } from "../types";

export interface AssetsPanelCallbacks {
  onRefresh: () => Promise<void>;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

export const ASSETS_CARD_ID = "unified-assets-card";

export function osFamilyLabel(fam: string): string {
  switch (fam) {
    case "linux": return t("assets.osLinux");
    case "windows": return t("assets.osWindows");
    case "macos": return t("assets.osMacos");
    case "other": return t("assets.osOther");
    default: return t("assets.osUnknown");
  }
}

export function transportLabel(tr: AssetTransport): string {
  return tr.profileLabel || tr.profileEndpoint || tr.id;
}

/** Focus targets for when the button that opened a dialog was re-rendered away (WCAG 2.4.3). */
export function assetFocusTargets(assetId: string | null, action: string): string[] {
  const card = `#${ASSETS_CARD_ID}`;
  if (!assetId) return [`${card} [data-action="${action}"]`, card];
  const row = `${card} tr[data-asset-id="${CSS.escape(assetId)}"]`;
  return [`${row} [data-action="${action}"]`, `${row} [data-action="edit"]`, card];
}

function errorBox(): { box: HTMLElement; show: (err: unknown) => void; clear: () => void } {
  const box = el("div", { className: "banner err", role: "alert", hidden: true });
  return {
    box,
    show: (err) => showInlineError(box, err),
    clear: () => {
      box.textContent = "";
      box.hidden = true;
    },
  };
}

function dialogShell(idBase: string, heading: HTMLElement, onClose: () => void, ...content: Child[]): HTMLDialogElement {
  heading.id = `${idBase}-title`;
  return el(
    "dialog",
    { className: "modal", "aria-labelledby": heading.id },
    el(
      "div",
      { className: "modal-head" },
      heading,
      el("button", { type: "button", className: "btn ghost sm", onClick: onClose }, t("common.close")),
    ),
    ...content,
  ) as HTMLDialogElement;
}

/** Reloads while the dialog is still open, then closes it so focus lands on the re-rendered panel. */
async function finishAction(
  cb: AssetsPanelCallbacks,
  closeModal: () => void,
  tone: "ok" | "warn",
  text: string,
): Promise<void> {
  let refreshErr: unknown = null;
  try {
    await cb.onRefresh();
  } catch (err) {
    refreshErr = err;
  }
  closeModal();
  if (refreshErr) cb.onFlash("warn", t("assets.savedReloadFailed", { message: errMsg(refreshErr) }), refreshErr);
  else cb.onFlash(tone, text);
}

function textInput(value: string | null | undefined, maxLength: number, placeholder: string): HTMLInputElement {
  return el("input", { className: "input", type: "text", maxLength, value: value ?? "", placeholder }) as HTMLInputElement;
}

export function openAssetEditorModal(existing: ManagedAsset | null, cb: AssetsPanelCallbacks): void {
  const nameIn = textInput(existing?.displayName, 80, t("assets.namePlaceholder"));
  nameIn.required = true;
  const famSel = el(
    "select",
    { className: "select" },
    ...(["unknown", "linux", "windows", "macos", "other"] as const).map((v) =>
      el("option", { value: v, selected: (existing?.osFamily ?? "unknown") === v }, osFamilyLabel(v)),
    ),
  ) as HTMLSelectElement;
  const distroIn = textInput(existing?.osDistro, 80, t("assets.distroPlaceholder"));
  const verIn = textInput(existing?.osVersion, 64, t("assets.versionPlaceholder"));
  const buildIn = textInput(existing?.osBuild, 64, t("assets.buildPlaceholder"));
  const archSel = el(
    "select",
    { className: "select" },
    el("option", { value: "", selected: !existing?.arch }, t("assets.archNone")),
    ...(["x86_64", "arm64", "riscv64", "other", "unknown"] as const).map((v) =>
      el("option", { value: v, selected: existing?.arch === v }, v),
    ),
  ) as HTMLSelectElement;
  const notesIn = el("textarea", {
    className: "input",
    rows: 2,
    maxLength: 2000,
    placeholder: t("assets.notesPlaceholder"),
  }, existing?.notes ?? "") as HTMLTextAreaElement;
  const err = errorBox();
  const descId = "asset-edit-desc";

  let closeModal = () => {};
  const submitBtn = el(
    "button",
    { type: "submit", className: "btn primary sm" },
    existing ? t("assets.saveBtn") : t("assets.createBtn"),
  ) as HTMLButtonElement;
  const form = el(
    "form",
    {
      className: "modal-body",
      onSubmit: async (ev: Event) => {
        ev.preventDefault();
        err.clear();
        submitBtn.disabled = true;
        const displayName = nameIn.value.trim();
        try {
          if (existing) {
            await assetApi.updateAssetMetadata(existing, {
              displayName,
              // A conflicting asset is resolved by declaring its OS family, even when the family stays the same.
              ...(famSel.value !== existing.osFamily || existing.osSource === "conflicting" ? { osFamily: famSel.value } : {}),
              osDistro: distroIn.value.trim(),
              osVersion: verIn.value.trim(),
              osBuild: buildIn.value.trim(),
              arch: archSel.value,
              notes: notesIn.value.trim(),
            });
          } else {
            await assetApi.createAsset({
              displayName,
              osFamily: famSel.value,
              osDistro: distroIn.value.trim() || null,
              osVersion: verIn.value.trim() || null,
              osBuild: buildIn.value.trim() || null,
              arch: archSel.value || null,
              notes: notesIn.value.trim() || null,
            });
          }
        } catch (e) {
          err.show(e);
          submitBtn.disabled = false;
          return;
        }
        await finishAction(cb, closeModal, "ok", t(existing ? "assets.updatedOk" : "assets.createdOk", { name: displayName }));
      },
    },
    el("p", { id: descId, className: "muted" }, existing ? t("assets.editDesc", { name: existing.displayName }) : t("assets.newDesc")),
    err.box,
    el("label", { className: "field" }, el("span", null, t("assets.nameLabel")), nameIn),
    el("label", { className: "field" }, el("span", null, t("assets.osFamily")), famSel),
    el("label", { className: "field" }, el("span", null, t("assets.distroLabel")), distroIn),
    el("label", { className: "field" }, el("span", null, t("assets.versionLabel")), verIn),
    el("label", { className: "field" }, el("span", null, t("assets.buildLabel")), buildIn),
    el("label", { className: "field" }, el("span", null, t("assets.arch")), archSel),
    el("label", { className: "field" }, el("span", null, t("assets.notesLabel")), notesIn),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.cancel")),
      submitBtn,
    ),
  );

  const dlg = dialogShell(
    "asset-edit",
    el("h3", null, existing ? t("assets.editTitle") : t("assets.newTitle")),
    () => closeModal(),
    form,
  );
  closeModal = showManagedModal(dlg, {
    describedBy: descId,
    fallbackFocus: assetFocusTargets(existing?.id ?? null, existing ? "edit" : "new-asset"),
  });
}

export function openDeleteAssetModal(asset: ManagedAsset, cb: AssetsPanelCallbacks): void {
  let closeModal = () => {};
  const err = errorBox();
  const descId = "asset-del-desc";
  const bastionBox = el("div", { className: "banner warn", role: "alert", hidden: true });
  const cancelBtn = el("button", { type: "button", className: "btn sm" }, t("common.cancel")) as HTMLButtonElement;
  const detachBtn = el("button", { type: "button", className: "btn sm" }, t("assets.deleteDetach")) as HTMLButtonElement;
  const deleteBtn = el("button", { type: "button", className: "btn danger sm" }, t("assets.deleteProfiles")) as HTMLButtonElement;
  const bastionDetachBtn = el("button", { type: "button", className: "btn sm", hidden: true }, t("assets.bastionDetach")) as HTMLButtonElement;
  const bastionDeleteBtn = el("button", { type: "button", className: "btn danger sm", hidden: true }, t("assets.bastionDelete")) as HTMLButtonElement;
  const actionBtns = [detachBtn, deleteBtn, bastionDetachBtn, bastionDeleteBtn];
  const setBusy = (busy: boolean) => actionBtns.forEach((b) => { b.disabled = busy; });

  const runDelete = async (mode: "detach" | "delete", dependentRdpAction?: "detach" | "delete") => {
    err.clear();
    setBusy(true);
    try {
      await assetApi.deleteAsset(asset, mode, dependentRdpAction);
    } catch (e) {
      setBusy(false);
      if (mode === "delete" && !dependentRdpAction && extractErrorCode(e) === "bastionHasDependentRdp") {
        // The dependent RDP choice replaces the first step inside this dialog.
        bastionBox.replaceChildren(
          el("strong", null, t("assets.bastionModalTitle")),
          el("p", null, errMsg(e)),
          el("p", null, t("assets.bastionModalHint", { name: asset.displayName })),
        );
        bastionBox.hidden = false;
        detachBtn.hidden = true;
        deleteBtn.hidden = true;
        bastionDetachBtn.hidden = false;
        bastionDeleteBtn.hidden = false;
        bastionDetachBtn.focus();
        return;
      }
      err.show(e);
      return;
    }
    await finishAction(cb, closeModal, "ok", t("assets.deletedOk", { name: asset.displayName }));
  };
  cancelBtn.addEventListener("click", () => closeModal());
  detachBtn.addEventListener("click", () => { void runDelete("detach"); });
  deleteBtn.addEventListener("click", () => { void runDelete("delete"); });
  bastionDetachBtn.addEventListener("click", () => { void runDelete("delete", "detach"); });
  bastionDeleteBtn.addEventListener("click", () => { void runDelete("delete", "delete"); });

  const dlg = dialogShell(
    "asset-del",
    el("h3", null, t("assets.deleteTitle")),
    () => closeModal(),
    el(
      "div",
      { className: "modal-body" },
      el(
        "div",
        { id: descId },
        el("p", null, t("assets.deletePrompt", { name: asset.displayName, count: asset.transports.length })),
        el("p", { className: "muted" }, t("assets.deleteHint")),
      ),
      err.box,
      bastionBox,
    ),
    el("div", { className: "modal-foot" }, cancelBtn, ...actionBtns),
  );
  closeModal = showManagedModal(dlg, { describedBy: descId, fallbackFocus: assetFocusTargets(null, "new-asset") });
}

/** Merge confirmation: the operator picks the asset to keep; the other one is removed after its transports move. */
export function openMergeAssetsModal(first: ManagedAsset, second: ManagedAsset, cb: AssetsPanelCallbacks): void {
  let closeModal = () => {};
  let keep = first;
  let remove = second;
  let force = false;
  const err = errorBox();
  const descId = "asset-merge-desc";
  const heading = el("h3", null, t("assets.mergeTitle"));
  const keepSel = el(
    "select",
    { className: "select" },
    ...[first, second].map((a) =>
      el("option", { value: a.id }, t("assets.mergeKeepOption", { name: a.displayName, count: a.transports.length })),
    ),
  ) as HTMLSelectElement;
  const summary = el("p", { id: descId, "aria-live": "polite" });
  const conflictBox = el("div", { className: "banner warn", role: "alert", hidden: true });
  const confirmBtn = el("button", { type: "button", className: "btn primary sm" }) as HTMLButtonElement;
  const sync = () => {
    summary.textContent = t("assets.mergeSummary", {
      keep: keep.displayName,
      remove: remove.displayName,
      count: remove.transports.length,
    });
    confirmBtn.textContent = force ? t("assets.forceMerge") : t("assets.mergeConfirm", { name: keep.displayName });
    confirmBtn.className = force ? "btn danger sm" : "btn primary sm";
    heading.textContent = force ? t("assets.conflictTitle") : t("assets.mergeTitle");
  };
  keepSel.addEventListener("change", () => {
    keep = keepSel.value === second.id ? second : first;
    remove = keep === first ? second : first;
    force = false;
    conflictBox.hidden = true;
    err.clear();
    sync();
  });
  confirmBtn.addEventListener("click", async () => {
    err.clear();
    confirmBtn.disabled = true;
    keepSel.disabled = true;
    try {
      await assetApi.mergeAssets(keep, remove, force);
    } catch (e) {
      confirmBtn.disabled = false;
      keepSel.disabled = false;
      if (!force && extractErrorCode(e) === "assetIdentityConflict") {
        force = true;
        conflictBox.replaceChildren(el("p", null, errMsg(e)), el("p", null, t("assets.conflictHint")));
        conflictBox.hidden = false;
        sync();
        return;
      }
      err.show(e);
      return;
    }
    await finishAction(
      cb,
      closeModal,
      force ? "warn" : "ok",
      force ? t("assets.mergedConflict") : t("assets.mergedNamedOk", { keep: keep.displayName, remove: remove.displayName }),
    );
  });
  sync();

  const dlg = dialogShell(
    "asset-merge",
    heading,
    () => closeModal(),
    el(
      "div",
      { className: "modal-body" },
      el("label", { className: "field" }, el("span", null, t("assets.mergeKeepLabel")), keepSel),
      summary,
      el("p", { className: "muted" }, t("assets.mergeHint")),
      conflictBox,
      err.box,
    ),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.cancel")),
      confirmBtn,
    ),
  );
  closeModal = showManagedModal(dlg, {
    describedBy: descId,
    fallbackFocus: [...assetFocusTargets(first.id, "edit"), ...assetFocusTargets(second.id, "edit")],
  });
}

/** Moves one transport from another asset onto `target`; both identity epochs are checked by the backend. */
export function openLinkTransportModal(target: ManagedAsset, assets: ManagedAsset[], cb: AssetsPanelCallbacks): void {
  const candidates = assets
    .filter((a) => a.id !== target.id)
    .flatMap((a) => a.transports.map((tr) => ({ asset: a, tr })));
  let closeModal = () => {};
  let force = false;
  const err = errorBox();
  const descId = "asset-link-desc";
  const sel = el(
    "select",
    { className: "select" },
    ...candidates.map(({ asset, tr }) =>
      el("option", { value: tr.id }, t("assets.linkOption", {
        kind: tr.transportKind.toUpperCase(),
        label: transportLabel(tr),
        asset: asset.displayName,
      })),
    ),
  ) as HTMLSelectElement;
  const conflictBox = el("div", { className: "banner warn", role: "alert", hidden: true });
  const submitBtn = el("button", { type: "submit", className: "btn primary sm" }, t("assets.linkConfirm")) as HTMLButtonElement;
  const resetConflict = () => {
    force = false;
    conflictBox.hidden = true;
    submitBtn.textContent = t("assets.linkConfirm");
    submitBtn.className = "btn primary sm";
  };
  sel.addEventListener("change", () => { resetConflict(); err.clear(); });

  const form = el(
    "form",
    {
      className: "modal-body",
      onSubmit: async (ev: Event) => {
        ev.preventDefault();
        const pick = candidates.find((c) => c.tr.id === sel.value);
        if (!pick) return;
        err.clear();
        submitBtn.disabled = true;
        try {
          await assetApi.linkTransport(target, pick.tr.id, pick.asset, force);
        } catch (e) {
          submitBtn.disabled = false;
          if (!force && extractErrorCode(e) === "assetIdentityConflict") {
            force = true;
            conflictBox.replaceChildren(el("p", null, errMsg(e)), el("p", null, t("assets.linkConflictHint")));
            conflictBox.hidden = false;
            submitBtn.textContent = t("assets.linkForce");
            submitBtn.className = "btn danger sm";
            return;
          }
          err.show(e);
          return;
        }
        const vars = { label: transportLabel(pick.tr), name: target.displayName };
        await finishAction(cb, closeModal, force ? "warn" : "ok", t(force ? "assets.linkedConflict" : "assets.linkedOk", vars));
      },
    },
    el("p", { id: descId }, t("assets.linkDesc", { name: target.displayName })),
    el("label", { className: "field" }, el("span", null, t("assets.linkSelectLabel")), sel),
    conflictBox,
    err.box,
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.cancel")),
      submitBtn,
    ),
  );
  const dlg = dialogShell("asset-link", el("h3", null, t("assets.linkTitle")), () => closeModal(), form);
  closeModal = showManagedModal(dlg, { describedBy: descId, fallbackFocus: assetFocusTargets(target.id, "link") });
}
