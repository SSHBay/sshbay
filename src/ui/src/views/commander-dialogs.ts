/** Confirmation, prompt, overwrite, and hotlist modals for SSHBay Commander (with focus restoration). */

import type { HotlistBookmark, PaneMode, PaneSide } from "../commander-types";
import { el, icon, showManagedModal, statusPill } from "../dom";
import { t } from "../i18n";
import { commanderModalFallback } from "./commander-menus";

export function openTextPromptModal(opts: {
  title: string;
  label: string;
  initialValue?: string;
  confirmLabel: string;
  activeSide?: PaneSide;
  onConfirm: (value: string) => Promise<void>;
}): void {
  let closeModal = () => {};
  const input = el("input", { className: "input", value: opts.initialValue ?? "", "aria-label": opts.label, required: true });
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const submitBtn = el("button", { type: "submit", className: "btn primary sm" }, opts.confirmLabel);
  const form = el(
    "form",
    {
      onSubmit: async (ev: Event) => {
        ev.preventDefault();
        const val = input.value.trim();
        if (!val) return;
        submitBtn.disabled = true;
        errBox.hidden = true;
        try {
          await opts.onConfirm(val);
          closeModal();
        } catch (err) {
          errBox.textContent = err instanceof Error ? err.message : String(err);
          errBox.hidden = false;
        } finally {
          submitBtn.disabled = false;
        }
      },
    },
    el("div", { className: "modal-body" }, el("label", { className: "field" }, opts.label, input), errBox),
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.cancel")), submitBtn),
  );
  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": opts.title },
    el("div", { className: "modal-head" }, el("h3", null, opts.title), el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeModal() }, icon("close", 16))),
    form,
  );
  closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(opts.activeSide ?? "left") });
  input.focus();
  input.select();
}

export function openDeleteConfirmModal(opts: {
  side: PaneMode;
  paths: string[];
  isProd: boolean;
  activeSide?: PaneSide;
  onConfirm: () => Promise<void>;
}): void {
  let closeModal = () => {};
  const isProdRemote = opts.side === "remote" && opts.isProd;
  const confirmIn = isProdRemote
    ? el("input", { className: "input", placeholder: "Type DELETE to confirm on Production", "aria-label": "Confirm Production delete" })
    : null;
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const delBtn = el("button", { type: "button", className: "btn danger sm", disabled: Boolean(confirmIn) }, isProdRemote ? t("cmd.deleteConfirmProd") : t("cmd.deleteConfirm"));
  if (confirmIn) {
    confirmIn.addEventListener("input", () => { delBtn.disabled = confirmIn.value.trim() !== "DELETE"; });
  }
  delBtn.addEventListener("click", async () => {
    delBtn.disabled = true;
    errBox.hidden = true;
    try {
      await opts.onConfirm();
      closeModal();
    } catch (err) {
      errBox.textContent = err instanceof Error ? err.message : String(err);
      errBox.hidden = false;
      delBtn.disabled = false;
    }
  });
  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": "Confirm delete" },
    el("div", { className: "modal-head" }, el("h3", null, `F8 Delete (${opts.paths.length} item${opts.paths.length === 1 ? "" : "s"})`), el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeModal() }, icon("close", 16))),
    el(
      "div",
      { className: "modal-body" },
      isProdRemote ? el("div", { className: "banner warn", role: "alert" }, t("cmd.deleteProdBanner")) : null,
      el("p", { className: "muted" }, `Target (${opts.side}):`),
      el("pre", { className: "command-box" }, opts.paths.slice(0, 12).join("\n") + (opts.paths.length > 12 ? `\n... +${opts.paths.length - 12} more` : "")),
      confirmIn ? el("label", { className: "field" }, "Production safety check", confirmIn) : null,
      errBox,
    ),
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.cancel")), delBtn),
  );
  closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(opts.activeSide ?? "left") });
  if (confirmIn) confirmIn.focus();
}

export function openMoveConfirmModal(opts: {
  srcMode: PaneMode;
  dstMode: PaneMode;
  paths: string[];
  destPath: string;
  isProd: boolean;
  activeSide?: PaneSide;
}): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      closeModal();
      resolve(ok);
    };
    let closeModal = () => {};
    const touchesProdRemote = opts.isProd && (opts.srcMode === "remote" || opts.dstMode === "remote");
    const confirmBtn = el(
      "button",
      { type: "button", className: touchesProdRemote ? "btn danger sm" : "btn primary sm", onClick: () => finish(true) },
      touchesProdRemote ? t("cmd.moveConfirmProd") : t("cmd.moveConfirm"),
    );
    const dialog = el(
      "dialog",
      { className: "modal", "aria-label": t("cmd.moveTitle") },
      el("div", { className: "modal-head" }, el("h3", null, `${t("cmd.moveTitle")} (${opts.paths.length} item${opts.paths.length === 1 ? "" : "s"})`), el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => finish(false) }, icon("close", 16))),
      el(
        "div",
        { className: "modal-body" },
        touchesProdRemote ? el("div", { className: "banner warn", role: "alert" }, t("cmd.moveProdBanner")) : null,
        el("p", { className: "muted" }, `Move from ${opts.srcMode} to ${opts.dstMode} destination:`),
        el("code", { className: "topbar-chip" }, opts.destPath),
        el("pre", { className: "command-box" }, opts.paths.slice(0, 12).join("\n") + (opts.paths.length > 12 ? `\n... +${opts.paths.length - 12} more` : "")),
      ),
      el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: () => finish(false) }, t("common.cancel")), confirmBtn),
    );
    dialog.addEventListener("close", () => { if (!settled) { settled = true; resolve(false); } });
    closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(opts.activeSide ?? "left") });
  });
}

export function openOverwriteConfirmModal(opts: {
  itemName: string;
  destPath: string;
  dstIsRemote: boolean;
  isProd: boolean;
  activeSide?: PaneSide;
}): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      closeModal();
      resolve(ok);
    };
    let closeModal = () => {};
    const prodRemote = opts.isProd && opts.dstIsRemote;
    const confirmBtn = el(
      "button",
      { type: "button", className: prodRemote ? "btn danger sm" : "btn primary sm", onClick: () => finish(true) },
      prodRemote ? t("cmd.overwriteConfirmProd") : t("cmd.overwriteConfirm"),
    );
    const dialog = el(
      "dialog",
      { className: "modal", "aria-label": t("cmd.overwriteTitle") },
      el("div", { className: "modal-head" }, el("h3", null, t("cmd.overwriteTitle")), el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => finish(false) }, icon("close", 16))),
      el(
        "div",
        { className: "modal-body" },
        prodRemote ? el("div", { className: "banner warn", role: "alert" }, t("cmd.overwriteProdBanner")) : null,
        el("p", null, `"${opts.itemName}" already exists in ${opts.destPath}. Replace the existing file?`),
      ),
      el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: () => finish(false) }, t("common.cancel")), confirmBtn),
    );
    dialog.addEventListener("close", () => { if (!settled) { settled = true; resolve(false); } });
    closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(opts.activeSide ?? "left") });
  });
}

export function openHotlistModal(opts: {
  hotlist: HotlistBookmark[];
  currentSide: PaneMode;
  currentPath: string;
  activeSide?: PaneSide;
  onJump: (bm: HotlistBookmark) => void;
  onAdd: (label: string, side: PaneMode, path: string) => void;
  onRemove: (id: string) => void;
}): void {
  let closeModal = () => {};
  const labelIn = el("input", { className: "input", value: opts.currentPath, placeholder: "Bookmark label", "aria-label": "Bookmark label", style: "flex:1;" });
  const listHost = el("div", { className: "discovery-list" });
  let items = [...opts.hotlist];

  const renderList = () => {
    if (items.length === 0) {
      listHost.replaceChildren(el("p", { className: "muted" }, t("cmd.hotlistEmpty")));
      return;
    }
    listHost.replaceChildren(
      ...items.map((bm) =>
        el(
          "div",
          { className: "discovery-row" },
          el(
            "button",
            { type: "button", className: "btn ghost sm", onClick: () => { closeModal(); opts.onJump(bm); } },
            statusPill(bm.side === "remote" ? "accent" : "muted", bm.side),
            el("strong", null, bm.label),
            el("code", { className: "muted" }, bm.path),
          ),
          el("button", {
            type: "button",
            className: "btn ghost sm",
            "aria-label": `Remove bookmark ${bm.label}`,
            onClick: () => {
              items = items.filter((x) => x.id !== bm.id);
              opts.onRemove(bm.id);
              renderList();
            },
          }, icon("trash", 14)),
        ),
      ),
    );
  };

  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": "Directory Hotlist" },
    el("div", { className: "modal-head" }, el("h3", null, t("cmd.hotlistTitle")), el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeModal() }, icon("close", 16))),
    el(
      "div",
      { className: "modal-body" },
      opts.currentPath
        ? el(
            "div",
            { className: "row-actions" },
            labelIn,
            el("button", {
              type: "button",
              className: "btn primary sm",
              onClick: () => {
                const lbl = labelIn.value.trim() || opts.currentPath;
                opts.onAdd(lbl, opts.currentSide, opts.currentPath);
                items = [...items, { id: `hl-${Date.now()}`, label: lbl, side: opts.currentSide, path: opts.currentPath }];
                renderList();
              },
            }, icon("plus", 14), `Add current (${opts.currentSide})`),
          )
        : null,
      listHost,
    ),
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.close"))),
  );
  renderList();
  closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(opts.activeSide ?? "left") });
}
