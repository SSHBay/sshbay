/** Batch conflict, cross-host bridge confirm, shortcuts cheat sheet, actions menu, and transfer-only UI (`WP-03B` / `WP-04`). */

import type { ConflictPolicyChoice, PaneSide } from "../commander-types";
import { el, icon, showManagedModal, statusPill } from "../dom";
import { t } from "../i18n";

export function commanderModalFallback(side: PaneSide = "left"): string[] {
  const other = side === "left" ? "right" : "left";
  return [`[data-focus-key="cmd-list-${side}"]`, `[data-focus-key="cmd-list-${other}"]`, ".cmd-grid"];
}

export const COMMANDER_MODAL_FALLBACK = commanderModalFallback("left");

export type ConflictChoiceAction = "overwrite" | "skip" | "rename" | "cancel";

export interface ConflictModalResult {
  action: ConflictChoiceAction;
  applyToAll: boolean;
}

export function openConflictResolutionModal(opts: {
  itemName: string;
  destPath: string;
  dstIsRemote: boolean;
  isProd: boolean;
  allowRename?: boolean;
  remainingCount?: number;
  activeSide?: PaneSide;
}): Promise<ConflictModalResult> {
  return new Promise((resolve) => {
    let settled = false;
    let closeModal = () => {};
    const applyAllIn = el("input", { type: "checkbox" });
    const finish = (action: ConflictChoiceAction) => {
      if (settled) return;
      settled = true;
      const applyToAll = Boolean(applyAllIn.checked);
      closeModal();
      resolve({ action, applyToAll });
    };
    const prodRemote = opts.isProd && opts.dstIsRemote;
    const owBtn = el(
      "button",
      { type: "button", className: prodRemote ? "btn danger sm" : "btn primary sm", onClick: () => finish("overwrite") },
      prodRemote ? t("cmd.overwriteConfirmProd") : t("cmd.overwriteConfirm"),
    );
    const renameBtn = opts.allowRename
      ? el("button", { type: "button", className: "btn sm", onClick: () => finish("rename") }, t("cmd.conflictRename"))
      : null;
    const skipBtn = el("button", { type: "button", className: "btn sm", onClick: () => finish("skip") }, t("cmd.conflictSkip"));
    const dialog = el(
      "dialog",
      { className: "modal", "aria-label": t("cmd.overwriteTitle") },
      el(
        "div",
        { className: "modal-head" },
        el("h3", null, t("cmd.overwriteTitle")),
        el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => finish("cancel") }, icon("close", 16)),
      ),
      el(
        "div",
        { className: "modal-body" },
        prodRemote ? el("div", { className: "banner warn", role: "alert" }, t("cmd.overwriteProdBanner")) : null,
        el("p", null, t("cmd.conflictBody", { name: opts.itemName, dest: opts.destPath })),
        (opts.remainingCount ?? 1) > 1
          ? el("label", { className: "row-actions", style: "gap:8px;cursor:pointer;" }, applyAllIn, el("span", null, t("cmd.conflictApplyAll")))
          : null,
      ),
      el(
        "div",
        { className: "modal-foot" },
        el("button", { type: "button", className: "btn ghost sm", onClick: () => finish("cancel") }, t("common.cancel")),
        skipBtn,
        renameBtn,
        owBtn,
      ),
    );
    dialog.addEventListener("close", () => {
      if (!settled) {
        settled = true;
        resolve({ action: "cancel", applyToAll: false });
      }
    });
    closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(opts.activeSide ?? "left") });
  });
}

export interface BridgeConfirmResult {
  confirmed: boolean;
  conflictPolicy: ConflictPolicyChoice;
  preserveTimestamps: boolean;
}

export function openBridgeConfirmModal(opts: {
  srcLabel: string;
  dstLabel: string;
  srcEnv: string;
  dstEnv: string;
  srcIsProd?: boolean;
  dstIsProd: boolean;
  paths: string[];
  destPath: string;
  move: boolean;
  defaultPreserveTimestamps: boolean;
  activeSide?: PaneSide;
}): Promise<BridgeConfirmResult> {
  return new Promise((resolve) => {
    let settled = false;
    let closeModal = () => {};
    const conflictSel = el(
      "select",
      { className: "input", "aria-label": t("cmd.bridgeConflictLabel") },
      el("option", { value: "ask" }, t("cmd.bridgeConflictAsk")),
      el("option", { value: "overwrite" }, t("cmd.bridgeConflictOverwrite")),
      el("option", { value: "skip" }, t("cmd.bridgeConflictSkip")),
      el("option", { value: "rename" }, t("cmd.bridgeConflictRename")),
    );
    const tsIn = el("input", { type: "checkbox", checked: opts.defaultPreserveTimestamps });
    const finish = (confirmed: boolean) => {
      if (settled) return;
      settled = true;
      const conflictPolicy = (conflictSel.value || "ask") as ConflictPolicyChoice;
      const preserveTimestamps = Boolean(tsIn.checked);
      closeModal();
      resolve({ confirmed, conflictPolicy, preserveTimestamps });
    };
    const prodDestructive = opts.dstIsProd || (opts.move && Boolean(opts.srcIsProd));
    const envCross = Boolean((opts.srcEnv || opts.dstEnv) && opts.srcEnv !== opts.dstEnv);
    const confirmLabel = opts.dstIsProd
      ? t("cmd.bridgeConfirmProd")
      : prodDestructive
        ? t("cmd.bridgeConfirmProdMove")
        : opts.move
          ? t("cmd.bridgeConfirmMove")
          : t("cmd.bridgeConfirm");
    const dialog = el(
      "dialog",
      { className: "modal modal-wide", "aria-label": t("cmd.bridgeTitle") },
      el(
        "div",
        { className: "modal-head" },
        el("h3", null, t("cmd.bridgeTitle")),
        el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => finish(false) }, icon("close", 16)),
      ),
      el(
        "div",
        { className: "modal-body" },
        el("div", { className: "row-actions" }, statusPill("accent", t("cmd.bridgeRoute", { src: opts.srcLabel, dst: opts.dstLabel }))),
        el("p", { className: "muted" }, t("cmd.bridgeNotice")),
        envCross || prodDestructive
          ? el("div", { className: "banner warn", role: "alert" }, t("cmd.bridgeEnvWarn", { srcEnv: opts.srcEnv || "Default", dstEnv: opts.dstEnv || "Default" }))
          : null,
        opts.move ? el("div", { className: "banner warn", role: "note" }, t("cmd.bridgeMoveNote", { src: opts.srcLabel })) : null,
        el("code", { className: "topbar-chip" }, `${opts.dstLabel}:${opts.destPath}`),
        el("pre", { className: "command-box" }, opts.paths.slice(0, 10).join("\n") + (opts.paths.length > 10 ? `\n... +${opts.paths.length - 10} more` : "")),
        el("label", { className: "field" }, t("cmd.bridgeConflictLabel"), conflictSel),
        el("label", { className: "row-actions", style: "gap:8px;cursor:pointer;" }, tsIn, el("span", null, t("cmd.bridgePreserveTimes"))),
      ),
      el(
        "div",
        { className: "modal-foot" },
        el("button", { type: "button", className: "btn sm", onClick: () => finish(false) }, t("common.cancel")),
        el("button", { type: "button", className: prodDestructive ? "btn danger sm" : "btn primary sm", onClick: () => finish(true) }, confirmLabel),
      ),
    );
    dialog.addEventListener("close", () => {
      if (!settled) {
        settled = true;
        resolve({ confirmed: false, conflictPolicy: "ask", preserveTimestamps: opts.defaultPreserveTimestamps });
      }
    });
    closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(opts.activeSide ?? "left") });
  });
}

export function openShortcutsCheatSheetModal(activeSide: PaneSide = "left"): void {
  let closeModal = () => {};
  const rows: [string, string][] = [
    ["Tab / Shift+Tab", t("cmd.scTab")],
    ["Esc / Ctrl+F6", t("cmd.scExit")],
    ["F9 / Alt+Left / Alt+Right", t("cmd.scSwitch")],
    ["Arrows / Home / End / PgUp / PgDn", t("cmd.scMove")],
    ["Space / Insert / Ctrl+A", t("cmd.scSelect")],
    ["Enter / Backspace", t("cmd.scOpen")],
    ["F3 / Shift+F3", t("cmd.scView")],
    ["F5 / F6", t("cmd.scCopyMove")],
    ["F2 / F7 / F8 / Delete", t("cmd.scCrud")],
    ["Alt+Enter / Ctrl+D", t("cmd.scPropsHotlist")],
    ["Ctrl+F / Ctrl+L / Alt+E / Alt+1-3", t("cmd.scControls")],
  ];
  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": t("cmd.shortcutsTitle") },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, t("cmd.shortcutsTitle")),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeModal() }, icon("close", 16)),
    ),
    el(
      "div",
      { className: "modal-body" },
      el("p", { className: "muted" }, t("cmd.shortcutsIntro")),
      el(
        "table",
        { className: "data-table" },
        el("thead", null, el("tr", null, el("th", null, t("cmd.shortcutsColKey")), el("th", null, t("cmd.shortcutsColAction")))),
        el("tbody", null, ...rows.map(([k, desc]) => el("tr", null, el("td", null, el("kbd", { className: "cmd-kbd" }, k)), el("td", null, desc)))),
      ),
    ),
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn primary sm", onClick: () => closeModal() }, t("common.close"))),
  );
  closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(activeSide) });
}

export interface CommanderActionMenuItem {
  label: string;
  shortcut?: string;
  disabled?: boolean;
  danger?: boolean;
  onRun: () => void;
}

export function openCommanderActionsModal(title: string, items: CommanderActionMenuItem[], activeSide: PaneSide = "left"): void {
  let closeModal = () => {};
  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": title },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, title),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeModal() }, icon("close", 16)),
    ),
    el(
      "div",
      { className: "modal-body", style: "display:flex;flex-direction:column;gap:6px;" },
      ...items.map((item) =>
        el(
          "button",
          {
            type: "button",
            className: item.danger ? "btn danger sm" : "btn ghost sm",
            disabled: Boolean(item.disabled),
            style: "justify-content:space-between;width:100%;",
            onClick: () => {
              closeModal();
              item.onRun();
            },
          },
          el("span", null, item.label),
          item.shortcut ? el("kbd", { className: "cmd-kbd" }, item.shortcut) : null,
        ),
      ),
    ),
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.close"))),
  );
  closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(activeSide) });
}

export function renderTransferOnlyPanel(opts: {
  side: PaneSide;
  defaultRemoteDir: string;
  canWrite: boolean;
  onUploadLegacy: (remoteDir: string) => void;
  onDownloadLegacy: (remoteFilePath: string) => void;
}): HTMLElement {
  const safeDefaultDir = opts.defaultRemoteDir && opts.defaultRemoteDir !== "~" ? opts.defaultRemoteDir : "/tmp";
  const sideLbl = t(opts.side === "left" ? "cmd.sideLeft" : "cmd.sideRight");
  const upDirIn = el("input", {
    className: "input",
    value: safeDefaultDir,
    "aria-label": `${t("cmd.transferOnlyUploadLabel")} (${sideLbl})`,
    placeholder: "/tmp",
  });
  const dlPathIn = el("input", {
    className: "input",
    value: "",
    "aria-label": `${t("cmd.transferOnlyDownloadLabel")} (${sideLbl})`,
    placeholder: "/var/log/syslog",
  });
  return el(
    "div",
    { className: "card", style: "margin:8px;padding:12px;display:flex;flex-direction:column;gap:10px;" },
    el("strong", null, t("cmd.transferOnlyTitle")),
    el("p", { className: "muted", style: "margin:0;" }, t("cmd.transferOnlyDesc")),
    el(
      "div",
      { className: "field" },
      el("span", null, t("cmd.transferOnlyUploadLabel")),
      el(
        "div",
        { className: "row-actions" },
        upDirIn,
        el(
          "button",
          {
            type: "button",
            className: "btn primary sm",
            disabled: !opts.canWrite,
            onClick: () => {
              const dir = upDirIn.value.trim();
              if (dir) opts.onUploadLegacy(dir);
            },
          },
          t("cmd.transferOnlyUploadBtn"),
        ),
      ),
    ),
    el(
      "div",
      { className: "field" },
      el("span", null, t("cmd.transferOnlyDownloadLabel")),
      el(
        "div",
        { className: "row-actions" },
        dlPathIn,
        el(
          "button",
          {
            type: "button",
            className: "btn sm",
            onClick: () => {
              const p = dlPathIn.value.trim();
              if (p) opts.onDownloadLegacy(p);
            },
          },
          t("cmd.transferOnlyDownloadBtn"),
        ),
      ),
    ),
  );
}
