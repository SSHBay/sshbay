/** Settings section for SQLite pre-v4 / pre-downgrade schema backups and desktop-only recovery (ADR-008). */

import { errMsg } from "../app-actions";
import { assetApi } from "../asset-ops";
import { type Child, el, formatTimestamp, showManagedModal, srContext, statusPill } from "../dom";
import { extractErrorCode, showInlineError } from "../error-guidance";
import { activeIntlLocale, t } from "../i18n";
import { isDesktopRuntime } from "../ipc";
import type { SchemaBackupInfo, SchemaRestoreResult } from "../types";

export interface SchemaBackupCallbacks {
  onRefresh: () => Promise<void>;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

const SECTION_ID = "schema-backups-card";
const DESKTOP_HINT_ID = "schema-backups-desktop-hint";

function formatBytes(bytes: number): string {
  const loc = activeIntlLocale();
  const fixed = (value: number, digits: number) =>
    value.toLocaleString(loc, { maximumFractionDigits: digits, minimumFractionDigits: digits });
  if (bytes < 1024) return t("schemaBackups.sizeB", { value: bytes.toLocaleString(loc) });
  if (bytes < 1024 ** 2) return t("schemaBackups.sizeKiB", { value: fixed(bytes / 1024, 1) });
  if (bytes < 1024 ** 3) return t("schemaBackups.sizeMiB", { value: fixed(bytes / 1024 ** 2, 2) });
  return t("schemaBackups.sizeGiB", { value: fixed(bytes / 1024 ** 3, 2) });
}

function backupFocusTargets(filename: string): string[] {
  const row = `#${SECTION_ID} [data-schema-backup="${CSS.escape(filename)}"]`;
  return [`${row} button:not([disabled])`, `#${SECTION_ID}`];
}

interface BackupDialog {
  dlg: HTMLDialogElement;
  heading: HTMLElement;
  closeBtn: HTMLButtonElement;
  body: HTMLElement;
  foot: HTMLElement;
  errBox: HTMLElement;
}

function backupDialog(idBase: string, title: string, description: Child[], onClose: () => void): BackupDialog {
  const heading = el("h3", { id: `${idBase}-title` }, title);
  const closeBtn = el("button", { type: "button", className: "btn ghost sm", onClick: onClose }, t("common.close")) as HTMLButtonElement;
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const body = el("div", { className: "modal-body" }, el("div", { id: `${idBase}-desc` }, ...description), errBox);
  const foot = el("div", { className: "modal-foot" });
  const dlg = el(
    "dialog",
    { className: "modal", "aria-labelledby": heading.id },
    el("div", { className: "modal-head" }, heading, closeBtn),
    body,
    foot,
  ) as HTMLDialogElement;
  return { dlg, heading, closeBtn, body, foot, errBox };
}

function openDeleteBackupModal(bak: SchemaBackupInfo, cb: SchemaBackupCallbacks): void {
  let closeModal = () => {};
  const isPreDowngrade = bak.kind === "preDowngradeV4";
  const d = backupDialog(
    "schema-bak-del",
    t("schemaBackups.deleteTitle"),
    [
      el("p", null, t("schemaBackups.deletePrompt", { filename: bak.filename })),
      isPreDowngrade ? el("div", { className: "banner warn" }, t("schemaBackups.deletePreDowngradeWarn")) : null,
    ],
    () => closeModal(),
  );
  const cancelBtn = el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.cancel")) as HTMLButtonElement;
  const confirmBtn = el("button", { type: "button", className: "btn danger sm" }, t("schemaBackups.deleteConfirm")) as HTMLButtonElement;
  confirmBtn.addEventListener("click", async () => {
    d.errBox.hidden = true;
    confirmBtn.disabled = true;
    try {
      await assetApi.deleteSchemaBackup(bak.filename);
    } catch (err) {
      confirmBtn.disabled = false;
      showInlineError(d.errBox, err);
      return;
    }
    let refreshErr: unknown = null;
    try {
      await cb.onRefresh();
    } catch (err) {
      refreshErr = err;
    }
    closeModal();
    if (refreshErr) {
      cb.onFlash("warn", t("schemaBackups.deletedReloadFailed", { filename: bak.filename, message: errMsg(refreshErr) }), refreshErr);
    } else {
      cb.onFlash("ok", t("schemaBackups.deletedOk", { filename: bak.filename }));
    }
  });
  d.foot.append(cancelBtn, confirmBtn);
  closeModal = showManagedModal(d.dlg, { describedBy: "schema-bak-del-desc", fallbackFocus: [`#${SECTION_ID}`] });
}

/** After a restore the runtime is shut down: the only way on is to exit SSHBay, so the dialog stays until then. */
function showExitRequired(d: BackupDialog, title: string, lines: string[], warnings: string[]): void {
  d.dlg.removeAttribute("aria-busy");
  d.heading.textContent = title;
  d.closeBtn.hidden = true;
  const exitErr = el("div", { className: "banner err", role: "alert", hidden: true });
  const exitBtn = el(
    "button",
    { type: "button", className: "btn primary sm", "aria-describedby": "schema-bak-restore-desc" },
    t("schemaBackups.exitBtn"),
  ) as HTMLButtonElement;
  exitBtn.addEventListener("click", async () => {
    exitErr.hidden = true;
    exitBtn.disabled = true;
    try {
      await assetApi.confirmRecoveryExit();
    } catch (err) {
      exitBtn.disabled = false;
      if (extractErrorCode(err) === "recoveryNotActive") {
        // This dialog cannot be closed, so the general "close this dialog" advice does not apply here.
        exitErr.replaceChildren(el("div", null, errMsg(err)), el("div", null, t("schemaBackups.exitNotConfirmed")));
        exitErr.hidden = false;
        return;
      }
      showInlineError(exitErr, err);
    }
  });
  d.body.replaceChildren(
    el(
      "div",
      { id: "schema-bak-restore-desc" },
      ...lines.map((line) => el("p", null, line)),
      warnings.length > 0
        ? el(
            "div",
            { className: "banner warn" },
            el("strong", null, t("schemaBackups.restoreNotesTitle")),
            el("ul", null, ...warnings.map((w) => el("li", null, w))),
          )
        : null,
    ),
    exitErr,
  );
  d.foot.replaceChildren(exitBtn);
  exitBtn.focus();
}

function openRestoreBackupModal(bak: SchemaBackupInfo): void {
  let closeModal = () => {};
  let phase: "confirm" | "running" | "exit" = "confirm";
  const d = backupDialog(
    "schema-bak-restore",
    t("schemaBackups.restoreTitle"),
    [
      el("p", null, t("schemaBackups.restorePrompt", { filename: bak.filename })),
      el("div", { className: "banner warn" }, t("schemaBackups.restoreWarn")),
    ],
    () => closeModal(),
  );
  const status = el("p", { className: "muted", role: "status", hidden: true });
  d.body.append(status);
  const cancelBtn = el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.cancel")) as HTMLButtonElement;
  const confirmBtn = el("button", { type: "button", className: "btn danger sm" }, t("schemaBackups.restoreConfirm")) as HTMLButtonElement;
  const setRunning = (running: boolean) => {
    phase = running ? "running" : "confirm";
    if (running) d.dlg.setAttribute("aria-busy", "true");
    else d.dlg.removeAttribute("aria-busy");
    for (const btn of [cancelBtn, confirmBtn, d.closeBtn]) btn.disabled = running;
    status.textContent = running ? t("schemaBackups.restoreRunning") : "";
    status.hidden = !running;
  };
  confirmBtn.addEventListener("click", async () => {
    d.errBox.hidden = true;
    setRunning(true);
    let res: SchemaRestoreResult;
    try {
      res = await assetApi.restoreSchemaBackup(bak.filename);
    } catch (err) {
      if (extractErrorCode(err) === "restoreAbortedRestartRequired") {
        phase = "exit";
        showExitRequired(d, t("schemaBackups.restoreAbortedTitle"), [errMsg(err), t("schemaBackups.restoreAbortedBody")], []);
        return;
      }
      // Preflight failures (disk space, external lock, invalid snapshot) leave the app running: retry or cancel.
      setRunning(false);
      showInlineError(d.errBox, err);
      return;
    }
    phase = "exit";
    showExitRequired(
      d,
      t("schemaBackups.restoreDoneTitle"),
      [
        t("schemaBackups.restoreDoneBody", { version: res.restoredSchemaVersion, filename: res.restoredFrom }),
        t("schemaBackups.restoreDoneSafety", { safety: res.safetyBackup }),
        t("schemaBackups.restoreDoneExit"),
      ],
      res.postRestoreWarnings ?? [],
    );
  });
  d.foot.append(cancelBtn, confirmBtn);
  closeModal = showManagedModal(d.dlg, {
    describedBy: "schema-bak-restore-desc",
    fallbackFocus: backupFocusTargets(bak.filename),
    canDismiss: () => phase === "confirm",
  });
}

function backupRow(bak: SchemaBackupInfo, isBrowser: boolean, cb: SchemaBackupCallbacks): HTMLElement {
  const isPreV4 = bak.kind === "preV4";
  // In browser Web Access the visible desktop-only banner explains why these buttons are disabled.
  const blocked = isBrowser ? { disabled: true, "aria-describedby": DESKTOP_HINT_ID } : {};
  const restoreBtn = isPreV4
    ? el(
        "button",
        { type: "button", className: "btn sm", "data-action": "restore", ...blocked, onClick: () => openRestoreBackupModal(bak) },
        t("schemaBackups.restoreBtn"),
        srContext(bak.filename),
      )
    : null;
  const delBtn = el(
    "button",
    { type: "button", className: "btn ghost sm", "data-action": "delete", ...blocked, onClick: () => openDeleteBackupModal(bak, cb) },
    t("schemaBackups.deleteBtn"),
    srContext(bak.filename),
  );
  return el(
    "div",
    { className: "settings-row", "data-schema-backup": bak.filename },
    el(
      "div",
      { className: "settings-meta" },
      el("strong", { style: "font-family:var(--mono);font-size:12.5px;" }, bak.filename),
      el(
        "small",
        null,
        [
          formatBytes(bak.sizeBytes),
          bak.schemaVersion !== null
            ? t("schemaBackups.schemaVer", { version: bak.schemaVersion })
            : t("schemaBackups.schemaUnknown"),
          bak.modifiedAt ? formatTimestamp(bak.modifiedAt) : null,
        ]
          .filter(Boolean)
          .join(" · "),
      ),
    ),
    el(
      "div",
      { className: "settings-ctrl", style: "flex-wrap:wrap;" },
      statusPill(
        isPreV4 ? "accent" : "muted",
        isPreV4 ? t("schemaBackups.kindPreV4") : t("schemaBackups.kindPreDowngrade"),
      ),
      restoreBtn,
      delBtn,
    ),
  );
}

export function renderSchemaBackupsSection(
  backups: SchemaBackupInfo[],
  loadError: string | null,
  cb: SchemaBackupCallbacks,
): HTMLElement {
  const isBrowser = !isDesktopRuntime();
  let rows: HTMLElement[];
  if (backups.length > 0) {
    rows = backups.map((bak) => backupRow(bak, isBrowser, cb));
  } else if (loadError) {
    rows = [];
  } else {
    rows = [
      el(
        "div",
        { className: "settings-row" },
        el(
          "div",
          { className: "settings-meta" },
          el("strong", null, t("schemaBackups.emptyTitle")),
          el("small", null, t("schemaBackups.emptyDesc")),
        ),
      ),
    ];
  }
  const reloadBtn = el("button", { type: "button", className: "btn sm" }, t("common.reload")) as HTMLButtonElement;
  reloadBtn.addEventListener("click", async () => {
    reloadBtn.disabled = true;
    try {
      await cb.onRefresh();
    } catch {
      // A failed reload re-renders this banner with the new error, so no second notice is needed.
    } finally {
      reloadBtn.disabled = false;
    }
  });

  return el(
    "section",
    {
      className: "settings-group",
      id: SECTION_ID,
      tabIndex: -1,
      "data-panel": "schema-backups",
      "aria-labelledby": "schema-backups-title",
    },
    el("div", { className: "settings-group-title", id: "schema-backups-title" }, t("schemaBackups.title")),
    isBrowser
      ? el("div", { className: "banner warn", style: "margin:8px 16px;", id: DESKTOP_HINT_ID }, t("schemaBackups.desktopOnlyHint"))
      : null,
    loadError
      ? el(
          "div",
          { className: "banner err", style: "margin:8px 16px;", role: "alert", "data-backup-load-error": "true" },
          el("div", null, el("strong", null, t("schemaBackups.loadFailedTitle")), el("div", null, loadError)),
          reloadBtn,
        )
      : null,
    ...rows,
  );
}
