/** Settings section for SQLite pre-v4 / pre-downgrade schema backups and desktop-only recovery (ADR-008). */

import { errMsg } from "../app-actions";
import { assetApi } from "../asset-ops";
import { el, formatTimestamp, showManagedModal, statusPill } from "../dom";
import { activeIntlLocale, t } from "../i18n";
import { isDesktopRuntime } from "../ipc";
import type { SchemaBackupInfo } from "../types";

export interface SchemaBackupCallbacks {
  onRefresh: () => Promise<void>;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

function formatBytes(bytes: number): string {
  const loc = activeIntlLocale();
  if (bytes < 1024) return `${bytes.toLocaleString(loc)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toLocaleString(loc, { maximumFractionDigits: 1, minimumFractionDigits: 1 })} KiB`;
  return `${(bytes / (1024 * 1024)).toLocaleString(loc, { maximumFractionDigits: 2, minimumFractionDigits: 2 })} MiB`;
}

function confirmBackupAction(
  title: string,
  body: string,
  warning: string | null,
  confirmLabel: string,
  danger: boolean,
): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false;
    let closeModal = () => {};
    const finish = (v: boolean) => {
      if (done) return;
      done = true;
      closeModal();
      resolve(v);
    };
    const dlg = el(
      "dialog",
      { className: "modal", "aria-labelledby": "schema-bak-confirm-title" },
      el(
        "div",
        { className: "modal-head" },
        el("h3", { id: "schema-bak-confirm-title" }, title),
        el("button", { type: "button", className: "btn ghost sm", onClick: () => finish(false) }, t("common.close")),
      ),
      el(
        "div",
        { className: "modal-body" },
        el("p", null, body),
        warning ? el("div", { className: "banner warn", role: "alert" }, warning) : null,
      ),
      el(
        "div",
        { className: "modal-foot" },
        el("button", { type: "button", className: "btn sm", onClick: () => finish(false) }, t("common.cancel")),
        el("button", { type: "button", className: `btn ${danger ? "danger" : "primary"} sm`, onClick: () => finish(true) }, confirmLabel),
      ),
    ) as HTMLDialogElement;
    dlg.addEventListener("close", () => finish(false));
    closeModal = showManagedModal(dlg);
  });
}

export function renderSchemaBackupsSection(
  backups: SchemaBackupInfo[],
  cb: SchemaBackupCallbacks,
): HTMLElement {
  const isBrowser = !isDesktopRuntime();
  const rows = backups.length === 0
    ? [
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
      ]
    : backups.map((bak) => {
        const isPreV4 = bak.kind === "preV4";
        let restoreBtn: HTMLButtonElement | null = null;
        if (isPreV4) {
          restoreBtn = el(
            "button",
            {
              type: "button",
              className: "btn sm",
              disabled: isBrowser,
              title: isBrowser ? t("schemaBackups.desktopOnlyHint") : t("schemaBackups.restoreTitle"),
              onClick: async () => {
                const ok = await confirmBackupAction(
                  t("schemaBackups.restoreTitle"),
                  t("schemaBackups.restorePrompt", { filename: bak.filename }),
                  t("schemaBackups.restoreWarn"),
                  t("schemaBackups.restoreConfirm"),
                  true,
                );
                if (!ok || !restoreBtn) return;
                restoreBtn.disabled = true;
                try {
                  const res = await assetApi.restoreSchemaBackup(bak.filename);
                  cb.onFlash("warn", res.warning);
                  if (!res.exitRequired) {
                    await cb.onRefresh();
                  }
                } catch (err) {
                  cb.onFlash("err", errMsg(err), err);
                  restoreBtn.disabled = isBrowser;
                }
              },
            },
            t("schemaBackups.restoreBtn"),
          ) as HTMLButtonElement;
        }
        const delBtn = el(
          "button",
          {
            type: "button",
            className: "btn ghost sm",
            disabled: isBrowser,
            title: isBrowser ? t("schemaBackups.desktopOnlyHint") : t("schemaBackups.deleteConfirm"),
            onClick: async () => {
              const ok = await confirmBackupAction(
                t("schemaBackups.deleteTitle"),
                t("schemaBackups.deletePrompt", { filename: bak.filename }),
                null,
                t("schemaBackups.deleteConfirm"),
                true,
              );
              if (!ok) return;
              delBtn.disabled = true;
              try {
                await assetApi.deleteSchemaBackup(bak.filename);
                cb.onFlash("ok", t("schemaBackups.deletedOk", { filename: bak.filename }));
                await cb.onRefresh();
              } catch (err) {
                cb.onFlash("err", errMsg(err), err);
                delBtn.disabled = isBrowser;
              }
            },
          },
          t("schemaBackups.deleteBtn"),
        ) as HTMLButtonElement;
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
      });

  return el(
    "section",
    { className: "settings-group", "data-panel": "schema-backups" },
    el("div", { className: "settings-group-title" }, t("schemaBackups.title")),
    isBrowser
      ? el("div", { className: "banner warn", style: "margin:8px 16px;", role: "status" }, t("schemaBackups.desktopOnlyHint"))
      : null,
    ...rows,
  );
}
