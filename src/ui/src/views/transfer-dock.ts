/**
 * Persistent collapsible session Transfer Dock and active-transfer CloseRequested modal (`WP-03A`).
 * Patches active progress rows in place on 90 ms ticks so focus and `<select>` menus are preserved,
 * hides desktop-only retry/abort buttons in Browser Web Access, and follows WCAG 2.2 AA semantics.
 */

import { errMsg } from "../app-actions";
import { commanderApi } from "../commander-api";
import { isActiveTransferStatus } from "../commander-ops";
import { formatShortBytes, type TransferInfo } from "../commander-types";
import { el, icon, showManagedModal, statusPill } from "../dom";
import { t } from "../i18n";
import type { RouterContext } from "../view-context";

export interface TransferDockHooks {
  onChanged: () => void;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

const STANDARD_CAPS = [0, 1024, 5120, 10240] as const;
let closeConfirmOpen = false;
const lastSignatureBySlot = new WeakMap<HTMLElement, string>();
const lastAnnouncedStatus = new Map<string, string>();

function shortItemName(path: string): string {
  const clean = path.replace(/[\\/]+$/, "");
  const idx = Math.max(clean.lastIndexOf("/"), clean.lastIndexOf("\\"));
  return idx >= 0 ? clean.slice(idx + 1) || clean : clean;
}

function formatEta(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "";
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return `${m}m ${s}s`;
}

function formatProtocolLabel(raw?: string | null): string | null {
  if (!raw) return null;
  if (raw === "sftp") return t("transfer.protoDisplaySftp");
  if (raw === "modernScp") return t("transfer.protoDisplayModernScp");
  if (raw === "legacyScp") return t("transfer.protoDisplayLegacyScp");
  if (raw === "sftpBridge") return t("transfer.protoSftpBridge");
  return raw;
}

function statusMeta(status: string): { tone: "ok" | "warn" | "err" | "accent" | "muted"; label: string } {
  switch (status) {
    case "queued": return { tone: "muted", label: t("transfer.statusQueued") };
    case "running": return { tone: "accent", label: t("transfer.statusRunning") };
    case "verifying": return { tone: "accent", label: t("transfer.statusVerifying") };
    case "completed": return { tone: "ok", label: t("transfer.statusCompleted") };
    case "interrupted": return { tone: "warn", label: t("transfer.statusInterrupted") };
    case "cancelled": return { tone: "muted", label: t("transfer.statusCancelled") };
    default: return { tone: "err", label: t("transfer.statusFailed") };
  }
}

function computePct(tr: TransferInfo): number {
  if (tr.status === "completed") return 100;
  return tr.totalBytes > 0 ? Math.min(100, Math.round((tr.bytesTransferred / tr.totalBytes) * 100)) : 0;
}

function formatMetricsText(tr: TransferInfo, pct: number, active: boolean): string {
  const speedStr = tr.speedBytesPerSec && active ? ` · ${formatShortBytes(tr.speedBytesPerSec)}/s` : "";
  const etaStr = typeof tr.etaSeconds === "number" && active ? ` · ETA ${formatEta(tr.etaSeconds)}` : "";
  const fileCount =
    tr.filesTotal && tr.filesTotal > 1
      ? ` · ${t("transfer.filesProgress", { done: String(tr.filesCompleted ?? 0), total: String(tr.filesTotal) })}`
      : "";
  return `${pct}% · ${formatShortBytes(tr.bytesTransferred)} / ${formatShortBytes(tr.totalBytes)}${speedStr}${etaStr}${fileCount}`;
}

export function hydrateTransfersList(ctx: RouterContext, list: TransferInfo[]): void {
  const next: Record<string, TransferInfo> = {};
  for (const item of list.slice(0, 50)) {
    next[item.transferId] = item;
  }
  ctx.commanderState.transfers = next;
}

function structuralSignature(ctx: RouterContext, sorted: TransferInfo[]): string {
  const rows = sorted
    .map((tr) => `${tr.transferId}:${tr.status}:${tr.resumable ? 1 : 0}:${tr.partialPath ? 1 : 0}:${tr.errorCode ?? ""}:${tr.sha256 ? 1 : 0}`)
    .join("|");
  return `${ctx.locale}|${ctx.runtimeMode}|${ctx.commanderState.dockCollapsed ? 1 : 0}|${ctx.commanderState.transferSettings.bandwidthLimitKbps}|${rows}`;
}

function patchDockInPlace(slot: HTMLElement, sorted: TransferInfo[]): boolean {
  for (const tr of sorted) {
    const row = slot.querySelector<HTMLElement>(`[data-transfer-id="${CSS.escape(tr.transferId)}"]`);
    if (!row) return false;
    const pct = computePct(tr);
    const active = isActiveTransferStatus(tr.status);
    const metricsEl = row.querySelector<HTMLElement>("[data-tr-metrics]");
    const barEl = row.querySelector<HTMLElement>("[role='progressbar']");
    const fillEl = row.querySelector<HTMLElement>(".bar-fill");
    if (metricsEl) metricsEl.textContent = formatMetricsText(tr, pct, active);
    if (barEl) barEl.setAttribute("aria-valuenow", String(pct));
    if (fillEl) fillEl.style.width = `${pct}%`;
  }
  return true;
}

export function mountTransferDock(slot: HTMLElement, ctx: RouterContext, hooks: TransferDockHooks): void {
  const items = Object.values(ctx.commanderState.transfers);
  if (items.length === 0) {
    lastSignatureBySlot.delete(slot);
    slot.replaceChildren();
    slot.hidden = true;
    return;
  }
  slot.hidden = false;

  const sorted = [...items].sort((a, b) => {
    const aAct = isActiveTransferStatus(a.status) ? 0 : 1;
    const bAct = isActiveTransferStatus(b.status) ? 0 : 1;
    return aAct - bAct;
  });

  const sig = structuralSignature(ctx, sorted);
  if (lastSignatureBySlot.get(slot) === sig && !ctx.commanderState.dockCollapsed && patchDockInPlace(slot, sorted)) {
    return;
  }
  lastSignatureBySlot.set(slot, sig);

  const activeCount = items.filter((tr) => isActiveTransferStatus(tr.status)).length;
  const finishedCount = items.length - activeCount;
  const collapsed = ctx.commanderState.dockCollapsed;
  const curCap = ctx.commanderState.transferSettings.bandwidthLimitKbps;
  const isCustomCap = curCap > 0 && !STANDARD_CAPS.includes(curCap as (typeof STANDARD_CAPS)[number]);

  const capSelect = el(
    "select",
    {
      className: "select transfer-dock-select",
      "aria-label": t("transfer.capLabel"),
      onChange: async (ev: Event) => {
        const kbps = Number((ev.currentTarget as HTMLSelectElement).value) || 0;
        const next = { ...ctx.commanderState.transferSettings, bandwidthLimitKbps: kbps };
        try {
          ctx.commanderState.transferSettings = await commanderApi.setTransferSettings(next);
          hooks.onChanged();
        } catch (err) {
          hooks.onFlash("err", errMsg(err), err);
        }
      },
    },
    el("option", { value: "0", selected: curCap === 0 }, t("transfer.capUnlimited")),
    el("option", { value: "1024", selected: curCap === 1024 }, t("transfer.cap1m")),
    el("option", { value: "5120", selected: curCap === 5120 }, t("transfer.cap5m")),
    el("option", { value: "10240", selected: curCap === 10240 }, t("transfer.cap10m")),
    isCustomCap ? el("option", { value: String(curCap), selected: true }, t("transfer.capCustom", { kbps: String(curCap) })) : null,
  );

  let liveMsg = "";
  for (const tr of sorted) {
    const prev = lastAnnouncedStatus.get(tr.transferId);
    if (prev !== tr.status && !isActiveTransferStatus(tr.status)) {
      liveMsg = `${shortItemName(tr.sourcePath)}: ${statusMeta(tr.status).label}`;
    }
    lastAnnouncedStatus.set(tr.transferId, tr.status);
  }
  if (lastAnnouncedStatus.size > 100) lastAnnouncedStatus.clear();

  const header = el(
    "div",
    { className: "transfer-dock-head" },
    el(
      "div",
      { className: "row-actions" },
      el("strong", null, t("transfer.dockTitle")),
      activeCount > 0 ? statusPill("accent", t("transfer.activeBadge", { count: String(activeCount) })) : null,
      finishedCount > 0 ? statusPill("muted", t("transfer.finishedBadge", { count: String(finishedCount) })) : null,
    ),
    el(
      "div",
      { className: "row-actions" },
      el("label", { className: "transfer-dock-cap-lbl" }, t("transfer.capLabel"), capSelect),
      finishedCount > 0
        ? el(
            "button",
            {
              type: "button",
              className: "btn ghost sm",
              onClick: async () => {
                try {
                  await commanderApi.clearFinishedTransfers();
                  for (const tr of Object.values(ctx.commanderState.transfers)) {
                    if (!isActiveTransferStatus(tr.status)) delete ctx.commanderState.transfers[tr.transferId];
                  }
                  hooks.onChanged();
                } catch (err) {
                  hooks.onFlash("err", errMsg(err), err);
                }
              },
            },
            t("transfer.clearFinished"),
          )
        : null,
      el(
        "button",
        {
          type: "button",
          className: "btn ghost sm",
          "aria-expanded": collapsed ? "false" : "true",
          "aria-controls": "transfer-dock-list",
          title: t("transfer.dockToggle"),
          onClick: () => {
            ctx.commanderState.dockCollapsed = !ctx.commanderState.dockCollapsed;
            hooks.onChanged();
          },
        },
        collapsed ? t("transfer.dockShow") : t("transfer.dockHide"),
      ),
    ),
  );

  const rows = collapsed
    ? null
    : el(
        "div",
        { id: "transfer-dock-list", className: "transfer-dock-list" },
        ...sorted.map((tr) => renderTransferRow(tr, ctx, hooks)),
      );

  const liveRegion = el("div", { className: "sr-only", "aria-live": "polite", role: "status" }, liveMsg);

  slot.replaceChildren(
    el("section", { className: "transfer-dock", "aria-label": t("transfer.dockTitle") }, header, rows, liveRegion),
  );
}

function renderTransferRow(tr: TransferInfo, ctx: RouterContext, hooks: TransferDockHooks): HTMLElement {
  const active = isActiveTransferStatus(tr.status);
  const pct = computePct(tr);
  const meta = statusMeta(tr.status);
  const dirLabel = tr.direction === "upload" ? t("transfer.dirUpload") : tr.direction === "bridge" ? t("transfer.dirBridge") : t("transfer.dirDownload");
  const name = shortItemName(tr.sourcePath);
  const protoLabel = formatProtocolLabel(tr.protocolUsed);
  const isDesktop = ctx.runtimeMode === "desktop";

  const actionBtns: HTMLElement[] = [];
  if (active) {
    actionBtns.push(
      el(
        "button",
        {
          type: "button",
          className: "btn danger sm",
          title: `${t("common.cancel")} ${name}`,
          onClick: () => {
            void commanderApi.cancelTransfer(tr.transferId).catch((err) => hooks.onFlash("err", errMsg(err), err));
          },
        },
        t("common.cancel"),
      ),
    );
  } else if (isDesktop && tr.direction !== "bridge" && (tr.status === "failed" || tr.status === "interrupted" || tr.status === "cancelled")) {
    if (tr.resumable) {
      actionBtns.push(
        el(
          "button",
          {
            type: "button",
            className: "btn primary sm",
            title: `${t("transfer.resume")} ${name}`,
            onClick: () => {
              void commanderApi
                .retryTransfer(tr.transferId, true)
                .catch((err) => hooks.onFlash("err", errMsg(err), err));
            },
          },
          t("transfer.resume"),
        ),
      );
    }
    actionBtns.push(
      el(
        "button",
        {
          type: "button",
          className: "btn sm",
          title: `${t("transfer.retry")} ${name}`,
          onClick: () => {
            void commanderApi
              .retryTransfer(tr.transferId, false)
              .catch((err) => hooks.onFlash("err", errMsg(err), err));
          },
        },
        t("transfer.retry"),
      ),
    );
    if (tr.errorCode === "sftpSubsystemUnavailable") {
      actionBtns.push(
        el(
          "button",
          {
            type: "button",
            className: "btn sm",
            onClick: () => {
              void commanderApi
                .retryTransfer(tr.transferId, false, "legacyScp")
                .catch((err) => hooks.onFlash("err", errMsg(err), err));
            },
          },
          t("transfer.retryLegacyScp"),
        ),
      );
    }
    if (tr.resumable || tr.partialPath) {
      actionBtns.push(
        el(
          "button",
          {
            type: "button",
            className: "btn danger sm",
            title: `${t("transfer.abortPartial")} ${name}`,
            onClick: async () => {
              try {
                await commanderApi.abortPartialTransfer(tr.transferId);
                const cur = ctx.commanderState.transfers[tr.transferId];
                if (cur) {
                  cur.resumable = false;
                  cur.partialPath = null;
                  cur.status = "cancelled";
                }
                hooks.onChanged();
              } catch (err) {
                hooks.onFlash("err", errMsg(err), err);
              }
            },
          },
          t("transfer.abortPartial"),
        ),
      );
    }
  }

  return el(
    "div",
    { className: "transfer-dock-row", "data-transfer-id": tr.transferId },
    el(
      "div",
      { className: "transfer-dock-row-top" },
      el(
        "div",
        { className: "row-actions" },
        statusPill(meta.tone, meta.label),
        protoLabel ? statusPill("muted", protoLabel) : null,
        el("span", { className: "transfer-dock-name" }, `${dirLabel}: ${name}`),
        el("code", { className: "muted" }, tr.destPath),
      ),
      el(
        "div",
        { className: "row-actions" },
        el("span", { className: "muted", "data-tr-metrics": "1" }, formatMetricsText(tr, pct, active)),
        tr.sha256 ? statusPill("ok", `SHA-256 ${tr.sha256.slice(0, 10)}`) : null,
        ...actionBtns,
      ),
    ),
    el(
      "div",
      {
        className: "bar-track",
        role: "progressbar",
        "aria-label": `${dirLabel} ${name}`,
        "aria-valuemin": "0",
        "aria-valuemax": "100",
        "aria-valuenow": String(pct),
      },
      el("div", { className: "bar-fill", style: `width:${pct}%` }),
    ),
    tr.error ? el("div", { className: "muted transfer-dock-err" }, tr.error) : null,
  );
}

export function openTransfersCloseConfirmModal(activeCount: number): void {
  if (closeConfirmOpen) return;
  closeConfirmOpen = true;
  let closeModal = () => {};
  const dismiss = () => {
    closeConfirmOpen = false;
    closeModal();
  };
  const bodyText = t("transfer.closeConfirmBody", { count: String(Math.max(1, activeCount)) });
  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": t("transfer.closeConfirmTitle") },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, t("transfer.closeConfirmTitle")),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: dismiss }, icon("close", 16)),
    ),
    el("div", { className: "modal-body" }, el("div", { className: "banner warn", role: "alert" }, bodyText)),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn sm", onClick: dismiss }, t("transfer.closeStay")),
      el(
        "button",
        {
          type: "button",
          className: "btn danger sm",
          onClick: () => {
            dismiss();
            void commanderApi.confirmCloseWithActiveTransfers().catch(() => {});
          },
        },
        t("transfer.closeAbortExit"),
      ),
    ),
  );
  dialog.addEventListener("close", () => { closeConfirmOpen = false; });
  closeModal = showManagedModal(dialog);
}
