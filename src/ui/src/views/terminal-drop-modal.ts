/**
 * Dual-mode Terminal Drag-and-Drop Upload modal (`WP-03A` / `FT-2A` / `FT-3A`).
 * Supports Desktop streaming path uploads (`commander_upload`), Browser Web Access byte uploads
 * (`commander_upload_bytes`), 3-choice protocol override, explicit non-downgrade Legacy SCP prompt,
 * live progress + cancel, and password-only workflows (Authorize SSH Key / Local OpenSSH Console).
 */

import { errMsg } from "../app-actions";
import { commanderApi, fileToBase64 } from "../commander-api";
import { subscribeTransferProgress } from "../commander-ops";
import { formatShortBytes, type TransferInfo, type TransferProtocolChoice } from "../commander-types";
import { el, icon, showManagedModal, statusPill } from "../dom";
import { extractErrorCode } from "../error-rules";
import { t } from "../i18n";
import type { TerminalSessionInfo } from "../types";

export interface TerminalDropModalParams {
  info: TerminalSessionInfo;
  files?: File[];
  localPaths?: string[];
  initialRemoteDir: string;
  initialProtocol?: TransferProtocolChoice;
  isProd: boolean;
  isDesktop: boolean;
  isBackgroundConnected: boolean;
  onRememberDir: (serverId: string, dir: string) => void;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  onAuthorizeKey?: (session: TerminalSessionInfo) => void;
  onOpenInCommander?: (serverId: string, remoteDir: string) => void;
}

export function resolveRemoteDirInput(raw: string, info: TerminalSessionInfo): string {
  const trimmed = raw.trim();
  const acct = info.account.trim();
  const home = !acct || acct === "root" ? "/root" : `/home/${acct}`;
  if (trimmed === "~") return home;
  if (trimmed.startsWith("~/")) return `${home}/${trimmed.slice(2)}`;
  if (/^[A-Za-z]:[\\/]/.test(trimmed)) return `/${trimmed.replace(/\\/g, "/")}`;
  return trimmed;
}

function isValidRemoteTargetDir(destDir: string): boolean {
  return destDir.startsWith("/") || /^[A-Za-z]:[\\/]/.test(destDir);
}

function baseNameOfPath(p: string): string {
  const clean = p.replace(/[\\/]+$/, "");
  const idx = Math.max(clean.lastIndexOf("/"), clean.lastIndexOf("\\"));
  return idx >= 0 ? clean.slice(idx + 1) || clean : clean;
}

function normalizeSelectableProto(p?: TransferProtocolChoice | string): "autoSftp" | "sftpOnly" | "legacyScp" {
  if (p === "sftpOnly" || p === "legacyScp") return p;
  return "autoSftp";
}

export function openTerminalDropUploadModalView(params: TerminalDropModalParams): void {
  const { info, isProd, isDesktop, onFlash } = params;
  const files = params.files ?? [];
  const localPaths = params.localPaths ?? [];
  const isPathMode = localPaths.length > 0;
  const itemCount = isPathMode ? localPaths.length : files.length;
  if (itemCount === 0) return;

  let closeModal = () => {};
  let activeTransferId: string | null = null;
  let currentLocalPath: string | null = null;
  let dismissed = false;
  let busy = false;
  let unsubscribeProgress: (() => void) | null = null;

  const cleanupAndCancel = () => {
    dismissed = true;
    if (activeTransferId) {
      void commanderApi.cancelTransfer(activeTransferId).catch(() => {});
      activeTransferId = null;
    }
    unsubscribeProgress?.();
    unsubscribeProgress = null;
  };

  const closeAll = () => {
    cleanupAndCancel();
    closeModal();
  };

  const dirIn = el("input", {
    className: "input",
    value: params.initialRemoteDir,
    "aria-label": t("term.dropTargetDir"),
    placeholder: "/home/ops",
    required: true,
  });

  const defaultProto = normalizeSelectableProto(params.initialProtocol);
  const protoSelect = el(
    "select",
    { className: "select", "aria-label": t("transfer.protoLabel") },
    el("option", { value: "autoSftp", selected: defaultProto === "autoSftp" }, t("transfer.protoAuto")),
    el("option", { value: "sftpOnly", selected: defaultProto === "sftpOnly" }, t("transfer.protoSftpOnly")),
    el("option", { value: "legacyScp", selected: defaultProto === "legacyScp" }, t("transfer.protoLegacyScp")),
  );

  const overwriteCb = el("input", { type: "checkbox", checked: false });
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const consoleNoticeBox = el("div", { className: "banner warn", role: "status", hidden: true });

  const progressLabel = el("span", { className: "muted" }, "");
  const progressBarFill = el("div", { className: "bar-fill", style: "width:0%" });
  const progressTrack = el(
    "div",
    {
      className: "bar-track",
      role: "progressbar",
      "aria-label": t("term.dropTitle"),
      "aria-valuemin": "0",
      "aria-valuemax": "100",
      "aria-valuenow": "0",
    },
    progressBarFill,
  );
  const cancelActiveBtn = el(
    "button",
    {
      type: "button",
      className: "btn danger sm",
      onClick: () => {
        dismissed = true;
        if (activeTransferId) void commanderApi.cancelTransfer(activeTransferId).catch(() => {});
      },
    },
    t("common.cancel"),
  );
  const progressBox = el(
    "div",
    { className: "card", style: "padding:10px 12px;display:flex;flex-direction:column;gap:6px;", hidden: true },
    el("div", { className: "card-head" }, progressLabel, cancelActiveBtn),
    progressTrack,
  );

  const uploadBtn = el(
    "button",
    { type: "submit", className: isProd ? "btn danger sm" : "btn primary sm" },
    isProd ? t("term.dropUploadProdBtn") : t("term.dropUploadBtn"),
  );

  const retryLegacyBtn = el(
    "button",
    {
      type: "button",
      className: "btn sm",
      onClick: () => {
        if (busy) return;
        protoSelect.value = "legacyScp";
        void runUpload("legacyScp");
      },
    },
    t("transfer.retryLegacyScp"),
  );
  const sftpFallbackBox = el(
    "div",
    { className: "banner warn", role: "alert", hidden: true, style: "display:flex;flex-direction:column;gap:8px;" },
    el("div", null, t("transfer.sftpUnavailablePrompt")),
    el("div", { className: "row-actions" }, retryLegacyBtn),
  );

  const consoleBtn = isDesktop && isPathMode
    ? el(
        "button",
        {
          type: "button",
          className: "btn sm",
          onClick: async () => {
            if (busy) return;
            const destDir = resolveRemoteDirInput(dirIn.value, info);
            if (!isValidRemoteTargetDir(destDir)) {
              errBox.textContent = t("term.dropPathError");
              errBox.hidden = false;
              return;
            }
            setBusy(true);
            errBox.hidden = true;
            params.onRememberDir(info.serverId, destDir);
            try {
              const proto = protoSelect.value as TransferProtocolChoice;
              let lastNotice = t("term.ft2aConsoleNotice");
              for (const localPath of localPaths) {
                if (dismissed) break;
                const res = await commanderApi.launchConsoleScpTransfer({
                  serverId: info.serverId,
                  direction: "upload",
                  localPath,
                  remotePath: destDir,
                  protocol: proto,
                });
                if (res?.notice) lastNotice = res.notice;
              }
              if (!dismissed) {
                consoleNoticeBox.replaceChildren(
                  el("div", { className: "row-actions", style: "margin-bottom:4px;" }, statusPill("warn", t("transfer.externalConsolePill"))),
                  el("div", null, lastNotice),
                );
                consoleNoticeBox.hidden = false;
                onFlash("warn", lastNotice);
              }
            } catch (err) {
              if (!dismissed) {
                errBox.textContent = errMsg(err);
                errBox.hidden = false;
                onFlash("err", errMsg(err), err);
              }
            } finally {
              setBusy(false);
            }
          },
        },
        t("term.ft2aConsoleBtn"),
      )
    : null;

  const setBusy = (next: boolean) => {
    busy = next;
    uploadBtn.disabled = next;
    retryLegacyBtn.disabled = next;
    if (consoleBtn) consoleBtn.disabled = next;
  };

  const ft2aActions: HTMLElement[] = [];
  if (params.onAuthorizeKey) {
    ft2aActions.push(
      el(
        "button",
        {
          type: "button",
          className: "btn primary sm",
          onClick: () => {
            closeAll();
            params.onAuthorizeKey?.(info);
          },
        },
        icon("key", 13),
        t("term.authorizeKeyBtn"),
      ),
    );
  }
  if (consoleBtn) ft2aActions.push(consoleBtn);
  const ft2aBox = el(
    "div",
    {
      className: "banner warn",
      role: "note",
      hidden: !(!params.isBackgroundConnected && info.interactiveAuth),
      style: "display:flex;flex-direction:column;gap:8px;",
    },
    el("strong", null, t("term.ft2aTitle")),
    el("div", null, t("term.ft2aBody")),
    !isDesktop ? el("div", { className: "muted" }, t("term.ft2aWebHint")) : null,
    ft2aActions.length > 0 ? el("div", { className: "row-actions" }, ...ft2aActions) : null,
  );

  const summaryLines = isPathMode
    ? localPaths.slice(0, 12).map((p) => `${baseNameOfPath(p)} (${p})`)
    : files.slice(0, 12).map((f) => `${f.name} (${formatShortBytes(f.size)})`);
  const fileList = summaryLines.join("\n") + (itemCount > 12 ? `\n... +${itemCount - 12} more` : "");

  const updateModalProgress = (tr: TransferInfo) => {
    if (dismissed || tr.serverId !== info.serverId || tr.direction !== "upload") return;
    if (currentLocalPath && tr.sourcePath !== currentLocalPath) return;
    if (tr.status === "queued" || tr.status === "running" || tr.status === "verifying") {
      activeTransferId = tr.transferId;
      const pct = tr.totalBytes > 0 ? Math.min(100, Math.round((tr.bytesTransferred / tr.totalBytes) * 100)) : 0;
      const speed = tr.speedBytesPerSec ? ` · ${formatShortBytes(tr.speedBytesPerSec)}/s` : "";
      const eta = typeof tr.etaSeconds === "number" ? ` · ETA ${tr.etaSeconds}s` : "";
      progressLabel.textContent = `${baseNameOfPath(tr.sourcePath)} · ${pct}%${speed}${eta}`;
      progressBarFill.style.width = `${pct}%`;
      progressTrack.setAttribute("aria-valuenow", String(pct));
      progressBox.hidden = false;
    } else if (tr.transferId === activeTransferId) {
      activeTransferId = null;
    }
  };

  const runUpload = async (explicitProto?: TransferProtocolChoice) => {
    if (busy) return;
    const destDir = resolveRemoteDirInput(dirIn.value, info);
    if (!isValidRemoteTargetDir(destDir)) {
      errBox.textContent = t("term.dropPathError");
      errBox.hidden = false;
      return;
    }
    dismissed = false;
    setBusy(true);
    errBox.hidden = true;
    sftpFallbackBox.hidden = true;
    params.onRememberDir(info.serverId, destDir);

    if (isPathMode) {
      unsubscribeProgress?.();
      unsubscribeProgress = subscribeTransferProgress(updateModalProgress);
    }

    let uploaded = 0;
    let lastSha = "";
    try {
      if (isPathMode) {
        const selectedProto = explicitProto ?? (protoSelect.value as TransferProtocolChoice);
        const sendOverride = explicitProto !== undefined || selectedProto !== defaultProto;
        for (const localPath of localPaths) {
          if (dismissed) break;
          currentLocalPath = localPath;
          const tr = await commanderApi.upload(
            info.serverId,
            localPath,
            destDir,
            overwriteCb.checked,
            sendOverride ? { protocolOverride: selectedProto } : undefined,
          );
          uploaded += 1;
          lastSha = tr.sha256?.slice(0, 12) ?? "verified";
        }
      } else {
        for (const file of files) {
          if (dismissed) break;
          const b64 = await fileToBase64(file);
          if (dismissed) break;
          const tr = await commanderApi.uploadBytes(info.serverId, destDir, file.name, b64, overwriteCb.checked);
          uploaded += 1;
          lastSha = tr.sha256?.slice(0, 12) ?? "verified";
        }
      }
      if (!dismissed && uploaded > 0) {
        closeModal();
        onFlash("ok", `Uploaded ${uploaded} file(s) to ${destDir} (SHA-256 ${lastSha}).`);
      }
    } catch (err) {
      if (!dismissed) {
        const code = extractErrorCode(err);
        errBox.textContent = errMsg(err);
        errBox.hidden = false;
        if (code === "sftpSubsystemUnavailable" && isPathMode) {
          sftpFallbackBox.hidden = false;
        }
        if (code === "interactiveAuthRequired") {
          ft2aBox.hidden = false;
        }
        onFlash("err", errMsg(err), err);
      }
    } finally {
      currentLocalPath = null;
      activeTransferId = null;
      progressBox.hidden = true;
      unsubscribeProgress?.();
      unsubscribeProgress = null;
      setBusy(false);
    }
  };

  const openCmdBtn = params.onOpenInCommander
    ? el(
        "button",
        {
          type: "button",
          className: "btn ghost sm",
          onClick: () => {
            const destDir = resolveRemoteDirInput(dirIn.value, info);
            closeAll();
            params.onOpenInCommander?.(info.serverId, isValidRemoteTargetDir(destDir) ? destDir : params.initialRemoteDir);
          },
        },
        t("term.openInCommander"),
      )
    : null;

  const form = el(
    "form",
    {
      onSubmit: (ev: Event) => {
        ev.preventDefault();
        void runUpload();
      },
    },
    el(
      "div",
      { className: "modal-body" },
      isProd ? el("div", { className: "banner warn", role: "alert" }, t("term.dropProdWarn")) : null,
      el("p", { className: "muted" }, t("term.dropHostLabel", { host: `${info.displayName} (${info.account}@${info.endpoint})` })),
      el("pre", { className: "command-box" }, fileList),
      el("label", { className: "field" }, t("term.dropTargetDir"), dirIn),
      isPathMode ? el("label", { className: "field" }, t("transfer.protoLabel"), protoSelect) : null,
      el("label", { className: "check-item" }, overwriteCb, t("term.dropOverwrite")),
      progressBox,
      ft2aBox,
      sftpFallbackBox,
      consoleNoticeBox,
      errBox,
    ),
    el(
      "div",
      { className: "modal-foot" },
      openCmdBtn,
      el("button", { type: "button", className: "btn sm", onClick: () => closeAll() }, t("common.cancel")),
      uploadBtn,
    ),
  );

  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": t("term.dropTitle") },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, `${t("term.dropTitle")} (${itemCount})`),
      el(
        "button",
        { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeAll() },
        icon("close", 16),
      ),
    ),
    form,
  );
  dialog.addEventListener("close", cleanupAndCancel);
  closeModal = showManagedModal(dialog);
  dirIn.focus();
  dirIn.select();
}
