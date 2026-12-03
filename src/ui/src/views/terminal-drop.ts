/** OS-11 Terminal Drag-and-Drop File Upload into Remote Directory with global drop navigation guard. */

import { errMsg } from "../app-actions";
import { commanderApi, fileToBase64 } from "../commander-api";
import { formatShortBytes } from "../commander-types";
import { el, icon, showManagedModal } from "../dom";
import { t } from "../i18n";
import type { TerminalSessionInfo } from "../types";

const lastTargetDirByServer = new Map<string, string>();
let dropGuardInstalled = false;

/** Prevents accidental full-webview file navigation when files are dragged/dropped outside drop targets. */
export function installGlobalDropGuard(): void {
  if (dropGuardInstalled || typeof window === "undefined") return;
  dropGuardInstalled = true;
  window.addEventListener("dragover", (ev) => {
    if (ev.dataTransfer?.types?.includes("Files")) ev.preventDefault();
  });
  window.addEventListener("drop", (ev) => {
    if (ev.dataTransfer?.types?.includes("Files")) ev.preventDefault();
  });
}

function defaultRemoteDir(info: TerminalSessionInfo): string {
  const prev = lastTargetDirByServer.get(info.serverId);
  if (prev) return prev;
  const acct = info.account.trim();
  if (!acct || acct === "root") return "/root";
  return `/home/${acct}`;
}

function resolveRemoteDirInput(raw: string, info: TerminalSessionInfo): string {
  const trimmed = raw.trim();
  const home = !info.account || info.account === "root" ? "/root" : `/home/${info.account}`;
  if (trimmed === "~") return home;
  if (trimmed.startsWith("~/")) return `${home}/${trimmed.slice(2)}`;
  return trimmed;
}

export interface TerminalDropOptions {
  isProd: (serverId: string) => boolean;
  canUpload: (serverId: string) => boolean;
  isLinux?: (serverId: string) => boolean;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

export function attachTerminalFileDrop(
  shell: HTMLElement,
  info: TerminalSessionInfo,
  opts: TerminalDropOptions,
): void {
  shell.addEventListener("dragover", (ev) => {
    if (!ev.dataTransfer?.types?.includes("Files")) return;
    ev.preventDefault();
    ev.stopPropagation();
    shell.classList.add("cmd-drop-target");
  });
  shell.addEventListener("dragleave", (ev: DragEvent) => {
    if (ev.relatedTarget instanceof Node && shell.contains(ev.relatedTarget)) return;
    shell.classList.remove("cmd-drop-target");
  });
  shell.addEventListener("drop", (ev) => {
    const files = ev.dataTransfer?.files;
    if (!files || files.length === 0) return;
    ev.preventDefault();
    ev.stopPropagation();
    shell.classList.remove("cmd-drop-target");
    if (opts.isLinux && !opts.isLinux(info.serverId)) {
      opts.onFlash("err", t("err.platform.why"), { code: "unsupportedPlatform" });
      return;
    }
    if (!opts.canUpload(info.serverId)) {
      opts.onFlash("err", "Interactive shell access and an active server connection are required to upload dropped files.", { code: "shellDenied" });
      return;
    }
    openTerminalDropUploadModal(info, Array.from(files), opts.isProd(info.serverId), opts.onFlash);
  });
}

export function openTerminalDropUploadModal(
  info: TerminalSessionInfo,
  files: File[],
  isProd: boolean,
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void,
): void {
  let closeModal = () => {};
  const dirIn = el("input", {
    className: "input",
    value: defaultRemoteDir(info),
    "aria-label": t("term.dropTargetDir"),
    placeholder: "/home/ops",
    required: true,
  });
  const overwriteCb = el("input", { type: "checkbox", checked: false });
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const uploadBtn = el(
    "button",
    { type: "submit", className: isProd ? "btn danger sm" : "btn primary sm" },
    isProd ? t("term.dropUploadProdBtn") : t("term.dropUploadBtn"),
  );

  const fileList = files
    .slice(0, 12)
    .map((f) => `${f.name} (${formatShortBytes(f.size)})`)
    .join("\n") + (files.length > 12 ? `\n... +${files.length - 12} more` : "");

  const form = el(
    "form",
    {
      onSubmit: async (ev: Event) => {
        ev.preventDefault();
        const destDir = resolveRemoteDirInput(dirIn.value, info);
        if (!destDir.startsWith("/")) {
          errBox.textContent = "Enter an absolute Unix target directory starting with '/' or '~'.";
          errBox.hidden = false;
          return;
        }
        uploadBtn.disabled = true;
        errBox.hidden = true;
        lastTargetDirByServer.set(info.serverId, destDir);
        let uploaded = 0;
        let lastSha = "";
        try {
          for (const file of files) {
            const b64 = await fileToBase64(file);
            const tr = await commanderApi.uploadBytes(info.serverId, destDir, file.name, b64, overwriteCb.checked);
            uploaded += 1;
            lastSha = tr.sha256?.slice(0, 12) ?? "verified";
          }
          closeModal();
          onFlash("ok", `Uploaded ${uploaded} file(s) to ${destDir} (SHA-256 ${lastSha}).`);
        } catch (err) {
          errBox.textContent = errMsg(err);
          errBox.hidden = false;
          onFlash("err", errMsg(err), err);
        } finally {
          uploadBtn.disabled = false;
        }
      },
    },
    el(
      "div",
      { className: "modal-body" },
      isProd ? el("div", { className: "banner warn", role: "alert" }, t("term.dropProdWarn")) : null,
      el("p", { className: "muted" }, `Host: ${info.displayName} (${info.account}@${info.endpoint})`),
      el("pre", { className: "command-box" }, fileList),
      el("label", { className: "field" }, t("term.dropTargetDir"), dirIn),
      el("label", { className: "check-item" }, overwriteCb, t("term.dropOverwrite")),
      errBox,
    ),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.cancel")),
      uploadBtn,
    ),
  );

  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": t("term.dropTitle") },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, `${t("term.dropTitle")} (${files.length})`),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeModal() }, icon("close", 16)),
    ),
    form,
  );
  closeModal = showManagedModal(dialog);
  dirIn.focus();
  dirIn.select();
}
