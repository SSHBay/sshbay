import { copyTextSafe } from "../app-actions";
import type { CommanderFilePreview, CommanderFileStat, PaneMode, PaneSide } from "../commander-types";
import { formatShortBytes } from "../commander-types";
import { el, formatTimestamp, icon, showManagedModal, statusPill } from "../dom";
import { t } from "../i18n";
import { commanderModalFallback } from "./commander-menus";

export {
  openDeleteConfirmModal,
  openHotlistModal,
  openMoveConfirmModal,
  openOverwriteConfirmModal,
  openTextPromptModal,
} from "./commander-dialogs";

export function openViewerModal(
  preview: CommanderFilePreview,
  onDownload?: () => void,
  activeSide: PaneSide = "left",
): void {
  let mode: "text" | "hex" = preview.binary ? "hex" : "text";
  let query = "";
  let matchIdx = 0;

  const searchIn = el("input", {
    type: "search",
    className: "input",
    placeholder: t("cmd.viewerSearch"),
    "aria-label": "Search viewer content",
    style: "flex:1;min-width:180px;",
  });
  const matchInfo = el("span", { className: "muted" }, "");
  const codeBox = el("pre", { className: "log-box", style: "max-height:58vh;white-space:pre;overflow:auto;" });
  const textBtn = el("button", { type: "button", className: "tab-btn", disabled: preview.binary, onClick: () => { mode = "text"; renderBody(); } }, t("cmd.viewerText"));
  const hexBtn = el("button", { type: "button", className: "tab-btn", onClick: () => { mode = "hex"; renderBody(); } }, t("cmd.viewerHex"));
  const copyLbl = el("span", null, t("common.copy"));

  let closeModal = () => {};

  function renderBody(): void {
    textBtn.setAttribute("aria-pressed", mode === "text" ? "true" : "false");
    hexBtn.setAttribute("aria-pressed", mode === "hex" ? "true" : "false");
    const raw = mode === "hex" ? preview.hexPreview : preview.content || "(Empty file)";
    if (!query) {
      codeBox.textContent = raw;
      matchInfo.textContent = "";
      return;
    }
    const lines = raw.split("\n");
    const q = query.toLowerCase();
    const hits: number[] = [];
    lines.forEach((line, idx) => {
      if (line.toLowerCase().includes(q)) hits.push(idx);
    });
    if (hits.length === 0) {
      matchInfo.textContent = "0 matches";
      codeBox.textContent = raw;
      return;
    }
    matchIdx = ((matchIdx % hits.length) + hits.length) % hits.length;
    matchInfo.textContent = `${matchIdx + 1}/${hits.length} lines`;
    const activeLine = hits[matchIdx]!;
    codeBox.textContent = lines.map((l, i) => (i === activeLine ? `> ${l}` : `  ${l}`)).join("\n");
    const ratio = lines.length > 1 ? activeLine / lines.length : 0;
    codeBox.scrollTop = Math.max(0, Math.floor(codeBox.scrollHeight * ratio) - 80);
  }

  searchIn.addEventListener("input", () => { query = searchIn.value.trim(); matchIdx = 0; renderBody(); });
  searchIn.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      matchIdx += ev.shiftKey ? -1 : 1;
      renderBody();
    }
  });

  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": `F3 Viewer: ${preview.path}` },
    el(
      "div",
      { className: "modal-head" },
      el("div", null, el("h3", null, `F3 Viewer - ${preview.path}`), el("div", { className: "muted" }, `${formatShortBytes(preview.size)}${preview.truncated ? ` (${t("cmd.viewerTruncated")})` : ""}${preview.binary ? " · Binary" : ""}`)),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeModal() }, icon("close", 16)),
    ),
    el(
      "div",
      { className: "modal-body" },
      el(
        "div",
        { className: "row-actions" },
        el("div", { className: "tabs" }, textBtn, hexBtn),
        searchIn,
        el("button", { type: "button", className: "btn sm", onClick: () => { matchIdx -= 1; renderBody(); } }, t("cmd.viewerPrev")),
        el("button", { type: "button", className: "btn sm", onClick: () => { matchIdx += 1; renderBody(); } }, t("cmd.viewerNext")),
        matchInfo,
      ),
      codeBox,
    ),
    el(
      "div",
      { className: "modal-foot" },
      !preview.binary
        ? el("button", { type: "button", className: "btn sm", onClick: () => { void copyTextSafe(preview.content).then((ok) => { if (ok) copyLbl.textContent = t("common.copied"); }); } }, icon("copy", 13), copyLbl)
        : null,
      onDownload ? el("button", { type: "button", className: "btn sm", onClick: () => { closeModal(); onDownload(); } }, t("cmd.viewerDownload")) : null,
      el("button", { type: "button", className: "btn primary sm", onClick: () => closeModal() }, t("common.close")),
    ),
  );
  dialog.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "f") {
      ev.preventDefault();
      searchIn.focus();
      searchIn.select();
      return;
    }
    if (ev.key === "F3") {
      ev.preventDefault();
      ev.stopPropagation();
      if (query) {
        matchIdx += ev.shiftKey ? -1 : 1;
        renderBody();
      } else {
        closeModal();
      }
    }
  });
  renderBody();
  closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(activeSide) });
}

export function openPropertiesModal(opts: {
  stat: CommanderFileStat;
  side: PaneMode;
  canWriteRemote: boolean;
  isProd: boolean;
  activeSide?: PaneSide;
  onComputeSha256: () => Promise<CommanderFileStat>;
  onApplyChmod?: (modeOctal: string) => Promise<void>;
}): void {
  let current = opts.stat;
  let closeModal = () => {};
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const shaVal = el("code", null, current.sha256 ?? "Not computed yet");
  const shaBtn = current.kind !== "dir"
    ? el("button", { type: "button", className: "btn sm" }, t("cmd.propsComputeSha"))
    : null;

  if (shaBtn) {
    shaBtn.addEventListener("click", async () => {
      shaBtn.disabled = true;
      shaVal.textContent = "Computing...";
      errBox.hidden = true;
      try {
        current = await opts.onComputeSha256();
        shaVal.textContent = current.sha256 ?? "Unavailable";
      } catch (err) {
        shaVal.textContent = "Failed";
        errBox.textContent = err instanceof Error ? err.message : String(err);
        errBox.hidden = false;
      } finally {
        shaBtn.disabled = false;
      }
    });
  }

  let modeBits = parseInt(current.modeOctal ?? "0644", 8);
  if (!Number.isFinite(modeBits)) modeBits = 0o644;
  const octalOut = el("code", { className: "topbar-chip" }, formatOctal(modeBits));
  const isSymlink = current.kind === "link";
  const chmodEditable = opts.side === "remote" && opts.canWriteRemote && Boolean(opts.onApplyChmod) && !isSymlink;

  const chmodGrid = opts.side === "remote"
    ? el(
        "div",
        { className: "card", style: "padding:12px;background:var(--surface-subtle);" },
        el("div", { className: "card-head" }, el("strong", null, t("cmd.propsChmodTitle")), octalOut),
        opts.isProd && chmodEditable
          ? el("div", { className: "banner warn" }, t("cmd.propsChmodProdWarn"))
          : null,
        el(
          "table",
          { className: "data-table" },
          el("thead", null, el("tr", null, el("th", null, "Scope"), el("th", null, "Read (4)"), el("th", null, "Write (2)"), el("th", null, "Exec (1)"))),
          el(
            "tbody",
            null,
            ...([
              ["Owner", 6],
              ["Group", 3],
              ["Other", 0],
            ] as const).map(([label, shift]) =>
              el(
                "tr",
                null,
                el("td", null, el("strong", null, label)),
                ...([4, 2, 1] as const).map((bit) => {
                  const mask = bit << shift;
                  const cb = el("input", {
                    type: "checkbox",
                    checked: (modeBits & mask) !== 0,
                    disabled: !chmodEditable,
                    "aria-label": `${label} ${bit === 4 ? "read" : bit === 2 ? "write" : "execute"}`,
                    onChange: () => {
                      modeBits = cb.checked ? (modeBits | mask) : (modeBits & ~mask);
                      octalOut.textContent = formatOctal(modeBits);
                    },
                  });
                  return el("td", null, cb);
                }),
              ),
            ),
          ),
        ),
        chmodEditable
          ? el(
              "div",
              { className: "row-actions" },
              el("button", {
                type: "button",
                className: "btn primary sm",
                onClick: async (ev: Event) => {
                  const btn = ev.currentTarget as HTMLButtonElement;
                  btn.disabled = true;
                  errBox.hidden = true;
                  try {
                    await opts.onApplyChmod!(formatOctal(modeBits));
                    closeModal();
                  } catch (err) {
                    errBox.textContent = err instanceof Error ? err.message : String(err);
                    errBox.hidden = false;
                  } finally {
                    btn.disabled = false;
                  }
                },
              }, opts.isProd ? t("cmd.propsApplyChmodProd") : t("cmd.propsApplyChmod")),
            )
          : el("p", { className: "muted" }, isSymlink ? t("cmd.propsChmodSymlinkBlocked") : t("cmd.propsChmodShellHint")),
      )
    : null;

  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": `Properties for ${current.name}` },
    el(
      "div",
      { className: "modal-head" },
      el("div", { className: "row-actions" }, el("h3", null, `Properties: ${current.name}`), statusPill("muted", opts.side === "remote" ? t("cmd.remote") : t("cmd.local"))),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeModal() }, icon("close", 16)),
    ),
    el(
      "div",
      { className: "modal-body" },
      el(
        "dl",
        { className: "kv-list" },
        kv("Path", current.path),
        kv("Type", current.kind),
        kv("Size", `${current.size.toLocaleString()} B (${formatShortBytes(current.size)})`),
        kv("Mode", `${current.mode}${current.modeOctal ? ` (${current.modeOctal})` : ""}`),
        current.owner ? kv("Owner / Group", `${current.owner}:${current.group ?? ""}`) : null,
        kv("Modified", current.modifiedAt ? formatTimestamp(current.modifiedAt) : "-"),
        current.symlinkTarget ? kv("Symlink target", current.symlinkTarget) : null,
        current.kind !== "dir"
          ? el("div", { className: "kv-row" }, el("dt", null, "SHA-256"), el("dd", { className: "row-actions" }, shaVal, shaBtn))
          : null,
      ),
      chmodGrid,
      errBox,
    ),
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.close"))),
  );
  closeModal = showManagedModal(dialog, { fallbackFocus: commanderModalFallback(opts.activeSide ?? "left") });
}

function formatOctal(val: number): string {
  return (val & 0o7777).toString(8).padStart(4, "0");
}

function kv(label: string, value: string): HTMLElement {
  return el("div", { className: "kv-row" }, el("dt", null, label), el("dd", null, el("code", null, value)));
}
