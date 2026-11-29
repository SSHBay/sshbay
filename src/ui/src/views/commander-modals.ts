import { copyTextSafe } from "../app-actions";
import type { CommanderFilePreview, CommanderFileStat, HotlistBookmark, PaneMode } from "../commander-types";
import { formatShortBytes } from "../commander-types";
import { el, formatTimestamp, icon, statusPill } from "../dom";
import { t } from "../i18n";

export function openViewerModal(
  preview: CommanderFilePreview,
  onDownload?: () => void,
): void {
  let mode: "text" | "hex" = preview.binary ? "hex" : "text";
  let query = "";
  let matchIdx = 0;

  const searchIn = el("input", {
    type: "search",
    className: "input",
    placeholder: "Search inside file (Ctrl+F)...",
    "aria-label": "Search viewer content",
    style: "flex:1;min-width:180px;",
  });
  const matchInfo = el("span", { className: "muted" }, "");
  const codeBox = el("pre", { className: "log-box", style: "max-height:58vh;white-space:pre;overflow:auto;" });
  const textBtn = el("button", { type: "button", className: "tab-btn", disabled: preview.binary, onClick: () => { mode = "text"; renderBody(); } }, "Text");
  const hexBtn = el("button", { type: "button", className: "tab-btn", onClick: () => { mode = "hex"; renderBody(); } }, "Hex");
  const copyLbl = el("span", null, t("common.copy"));

  const close = () => { dialog.close(); dialog.remove(); };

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
      el("div", null, el("h3", null, `F3 Viewer - ${preview.path}`), el("div", { className: "muted" }, `${formatShortBytes(preview.size)}${preview.truncated ? " (capped at 128 KiB)" : ""}${preview.binary ? " · Binary" : ""}`)),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: close }, icon("close", 16)),
    ),
    el(
      "div",
      { className: "modal-body" },
      el(
        "div",
        { className: "row-actions" },
        el("div", { className: "tabs" }, textBtn, hexBtn),
        searchIn,
        el("button", { type: "button", className: "btn sm", onClick: () => { matchIdx -= 1; renderBody(); } }, "Prev"),
        el("button", { type: "button", className: "btn sm", onClick: () => { matchIdx += 1; renderBody(); } }, "Next"),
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
      onDownload ? el("button", { type: "button", className: "btn sm", onClick: () => { close(); onDownload(); } }, "Download verified") : null,
      el("button", { type: "button", className: "btn primary sm", onClick: close }, t("common.close")),
    ),
  );
  dialog.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "f") {
      ev.preventDefault();
      searchIn.focus();
      searchIn.select();
    }
  });
  dialog.addEventListener("cancel", () => dialog.remove());
  document.body.appendChild(dialog);
  renderBody();
  dialog.showModal();
}

export function openPropertiesModal(opts: {
  stat: CommanderFileStat;
  side: PaneMode;
  canWriteRemote: boolean;
  isProd: boolean;
  onComputeSha256: () => Promise<CommanderFileStat>;
  onApplyChmod?: (modeOctal: string) => Promise<void>;
}): void {
  let current = opts.stat;
  const close = () => { dialog.close(); dialog.remove(); };
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const shaVal = el("code", null, current.sha256 ?? "Not computed yet");
  const shaBtn = current.kind !== "dir"
    ? el("button", { type: "button", className: "btn sm" }, "Compute SHA-256")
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
  const chmodEditable = opts.side === "remote" && opts.canWriteRemote && Boolean(opts.onApplyChmod);

  const chmodGrid = opts.side === "remote"
    ? el(
        "div",
        { className: "card", style: "padding:12px;background:var(--surface-subtle);" },
        el("div", { className: "card-head" }, el("strong", null, "Permissions (chmod)"), octalOut),
        opts.isProd && chmodEditable
          ? el("div", { className: "banner warn" }, "Production server: verify permissions carefully before applying chmod.")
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
                    close();
                  } catch (err) {
                    errBox.textContent = err instanceof Error ? err.message : String(err);
                    errBox.hidden = false;
                  } finally {
                    btn.disabled = false;
                  }
                },
              }, opts.isProd ? "Apply chmod on Production" : "Apply chmod"),
            )
          : el("p", { className: "muted" }, "Enable Interactive shell in Access & checks to modify remote permissions."),
      )
    : null;

  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": `Properties for ${current.name}` },
    el(
      "div",
      { className: "modal-head" },
      el("div", { className: "row-actions" }, el("h3", null, `Properties: ${current.name}`), statusPill("muted", opts.side === "remote" ? "Remote" : "Local")),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: close }, icon("close", 16)),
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
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: close }, t("common.close"))),
  );
  dialog.addEventListener("cancel", () => dialog.remove());
  document.body.appendChild(dialog);
  dialog.showModal();
}

export function openTextPromptModal(opts: {
  title: string;
  label: string;
  initialValue?: string;
  confirmLabel: string;
  onConfirm: (value: string) => Promise<void>;
}): void {
  const close = () => { dialog.close(); dialog.remove(); };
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
          close();
        } catch (err) {
          errBox.textContent = err instanceof Error ? err.message : String(err);
          errBox.hidden = false;
        } finally {
          submitBtn.disabled = false;
        }
      },
    },
    el("div", { className: "modal-body" }, el("label", { className: "field" }, opts.label, input), errBox),
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: close }, t("common.cancel")), submitBtn),
  );
  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": opts.title },
    el("div", { className: "modal-head" }, el("h3", null, opts.title), el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: close }, icon("close", 16))),
    form,
  );
  dialog.addEventListener("cancel", () => dialog.remove());
  document.body.appendChild(dialog);
  dialog.showModal();
  input.focus();
  input.select();
}

export function openDeleteConfirmModal(opts: {
  side: PaneMode;
  paths: string[];
  isProd: boolean;
  onConfirm: () => Promise<void>;
}): void {
  const close = () => { dialog.close(); dialog.remove(); };
  const isProdRemote = opts.side === "remote" && opts.isProd;
  const confirmIn = isProdRemote
    ? el("input", { className: "input", placeholder: "Type DELETE to confirm on Production", "aria-label": "Confirm Production delete" })
    : null;
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const delBtn = el("button", { type: "button", className: "btn danger sm", disabled: Boolean(confirmIn) }, isProdRemote ? "Delete on Production" : "Delete permanently");
  if (confirmIn) {
    confirmIn.addEventListener("input", () => { delBtn.disabled = confirmIn.value.trim() !== "DELETE"; });
  }
  delBtn.addEventListener("click", async () => {
    delBtn.disabled = true;
    errBox.hidden = true;
    try {
      await opts.onConfirm();
      close();
    } catch (err) {
      errBox.textContent = err instanceof Error ? err.message : String(err);
      errBox.hidden = false;
      delBtn.disabled = false;
    }
  });
  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": "Confirm delete" },
    el("div", { className: "modal-head" }, el("h3", null, `F8 Delete (${opts.paths.length} item${opts.paths.length === 1 ? "" : "s"})`), el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: close }, icon("close", 16))),
    el(
      "div",
      { className: "modal-body" },
      isProdRemote ? el("div", { className: "banner warn" }, "Production server: deletion is permanent and bypasses trash. Type DELETE below to confirm.") : null,
      el("p", { className: "muted" }, `Target (${opts.side}):`),
      el("pre", { className: "command-box" }, opts.paths.slice(0, 12).join("\n") + (opts.paths.length > 12 ? `\n... +${opts.paths.length - 12} more` : "")),
      confirmIn ? el("label", { className: "field" }, "Production safety check", confirmIn) : null,
      errBox,
    ),
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: close }, t("common.cancel")), delBtn),
  );
  dialog.addEventListener("cancel", () => dialog.remove());
  document.body.appendChild(dialog);
  dialog.showModal();
  if (confirmIn) confirmIn.focus();
}

export function openHotlistModal(opts: {
  hotlist: HotlistBookmark[];
  currentSide: PaneMode;
  currentPath: string;
  onJump: (bm: HotlistBookmark) => void;
  onAdd: (label: string, side: PaneMode, path: string) => void;
  onRemove: (id: string) => void;
}): void {
  const close = () => { dialog.close(); dialog.remove(); };
  const labelIn = el("input", { className: "input", value: opts.currentPath, placeholder: "Bookmark label", "aria-label": "Bookmark label", style: "flex:1;" });
  const listHost = el("div", { className: "discovery-list" });
  let items = [...opts.hotlist];

  const renderList = () => {
    if (items.length === 0) {
      listHost.replaceChildren(el("p", { className: "muted" }, "No bookmarked directories yet."));
      return;
    }
    listHost.replaceChildren(
      ...items.map((bm) =>
        el(
          "div",
          { className: "discovery-row" },
          el(
            "button",
            { type: "button", className: "btn ghost sm", onClick: () => { close(); opts.onJump(bm); } },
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
    el("div", { className: "modal-head" }, el("h3", null, "Directory Hotlist (Ctrl+D)"), el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: close }, icon("close", 16))),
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
    el("div", { className: "modal-foot" }, el("button", { type: "button", className: "btn sm", onClick: close }, t("common.close"))),
  );
  dialog.addEventListener("cancel", () => dialog.remove());
  document.body.appendChild(dialog);
  renderList();
  dialog.showModal();
}

function formatOctal(val: number): string {
  return (val & 0o7777).toString(8).padStart(4, "0");
}

function kv(label: string, value: string): HTMLElement {
  return el("div", { className: "kv-row" }, el("dt", null, label), el("dd", null, el("code", null, value)));
}
