import { copyTextSafe } from "../app-actions";
import { el, formatTimestamp, icon, statusPill } from "../dom";
import { activeIntlLocale, t } from "../i18n";
import type { RemoteDirListing, RemoteFilePreview } from "../types";
import { renderInlineHelp } from "./help-panel";

export interface FilesCallbacks {
  onNavigateDir: (path: string) => void;
  onPreviewFile: (path: string) => void;
  onDownloadFile: (path: string) => void;
}

export function renderFilesView(
  connected: boolean,
  dir: RemoteDirListing | null,
  preview: RemoteFilePreview | null,
  loading: boolean,
  cb: FilesCallbacks,
): HTMLElement {
  if (!connected) {
    return el(
      "div",
      { className: "main-inner" },
      el("section", { className: "card" }, el("div", { className: "empty-state" }, el("strong", null, "Server disconnected"), el("p", null, "Connect this server to browse remote directories and inspect text configs or logs (read-only)."))),
    );
  }

  const pathIn = el("input", {
    className: "input",
    value: dir?.path ?? "/etc",
    "aria-label": "Remote directory path",
    title: "Remote directory path",
    style: "flex:1;min-width:220px;font-family:var(--mono);",
  });

  const quickPaths = ["/etc", "/var/log", "/home", "/opt", "/srv"];
  const navBar = el(
    "form",
    {
      className: "row-actions",
      onSubmit: (ev: Event) => {
        ev.preventDefault();
        if (pathIn.value.trim()) cb.onNavigateDir(pathIn.value.trim());
      },
    },
    dir?.parent ? el("button", { type: "button", className: "btn sm", onClick: () => cb.onNavigateDir(dir.parent!) }, t("files.up")) : null,
    pathIn,
    el("button", { type: "submit", className: "btn primary sm", disabled: loading }, loading ? t("common.loading") : "Open"),
    ...quickPaths.map((p) => el("button", { type: "button", className: "btn ghost sm", onClick: () => cb.onNavigateDir(p) }, p)),
  );

  const loc = activeIntlLocale();
  const listCard = el(
    "section",
    { className: "card" },
    el("div", { className: "card-head" }, el("h2", null, "Read-only remote file browser"), el("span", { className: "muted" }, "Up to 256 entries · 128 KiB text preview cap")),
    navBar,
    dir?.truncated ? el("div", { className: "banner warn", role: "note" }, t("files.truncated")) : null,
    dir
      ? el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Name"), el("th", null, "Permissions"), el("th", null, "Size"), el("th", null, "Modified"), el("th", null, el("span", { className: "sr-only" }, "Actions")))),
            el(
              "tbody",
              null,
              ...dir.entries.map((entry) => {
                const isLink = entry.kind === "link";
                const isDir = entry.kind === "dir";
                const nameNode = el(
                  "span",
                  { className: "row-actions", style: "gap:6px;" },
                  el(
                    "button",
                    {
                      type: "button",
                      className: "btn ghost sm",
                      onClick: () => (isDir ? cb.onNavigateDir(entry.path) : cb.onPreviewFile(entry.path)),
                    },
                    icon(isDir ? "folder" : "file", 14),
                    el("code", null, entry.name + (isDir ? "/" : isLink ? " ->" : "")),
                  ),
                  isLink ? statusPill("muted", "Symlink") : null,
                );
                return el(
                  "tr",
                  null,
                  el("td", null, nameNode),
                  el("td", { className: "muted" }, el("code", null, entry.mode || "-")),
                  el("td", { className: "muted" }, isDir ? "-" : `${entry.size.toLocaleString(loc)} B`),
                  el("td", { className: "muted" }, entry.modifiedAt ? formatTimestamp(entry.modifiedAt) : "-"),
                  el(
                    "td",
                    null,
                    entry.kind === "file"
                      ? el("button", { type: "button", className: "btn sm", disabled: loading, "aria-label": `Download ${entry.name}`, onClick: () => cb.onDownloadFile(entry.path) }, t("files.download"))
                      : null,
                  ),
                );
              }),
            ),
          ),
        )
      : el("p", { className: "muted" }, "Click Open or a quick path above to inspect files."),
  );

  const previewCopyLbl = el("span", null, "Copy text");
  const previewCard = preview
    ? el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "card-head" },
          el("div", null, el("h3", null, preview.path), el("div", { className: "muted" }, `${preview.size.toLocaleString(loc)} bytes${preview.truncated ? " (truncated to 128 KiB)" : ""}`)),
          el(
            "div",
            { className: "row-actions" },
            el("button", { type: "button", className: "btn sm", disabled: loading, onClick: () => cb.onDownloadFile(preview.path) }, "Download verified (SHA-256)"),
            !preview.binary
              ? el("button", { type: "button", className: "btn sm", onClick: () => {
                  void copyTextSafe(preview.content).then((ok) => { if (ok) previewCopyLbl.textContent = t("common.copied"); });
                } }, icon("copy", 13), previewCopyLbl)
              : null,
          ),
        ),
        preview.binary
          ? el("p", { className: "muted" }, "Binary file preview is disabled for safety.")
          : el("pre", { className: "log-box", style: "max-height:380px;" }, preview.content || "(Empty file)"),
      )
    : null;

  return el("div", { className: "main-inner" }, renderInlineHelp("files"), listCard, previewCard);
}
