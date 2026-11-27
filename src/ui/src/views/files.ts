import { copyTextSafe } from "../app-actions";
import { el, formatTimestamp, icon } from "../dom";
import type { RemoteDirListing, RemoteFilePreview } from "../types";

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
    dir?.parent ? el("button", { type: "button", className: "btn sm", onClick: () => cb.onNavigateDir(dir.parent!) }, "Up") : null,
    pathIn,
    el("button", { type: "submit", className: "btn primary sm", disabled: loading }, loading ? "Loading..." : "Open"),
    ...quickPaths.map((p) => el("button", { type: "button", className: "btn ghost sm", onClick: () => cb.onNavigateDir(p) }, p)),
  );

  const listCard = el(
    "section",
    { className: "card" },
    el("div", { className: "card-head" }, el("h2", null, "Read-only remote file browser"), el("span", { className: "muted" }, "Up to 256 entries · 128 KiB text preview cap")),
    navBar,
    dir
      ? el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Name"), el("th", null, "Permissions"), el("th", null, "Size"), el("th", null, "Modified"), el("th", null, ""))),
            el(
              "tbody",
              null,
              ...dir.entries.map((entry) =>
                el(
                  "tr",
                  null,
                  el(
                    "td",
                    null,
                    el(
                      "button",
                      {
                        type: "button",
                        className: "btn ghost sm",
                        onClick: () => (entry.kind === "dir" ? cb.onNavigateDir(entry.path) : cb.onPreviewFile(entry.path)),
                      },
                      icon(entry.kind === "dir" ? "folder" : "file", 14),
                      el("code", null, entry.name + (entry.kind === "dir" ? "/" : "")),
                    ),
                  ),
                  el("td", { className: "muted" }, el("code", null, entry.mode)),
                  el("td", { className: "muted" }, entry.kind === "dir" ? "—" : `${entry.size.toLocaleString("en-GB")} B`),
                  el("td", { className: "muted" }, formatTimestamp(entry.modifiedAt)),
                  el(
                    "td",
                    null,
                    entry.kind === "file"
                      ? el("button", { type: "button", className: "btn sm", disabled: loading, "aria-label": `Download ${entry.name}`, onClick: () => cb.onDownloadFile(entry.path) }, "Download")
                      : null,
                  ),
                ),
              ),
            ),
          ),
        )
      : el("p", { className: "muted" }, "Click Open or a quick path above to inspect files."),
  );

  const previewCard = preview
    ? el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "card-head" },
          el("div", null, el("h3", null, preview.path), el("div", { className: "muted" }, `${preview.size.toLocaleString("en-GB")} bytes${preview.truncated ? " (truncated to 128 KiB)" : ""}`)),
          el(
            "div",
            { className: "row-actions" },
            el("button", { type: "button", className: "btn sm", disabled: loading, onClick: () => cb.onDownloadFile(preview.path) }, "Download verified (SHA-256)"),
            !preview.binary
              ? el("button", { type: "button", className: "btn sm", onClick: (ev: Event) => {
                  const btn = ev.currentTarget as HTMLButtonElement;
                  void copyTextSafe(preview.content).then((ok) => { if (ok) btn.textContent = "Copied"; });
                } }, icon("copy", 13), "Copy text")
              : null,
          ),
        ),
        preview.binary
          ? el("p", { className: "muted" }, "Binary file preview is disabled for safety.")
          : el("pre", { className: "log-box", style: "max-height:380px;" }, preview.content || "(Empty file)"),
      )
    : null;

  return el("div", { className: "main-inner" }, listCard, previewCard);
}
