/** Fuzzy-search Command Palette (Ctrl+K) matching Raycast / Linear / PandaCode desktop UX. */

import { el, icon } from "./dom";

export interface PaletteItem {
  id: string;
  label: string;
  hint?: string;
  run: () => void;
}

export function openCommandPalette(items: PaletteItem[]): void {
  const existing = document.querySelector("dialog.palette-modal");
  if (existing) existing.remove();

  let query = "";
  let selectedIdx = 0;

  const listId = "sshbay-palette-listbox";
  const input = el("input", {
    type: "search",
    className: "input",
    placeholder: "Jump to a server, view, or action...",
    title: "Jump to a server, view, or action...",
    "aria-label": "Command palette search",
    role: "combobox",
    "aria-expanded": "true",
    "aria-controls": listId,
    "aria-autocomplete": "list",
    style: "width:100%;",
  });
  const list = el("div", {
    id: listId,
    role: "listbox",
    "aria-label": "Command palette suggestions",
    style: "display:flex;flex-direction:column;gap:4px;max-height:340px;overflow-y:auto;",
  });

  const filtered = () => {
    const q = query.trim().toLowerCase();
    return q ? items.filter((i) => i.label.toLowerCase().includes(q) || (i.hint ?? "").toLowerCase().includes(q)) : items;
  };

  const renderList = () => {
    const matches = filtered();
    selectedIdx = Math.min(selectedIdx, Math.max(0, matches.length - 1));
    const activeId = matches[selectedIdx] ? `palette-opt-${selectedIdx}` : "";
    if (activeId) input.setAttribute("aria-activedescendant", activeId);
    else input.removeAttribute("aria-activedescendant");
    list.replaceChildren(
      ...(matches.length > 0
        ? matches.map((item, idx) =>
            el(
              "button",
              {
                id: `palette-opt-${idx}`,
                type: "button",
                role: "option",
                className: "nav-btn",
                "aria-selected": idx === selectedIdx ? "true" : "false",
                "aria-current": idx === selectedIdx ? "page" : undefined,
                onClick: () => {
                  dialog.close();
                  item.run();
                },
              },
              el("strong", { style: "font-size:13px;" }, item.label),
              el("span", { className: "spacer" }),
              item.hint ? el("span", { className: "muted" }, item.hint) : null,
            ),
          )
        : [el("div", { className: "muted", style: "padding:16px;text-align:center;" }, "No matching commands.")]),
    );
  };

  input.addEventListener("input", () => {
    query = input.value;
    selectedIdx = 0;
    renderList();
  });
  input.addEventListener("keydown", (ev: KeyboardEvent) => {
    const matches = filtered();
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      selectedIdx = (selectedIdx + 1) % Math.max(1, matches.length);
      renderList();
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      selectedIdx = (selectedIdx - 1 + Math.max(1, matches.length)) % Math.max(1, matches.length);
      renderList();
    } else if (ev.key === "Enter" && matches[selectedIdx]) {
      ev.preventDefault();
      const target = matches[selectedIdx]!;
      dialog.close();
      target.run();
    }
  });

  const dialog = el(
    "dialog",
    { className: "modal palette-modal", "aria-label": "Command palette" },
    el(
      "div",
      { className: "modal-head" },
      el("div", { className: "row-actions" }, icon("search", 15), el("strong", null, "Command palette")),
      el("button", { type: "button", className: "icon-btn", "aria-label": "Close", onClick: () => dialog.close() }, icon("close", 15)),
    ),
    el("div", { className: "modal-body" }, input, list),
  );

  dialog.addEventListener("close", () => dialog.remove());
  renderList();
  document.body.appendChild(dialog);
  dialog.showModal();
  input.focus();
}
