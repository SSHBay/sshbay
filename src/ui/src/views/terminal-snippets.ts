import { el, icon } from "../dom";
import { t } from "../i18n";
import type { CommandSnippet } from "../types";

export interface SnippetDraftState {
  title: string;
  category: string;
  command: string;
}

export function renderTerminalSnippets(
  snippets: CommandSnippet[],
  hasSession: boolean,
  draft: SnippetDraftState,
  cb: {
    onSend: (command: string, execute: boolean) => void;
    onSave: (title: string, category: string, command: string) => Promise<void>;
    onDelete: (id: string) => Promise<void>;
    onExport?: () => Promise<void>;
    onImport?: (jsonText: string) => Promise<void>;
  },
): HTMLElement {
  const importFileIn = el("input", {
    type: "file",
    accept: "application/json,.json",
    hidden: true,
    onChange: () => {
      const f = importFileIn.files?.[0];
      importFileIn.value = "";
      if (!f || !cb.onImport) return;
      void f.text().then((txt) => cb.onImport?.(txt));
    },
  }) as HTMLInputElement;
  const titleIn = el("input", {
    className: "input",
    placeholder: "Title (e.g. Tail nginx)",
    "aria-label": "Snippet title",
    value: draft.title,
    maxLength: 80,
    style: "width:170px;",
    onInput: () => { draft.title = titleIn.value; },
  });
  const categorySuggestions = Array.from(
    new Set([
      "Custom",
      "Docker",
      "Logs",
      "Network",
      "Resources",
      "Security",
      "Storage",
      ...snippets.map((s) => s.category.trim()).filter(Boolean),
    ]),
  ).sort((a, b) => a.localeCompare(b));
  const categoryList = el(
    "datalist",
    { id: "snippet-category-options" },
    ...categorySuggestions.map((cat) => el("option", { value: cat })),
  );
  const catIn = el("input", {
    className: "input",
    placeholder: "Category (opt., e.g. Logs)",
    title: "Optional category group (defaults to Custom when left empty)",
    "aria-label": "Snippet category (optional, defaults to Custom)",
    list: "snippet-category-options",
    value: draft.category,
    maxLength: 32,
    style: "width:185px;",
    onInput: () => { draft.category = catIn.value; },
  });
  const cmdIn = el("input", {
    className: "input",
    placeholder: "Command (e.g. tail -n 50 /var/log/nginx/error.log)",
    "aria-label": "Snippet command",
    value: draft.command,
    maxLength: 1024,
    style: "flex:1;min-width:220px;font-family:var(--mono);",
    onInput: () => { draft.command = cmdIn.value; },
  });
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });

  const rows = snippets.map((s) =>
    el(
      "tr",
      null,
      el("td", null, el("strong", null, s.title), el("div", { className: "muted" }, s.category)),
      el("td", null, el("code", { dir: "ltr" }, s.command)),
      el(
        "td",
        null,
        el(
          "div",
          { className: "row-actions" },
          el(
            "button",
            {
              type: "button",
              className: "btn sm",
              disabled: !hasSession,
              title: "Insert into terminal without pressing Enter",
              onClick: () => cb.onSend(s.command, false),
            },
            "Insert",
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn primary sm",
              disabled: !hasSession,
              title: "Insert and run in active terminal",
              onClick: () => cb.onSend(s.command, true),
            },
            "Run",
          ),
          !s.builtin
            ? el(
                "button",
                {
                  type: "button",
                  className: "btn ghost sm",
                  "aria-label": `Delete snippet ${s.title}`,
                  onClick: () => { void cb.onDelete(s.id); },
                },
                icon("trash", 13),
              )
            : null,
        ),
      ),
    ),
  );

  return el(
    "section",
    { className: "card" },
    importFileIn,
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("h2", null, `${t("terminal.snippets")} (${snippets.length})`),
        el(
          "div",
          { className: "muted" },
          hasSession
            ? "Insert lets you inspect a command before pressing Enter; Run executes it immediately."
            : "Open a terminal session above to insert or run snippets.",
        ),
      ),
      el(
        "div",
        { className: "row-actions" },
        cb.onExport
          ? el("button", { type: "button", className: "btn sm", onClick: () => { void cb.onExport?.(); } }, t("snippets.exportJson"))
          : null,
        cb.onImport
          ? el("button", { type: "button", className: "btn sm", onClick: () => importFileIn.click() }, t("snippets.importJson"))
          : null,
      ),
    ),
    el(
      "div",
      { className: "table-wrap" },
      el(
        "table",
        { className: "data-table" },
        el(
          "thead",
          null,
          el("tr", null, el("th", null, "Snippet"), el("th", null, "Command"), el("th", null, "Actions")),
        ),
        el("tbody", null, ...rows),
      ),
    ),
    el(
      "form",
      {
        className: "row-actions",
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          errBox.hidden = true;
          try {
            await cb.onSave(titleIn.value.trim(), catIn.value.trim(), cmdIn.value.trim());
            draft.title = "";
            draft.category = "";
            draft.command = "";
            titleIn.value = "";
            catIn.value = "";
            cmdIn.value = "";
          } catch (err) {
            errBox.textContent = err instanceof Error ? err.message : String(err);
            errBox.hidden = false;
          }
        },
      },
      titleIn,
      catIn,
      categoryList,
      cmdIn,
      el("button", { type: "submit", className: "btn sm" }, icon("plus", 14), "Save snippet"),
    ),
    errBox,
  );
}
