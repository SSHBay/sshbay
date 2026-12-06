import { copyTextSafe } from "../app-actions";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import { detectLocalOnlyTransferCommand, detectSecretPattern } from "../template-quoting";
import type { CommandSnippet } from "../types";

export interface SnippetDraftState {
  editingId?: string | null;
  title: string;
  category: string;
  command: string;
  search?: string;
  categoryFilter?: string;
}

export function renderTerminalSnippets(
  snippets: CommandSnippet[],
  hasSession: boolean,
  draft: SnippetDraftState,
  cb: {
    onSend: (command: string, execute: boolean) => void;
    onSave: (title: string, category: string, command: string) => Promise<void>;
    onUpdate?: (id: string, title: string, category: string, command: string) => Promise<void>;
    onDelete: (id: string) => Promise<void>;
    onExport?: () => Promise<void>;
    onImport?: (jsonText: string) => Promise<void>;
    activeServerAlias?: string | null;
    activeTargets?: string[];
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

  const tbody = el("tbody", null);
  const chipsBar = el("div", { className: "row-actions", style: "flex-wrap:wrap;" });
  const secretWarn = el("div", { className: "banner warn", role: "status", hidden: true }, t("snippets.secretWarn"));
  const wrongShellFormWarn = el("div", { className: "banner warn", role: "status", hidden: true }, t("snippets.wrongShellHint"));
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });

  const updateFormWarnings = () => {
    secretWarn.hidden = !detectSecretPattern(draft.command);
    wrongShellFormWarn.hidden = !detectLocalOnlyTransferCommand(draft.command, cb.activeServerAlias);
  };

  const titleIn = el("input", {
    className: "input",
    placeholder: "Title (e.g. Tail nginx)",
    "aria-label": "Snippet title",
    value: draft.title,
    maxLength: 80,
    style: "width:170px;",
    onInput: () => { draft.title = titleIn.value; },
  }) as HTMLInputElement;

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
  }) as HTMLInputElement;
  const cmdIn = el("input", {
    className: "input",
    placeholder: "Command (e.g. tail -n 50 /var/log/nginx/error.log)",
    "aria-label": "Snippet command",
    value: draft.command,
    maxLength: 1024,
    style: "flex:1;min-width:220px;font-family:var(--mono);",
    onInput: () => { draft.command = cmdIn.value; updateFormWarnings(); },
  }) as HTMLInputElement;

  const submitBtn = el("button", { type: "submit", className: "btn sm" }) as HTMLButtonElement;
  const cancelEditBtn = el(
    "button",
    {
      type: "button",
      className: "btn ghost sm",
      hidden: !draft.editingId,
      onClick: () => {
        draft.editingId = null;
        draft.title = "";
        draft.category = "";
        draft.command = "";
        titleIn.value = "";
        catIn.value = "";
        cmdIn.value = "";
        syncEditControls();
        updateFormWarnings();
      },
    },
    t("snippets.cancelEdit"),
  ) as HTMLButtonElement;

  const syncEditControls = () => {
    const editing = Boolean(draft.editingId);
    submitBtn.replaceChildren(icon("plus", 14), editing ? t("snippets.updateBtn") : "Save snippet");
    cancelEditBtn.hidden = !editing;
  };
  syncEditControls();
  updateFormWarnings();

  const searchIn = el("input", {
    type: "search",
    className: "input input-search",
    placeholder: t("snippets.searchPlaceholder"),
    "aria-label": t("snippets.searchPlaceholder"),
    value: draft.search ?? "",
    onInput: () => {
      draft.search = searchIn.value;
      renderRows();
    },
  }) as HTMLInputElement;

  const uniqueCats = Array.from(new Set(snippets.map((s) => s.category.trim()).filter(Boolean))).sort((a, b) => a.localeCompare(b));

  const renderChips = () => {
    const active = draft.categoryFilter ?? "";
    const allCats: [string, string][] = [["", t("snippets.allCategories")], ...uniqueCats.map((c): [string, string] => [c, c])];
    chipsBar.replaceChildren(
      ...allCats.map(([val, label]) =>
        el(
          "button",
          {
            type: "button",
            className: "tab-btn",
            "aria-pressed": active === val ? "true" : "false",
            onClick: () => {
              draft.categoryFilter = val;
              renderChips();
              renderRows();
            },
          },
          label,
        ),
      ),
    );
  };

  const renderRows = () => {
    const q = (draft.search ?? "").trim().toLowerCase();
    const catFilter = (draft.categoryFilter ?? "").trim().toLowerCase();
    const filtered = snippets.filter((s) => {
      if (catFilter && s.category.trim().toLowerCase() !== catFilter) return false;
      if (!q) return true;
      return (
        s.title.toLowerCase().includes(q) ||
        s.category.toLowerCase().includes(q) ||
        s.command.toLowerCase().includes(q)
      );
    });
    const guardTargets = cb.activeTargets ?? (cb.activeServerAlias ? [cb.activeServerAlias] : []);
    tbody.replaceChildren(
      ...filtered.map((s) => {
        const localOnly = detectLocalOnlyTransferCommand(s.command, guardTargets);
        const copyLocalLbl = el("span", null, t("snippets.copyLocal"));
        const copyLocalBtn = localOnly
          ? el(
              "button",
              {
                type: "button",
                className: "btn sm",
                onClick: async () => {
                  if (await copyTextSafe(s.command)) {
                    copyLocalLbl.textContent = t("common.copied");
                    window.setTimeout(() => { copyLocalLbl.textContent = t("snippets.copyLocal"); }, 1400);
                  }
                },
              },
              icon("copy", 13),
              copyLocalLbl,
            )
          : null;
        return el(
          "tr",
          null,
          el(
            "td",
            null,
            el("strong", null, s.title),
            el("div", { className: "muted" }, s.category),
            localOnly ? statusPill("warn", t("snippets.wrongShellBadge")) : null,
          ),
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
                  disabled: !hasSession || localOnly,
                  "aria-label": `${t("snippets.insert")} ${s.title}`,
                  title: localOnly ? t("snippets.wrongShellHint") : "Insert into terminal without pressing Enter",
                  onClick: () => { if (!localOnly) cb.onSend(s.command, false); },
                },
                t("snippets.insert"),
              ),
              el(
                "button",
                {
                  type: "button",
                  className: "btn primary sm",
                  disabled: !hasSession || localOnly,
                  "aria-label": `${t("snippets.run")} ${s.title}`,
                  title: localOnly ? t("snippets.wrongShellHint") : "Insert and run in active terminal",
                  onClick: () => { if (!localOnly) cb.onSend(s.command, true); },
                },
                t("snippets.run"),
              ),
              copyLocalBtn,
              !s.builtin && cb.onUpdate
                ? el(
                    "button",
                    {
                      type: "button",
                      className: "btn ghost sm",
                      "aria-label": `${t("snippets.edit")} ${s.title}`,
                      onClick: () => {
                        draft.editingId = s.id;
                        draft.title = s.title;
                        draft.category = s.category;
                        draft.command = s.command;
                        titleIn.value = s.title;
                        catIn.value = s.category;
                        cmdIn.value = s.command;
                        syncEditControls();
                        updateFormWarnings();
                        titleIn.focus();
                      },
                    },
                    t("snippets.edit"),
                  )
                : null,
              !s.builtin
                ? el(
                    "button",
                    {
                      type: "button",
                      className: "btn ghost sm",
                      "aria-label": t("snippets.deleteAria", { title: s.title }),
                      onClick: () => { void cb.onDelete(s.id); },
                    },
                    icon("trash", 13),
                  )
                : null,
            ),
          ),
        );
      }),
    );
  };

  renderChips();
  renderRows();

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
    el("div", { className: "card-head" }, searchIn, chipsBar),
    el(
      "div",
      { className: "table-wrap" },
      el(
        "table",
        { className: "data-table" },
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { scope: "col" }, t("snippets.colSnippet")),
            el("th", { scope: "col" }, t("snippets.colCommand")),
            el("th", { scope: "col" }, t("snippets.colActions")),
          ),
        ),
        tbody,
      ),
    ),
    el(
      "form",
      {
        className: "row-actions",
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          errBox.hidden = true;
          const editingId = draft.editingId ?? null;
          const title = titleIn.value.trim();
          const category = catIn.value.trim();
          const command = cmdIn.value.trim();
          // Clear draft before awaiting so synchronous snippet reload re-renders a clean Add form.
          draft.editingId = null;
          draft.title = "";
          draft.category = "";
          draft.command = "";
          try {
            if (editingId && cb.onUpdate) {
              await cb.onUpdate(editingId, title, category, command);
            } else {
              await cb.onSave(title, category, command);
            }
            titleIn.value = "";
            catIn.value = "";
            cmdIn.value = "";
            syncEditControls();
            updateFormWarnings();
          } catch (err) {
            draft.editingId = editingId;
            draft.title = title;
            draft.category = category;
            draft.command = command;
            syncEditControls();
            errBox.textContent = err instanceof Error ? err.message : String(err);
            errBox.hidden = false;
          }
        },
      },
      titleIn,
      catIn,
      categoryList,
      cmdIn,
      submitBtn,
      cancelEditBtn,
    ),
    secretWarn,
    wrongShellFormWarn,
    errBox,
  );
}
