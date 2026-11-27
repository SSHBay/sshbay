import { el, statusPill } from "../dom";

export function renderNotesCard(
  serverId: string,
  notes: string | null | undefined,
  onSave: (notes: string) => Promise<void>,
): HTMLElement {
  const initial = notes ?? "";
  const area = el("textarea", {
    className: "input textarea",
    maxLength: 2000,
    placeholder: "Maintenance notes, service ports, runbook links (never store passwords or private keys)...",
    "aria-label": "Server operator notes",
    value: initial,
  });
  const count = el("span", { className: "muted" }, `${initial.length} / 2000`);
  const err = el("div", { className: "banner err", role: "alert", hidden: true });
  const saveBtn = el("button", { type: "submit", className: "btn sm" }, "Save notes");

  area.addEventListener("input", () => {
    count.textContent = `${area.value.length} / 2000`;
  });

  return el(
    "section",
    { className: "card", "data-server-notes": serverId },
    el(
      "div",
      { className: "card-head" },
      el("div", null, el("h2", null, "Operator notes & runbook"), el("div", { className: "muted" }, "Stored locally in SQLite without credentials.")),
      statusPill("muted", "Secret-free"),
    ),
    el(
      "form",
      {
        style: "display:flex;flex-direction:column;gap:10px;",
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          err.hidden = true;
          saveBtn.disabled = true;
          try {
            await onSave(area.value);
          } catch (e) {
            err.textContent = e instanceof Error ? e.message : String(e);
            err.hidden = false;
          } finally {
            saveBtn.disabled = false;
          }
        },
      },
      area,
      el("div", { className: "row-actions", style: "justify-content:space-between;" }, count, saveBtn),
      err,
    ),
  );
}
