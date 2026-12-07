/** Accessible modal dialog for starting a 60-second CLI pairing or issuing a temporary CLI script token. */

import { errMsg } from "../app-actions";
import {
  automationApi,
  CLI_SCOPE_OPTIONS,
  type AutomationScope,
  type StartedPairing,
} from "../automation-types";
import { el, icon, showManagedModal } from "../dom";
import { t } from "../i18n";

export interface AutomationModalResult {
  pairing: StartedPairing | null;
  scriptToken: { slug: string; token: string } | null;
}

export function openAutomationClientModal(
  mode: "pair" | "script",
  onDone: (res: AutomationModalResult) => Promise<void>,
): void {
  const slugInput = el("input", {
    className: "input",
    type: "text",
    required: true,
    value: mode === "pair" ? "default" : "ci-script",
    maxLength: 48,
    "aria-label": t("auto.slugLabel"),
  }) as HTMLInputElement;
  const labelInput = el("input", {
    className: "input",
    type: "text",
    required: true,
    value: mode === "pair" ? "Local Workstation CLI" : "Temporary Script Token",
    maxLength: 64,
    "aria-label": t("auto.labelField"),
  }) as HTMLInputElement;
  const tagsInput = el("input", {
    className: "input",
    type: "text",
    placeholder: "staging, dev",
    "aria-label": t("auto.tagsLabel"),
  }) as HTMLInputElement;
  const ttlInput = el("input", {
    className: "input",
    type: "number",
    min: "5",
    max: "43200",
    value: "60",
    "aria-label": t("auto.ttlLabel"),
  }) as HTMLInputElement;

  const selected = new Set<AutomationScope>(["read:inventory", "read:status", "read:checks", "read:operations"]);
  const scopeFieldset = el(
    "fieldset",
    { style: "border:1px solid var(--border);border-radius:8px;padding:10px;margin:0;" },
    el("legend", { style: "font-size:12px;font-weight:600;padding:0 6px;" }, t("auto.scopesLabel")),
    el(
      "div",
      { style: "display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px;" },
      ...CLI_SCOPE_OPTIONS.map((scope) => {
        const box = el("input", {
          type: "checkbox",
          checked: selected.has(scope),
          onChange: () => {
            if (box.checked) selected.add(scope);
            else selected.delete(scope);
          },
        }) as HTMLInputElement;
        const suffix = scope.startsWith("pro:") ? t("auto.proScopeSuffix") : "";
        return el(
          "label",
          { style: "display:flex;align-items:center;gap:6px;font-family:var(--mono);font-size:12px;" },
          box,
          `${scope}${suffix}`,
        );
      }),
    ),
  );

  const errBanner = el("div", { className: "banner err", role: "alert", hidden: true });
  const submitBtn = el(
    "button",
    { type: "submit", className: "btn primary sm" },
    mode === "pair" ? t("auto.pairCliBtn") : t("auto.scriptTokenBtn"),
  ) as HTMLButtonElement;

  const modalTitle = mode === "pair" ? t("auto.modalPairTitle") : t("auto.modalScriptTitle");
  let closeDlg = () => {};

  const form = el(
    "form",
    { style: "display:flex;flex-direction:column;" },
    el(
      "div",
      { className: "modal-body" },
      el("label", { className: "field" }, el("span", null, t("auto.slugLabel")), slugInput),
      el("label", { className: "field" }, el("span", null, t("auto.labelField")), labelInput),
      scopeFieldset,
      el("label", { className: "field" }, el("span", null, t("auto.tagsLabel")), tagsInput),
      mode === "script"
        ? el("label", { className: "field" }, el("span", null, t("auto.ttlLabel")), ttlInput)
        : null,
      errBanner,
    ),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn ghost sm", onClick: () => closeDlg() }, t("common.cancel")),
      submitBtn,
    ),
  );

  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": modalTitle },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, modalTitle),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeDlg() }, icon("close", 15)),
    ),
    form,
  );
  closeDlg = showManagedModal(dialog, { fallbackFocus: ["#settings-automation [data-auto-focus=\"enable-switch\"]", "#settings-automation button"] });
  slugInput.focus();

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    errBanner.hidden = true;
    const scopes = Array.from(selected);
    const allowedTags = tagsInput.value.split(",").map((s) => s.trim()).filter(Boolean);
    if (mode === "script") {
      const ttl = Number.parseInt(ttlInput.value, 10);
      if (!Number.isFinite(ttl) || ttl < 5 || ttl > 43200) {
        errBanner.textContent = t("auto.ttlError");
        errBanner.hidden = false;
        return;
      }
    }
    submitBtn.disabled = true;
    try {
      if (mode === "pair") {
        const pairing = await automationApi.startPairing({
          kind: "cli",
          slug: slugInput.value.trim(),
          label: labelInput.value.trim(),
          scopes,
          allowedTags,
        });
        closeDlg();
        await onDone({ pairing, scriptToken: null });
      } else {
        const ttl = Number.parseInt(ttlInput.value, 10);
        const issued = await automationApi.issueScriptToken({
          slug: slugInput.value.trim(),
          label: labelInput.value.trim(),
          scopes,
          allowedTags,
          ttlMinutes: ttl,
        });
        closeDlg();
        await onDone({ pairing: null, scriptToken: { slug: issued.client.slug, token: issued.token } });
      }
    } catch (err) {
      errBanner.textContent = errMsg(err);
      errBanner.hidden = false;
    } finally {
      submitBtn.disabled = false;
    }
  });
}
