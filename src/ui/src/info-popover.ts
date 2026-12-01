/** Reusable keyboard-accessible contextual `?` help popover + visible field label wrapper.
 *  Supports hover `title`, Tab focus, click/Enter/Space toggle, and Escape closing ONLY the popover
 *  without closing an enclosing <dialog> modal. WCAG 2.2 AA compliant. */

import { el } from "./dom";
import { t } from "./i18n";

let activePop: { btn: HTMLButtonElement; card: HTMLElement } | null = null;
let listenersInstalled = false;
let popCounter = 0;

function closeActivePopover(returnFocus: boolean): void {
  if (!activePop) return;
  const { btn, card } = activePop;
  activePop = null;
  card.hidden = true;
  btn.setAttribute("aria-expanded", "false");
  if (returnFocus && btn.isConnected) {
    btn.focus();
  }
}

function ensureGlobalListeners(): void {
  if (listenersInstalled) return;
  listenersInstalled = true;
  // Capture phase so Escape closes an open popover BEFORE <dialog> cancel/close fires.
  window.addEventListener(
    "keydown",
    (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && activePop) {
        if (!activePop.card.isConnected) {
          activePop = null;
          return;
        }
        ev.preventDefault();
        ev.stopPropagation();
        closeActivePopover(true);
      }
    },
    true,
  );
  document.addEventListener("pointerdown", (ev: PointerEvent) => {
    if (!activePop) return;
    const target = ev.target as Node | null;
    if (target && (activePop.card.contains(target) || activePop.btn.contains(target))) return;
    closeActivePopover(false);
  });
}

export function createInfoPopover(labelText: string, helpTextOrKey: string): HTMLElement {
  ensureGlobalListeners();
  const helpText = t(helpTextOrKey);
  const popId = `sshbay-info-pop-${++popCounter}`;
  const card = el(
    "div",
    {
      id: popId,
      className: "info-pop-card",
      role: "region",
      "aria-label": `${labelText} info`,
      hidden: true,
    },
    helpText,
  );
  const btn = el(
    "button",
    {
      type: "button",
      className: "info-pop-btn",
      title: helpText,
      "aria-label": `Help: ${labelText}`,
      "aria-expanded": "false",
      "aria-controls": popId,
      onClick: (ev: Event) => {
        ev.preventDefault();
        ev.stopPropagation();
        const isOpen = activePop?.btn === btn;
        closeActivePopover(false);
        if (!isOpen) {
          card.hidden = false;
          btn.setAttribute("aria-expanded", "true");
          activePop = { btn, card };
        }
      },
    },
    "?",
  ) as HTMLButtonElement;

  return el("span", { className: "info-pop-wrap" }, btn, card);
}

export function fieldWithHelp(
  labelText: string,
  control: HTMLElement,
  helpKey?: string,
  className = "field",
): HTMLElement {
  const targetEl = (control.matches("input, select, textarea")
    ? control
    : control.querySelector("input, select, textarea") ?? control) as HTMLElement;
  if (!targetEl.id) {
    targetEl.id = `sshbay-fld-${++popCounter}`;
  }
  const helpText = helpKey ? t(helpKey) : null;
  if (helpText && !targetEl.getAttribute("title")) {
    targetEl.setAttribute("title", helpText);
  }
  const labelEl = el("label", { for: targetEl.id, className: "field-lbl-text" }, labelText);
  const head = helpKey
    ? el("div", { className: "field-head" }, labelEl, createInfoPopover(labelText, helpKey))
    : el("div", { className: "field-head" }, labelEl);
  return el("div", { className }, head, control);
}

export function checkboxWithHelp(
  labelText: string,
  checkbox: HTMLInputElement,
  helpKey?: string,
): HTMLElement {
  if (!checkbox.id) {
    checkbox.id = `sshbay-chk-${++popCounter}`;
  }
  const helpText = helpKey ? t(helpKey) : null;
  if (helpText && !checkbox.getAttribute("title")) {
    checkbox.setAttribute("title", helpText);
  }
  return el(
    "div",
    { className: "check-help-row" },
    el("label", { for: checkbox.id, className: "check-item", title: helpText ?? undefined }, checkbox, el("span", null, labelText)),
    helpKey ? createInfoPopover(labelText, helpKey) : null,
  );
}
