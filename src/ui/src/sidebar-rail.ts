/**
 * Collapsible & pinnable sidebar rail controller + WCAG 1.4.13 tooltip + narrow overlay drawer (`WP-06`).
 * Implements `modern-web-guidance` `navigation-drawer` (sidebar-to-drawer ARIA/inert toggling) and
 * `interest-triggered-tooltips` (hoverable, Escape-dismissible, persistent, zero duplicate aria-describedby).
 */

import { el } from "./dom";
import { t } from "./i18n";
import type { SidebarMode } from "./types";

const NARROW_MEDIA = "(max-width: 899px)";
const FOCUSABLE_SEL =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export interface SidebarRailController {
  isNarrow: () => boolean;
  isDrawerOpen: () => boolean;
  isRailVisual: () => boolean;
  setMode: (mode: SidebarMode) => void;
  toggle: () => void;
  closeDrawer: (restoreFocus?: boolean) => void;
  syncDom: () => void;
  dispose: () => void;
}

export function createSidebarRailController(opts: {
  sidebar: HTMLElement;
  workspace: HTMLElement;
  inertTargets?: HTMLElement[];
  initialMode: SidebarMode;
  onModePersist: (mode: SidebarMode) => void;
  onStateChange: () => void;
  onLayoutChanged: () => void;
}): SidebarRailController {
  let mode: SidebarMode = opts.initialMode;
  let drawerOpen = false;
  let lastOpener: HTMLElement | null = null;
  let hideTimer: number | null = null;
  let activeTooltipTrigger: HTMLElement | null = null;
  const inertElements = opts.inertTargets && opts.inertTargets.length > 0 ? opts.inertTargets : [opts.workspace];

  const mq = window.matchMedia(NARROW_MEDIA);
  const backdrop = el("div", {
    className: "sidebar-backdrop",
    hidden: true,
    onClick: () => closeDrawer(true),
  });
  const tooltip = el("div", {
    id: "sshbay-rail-tooltip",
    className: "rail-tooltip",
    "aria-hidden": "true",
    hidden: true,
  });

  document.body.append(backdrop, tooltip);

  const isNarrow = () => mq.matches;
  const isRailVisual = () => (isNarrow() ? !drawerOpen : mode === "collapsed");

  function clearHideTimer(): void {
    if (hideTimer !== null) {
      window.clearTimeout(hideTimer);
      hideTimer = null;
    }
  }

  function hideTooltip(): void {
    clearHideTimer();
    tooltip.hidden = true;
    tooltip.textContent = "";
    activeTooltipTrigger = null;
  }

  function showTooltipFor(trigger: HTMLElement): void {
    if (!isRailVisual()) return;
    const text = trigger.getAttribute("data-rail-tip")?.trim();
    if (!text) return;
    clearHideTimer();
    activeTooltipTrigger = trigger;
    tooltip.textContent = text;
    tooltip.hidden = false;
    const rect = trigger.getBoundingClientRect();
    const isRtl = getComputedStyle(document.documentElement).direction === "rtl";
    const top = Math.max(8, Math.min(window.innerHeight - 36, Math.round(rect.top + rect.height / 2 - 14)));
    tooltip.style.top = `${top}px`;
    if (isRtl) {
      tooltip.style.left = "auto";
      tooltip.style.right = `${Math.round(window.innerWidth - rect.left + 8)}px`;
    } else {
      tooltip.style.right = "auto";
      tooltip.style.left = `${Math.round(rect.right + 8)}px`;
    }
  }

  function scheduleHideTooltip(): void {
    clearHideTimer();
    hideTimer = window.setTimeout(() => {
      hideTooltip();
    }, 120);
  }

  function applyDomAttributes(): void {
    const narrow = isNarrow();
    if (!narrow && drawerOpen) drawerOpen = false;
    const effective = narrow ? (drawerOpen ? "drawer" : "rail") : mode === "collapsed" ? "rail" : "pinned";
    document.documentElement.setAttribute("data-sidebar-mode", mode);
    document.documentElement.setAttribute("data-sidebar-effective", effective);
    document.documentElement.setAttribute("data-sidebar-drawer", drawerOpen ? "open" : "closed");
    backdrop.hidden = !drawerOpen;
    for (const target of inertElements) {
      (target as HTMLElement & { inert: boolean }).inert = drawerOpen;
    }
    if (drawerOpen) {
      opts.sidebar.setAttribute("role", "dialog");
      opts.sidebar.setAttribute("aria-modal", "true");
      opts.sidebar.setAttribute("aria-label", t("sidebar.navDialogLabel"));
    } else {
      opts.sidebar.removeAttribute("role");
      opts.sidebar.removeAttribute("aria-modal");
      opts.sidebar.removeAttribute("aria-label");
    }
    if (!isRailVisual() || (activeTooltipTrigger && !activeTooltipTrigger.isConnected)) hideTooltip();
  }

  function restoreDrawerFocus(): void {
    const target =
      (lastOpener && lastOpener.isConnected ? lastOpener : null) ??
      opts.sidebar.querySelector<HTMLElement>('[data-sidebar-toggle="1"]');
    target?.focus({ preventScroll: true });
    lastOpener = null;
  }

  function trapDrawerTab(ev: KeyboardEvent): void {
    const focusables = Array.from(opts.sidebar.querySelectorAll<HTMLElement>(FOCUSABLE_SEL)).filter(
      (node) => node.offsetParent !== null || node === document.activeElement,
    );
    if (focusables.length === 0) return;
    const first = focusables[0]!;
    const last = focusables[focusables.length - 1]!;
    const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (ev.shiftKey) {
      if (!active || !opts.sidebar.contains(active) || active === first) {
        ev.preventDefault();
        last.focus({ preventScroll: true });
      }
    } else if (!active || !opts.sidebar.contains(active) || active === last) {
      ev.preventDefault();
      first.focus({ preventScroll: true });
    }
  }

  function openDrawer(): void {
    lastOpener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    drawerOpen = true;
    applyDomAttributes();
    opts.onStateChange();
    const closeBtn = opts.sidebar.querySelector<HTMLElement>('[data-sidebar-toggle="1"]');
    closeBtn?.focus({ preventScroll: true });
  }

  function closeDrawer(restoreFocus = false): void {
    if (!drawerOpen) return;
    drawerOpen = false;
    applyDomAttributes();
    opts.onStateChange();
    if (restoreFocus) restoreDrawerFocus();
    else lastOpener = null;
  }

  function setMode(next: SidebarMode): void {
    mode = next;
    if (!isNarrow()) drawerOpen = false;
    applyDomAttributes();
    opts.onStateChange();
    opts.onLayoutChanged();
  }

  function toggle(): void {
    if (isNarrow()) {
      if (drawerOpen) closeDrawer(true);
      else openDrawer();
      return;
    }
    const next: SidebarMode = mode === "pinned" ? "collapsed" : "pinned";
    mode = next;
    applyDomAttributes();
    opts.onModePersist(next);
    opts.onStateChange();
    opts.onLayoutChanged();
  }

  const onSidebarOver = (ev: MouseEvent): void => {
    const btn = (ev.target as HTMLElement | null)?.closest<HTMLElement>("[data-rail-tip]");
    if (btn && opts.sidebar.contains(btn)) showTooltipFor(btn);
  };

  const onSidebarOut = (ev: MouseEvent): void => {
    const rel = ev.relatedTarget as Node | null;
    if (rel && (tooltip.contains(rel) || (activeTooltipTrigger && activeTooltipTrigger.contains(rel)))) return;
    scheduleHideTooltip();
  };

  const onSidebarFocusIn = (ev: FocusEvent): void => {
    const btn = (ev.target as HTMLElement | null)?.closest<HTMLElement>("[data-rail-tip]");
    let focusVisible = true;
    try {
      focusVisible = Boolean(btn?.matches(":focus-visible"));
    } catch { /* fallback if :focus-visible is unsupported */ }
    if (btn && focusVisible && opts.sidebar.contains(btn)) showTooltipFor(btn);
    else hideTooltip();
  };

  const onSidebarFocusOut = (ev: FocusEvent): void => {
    const rel = ev.relatedTarget as Node | null;
    if (rel && opts.sidebar.contains(rel)) return;
    hideTooltip();
  };

  const onSidebarClick = (): void => hideTooltip();
  const onTooltipEnter = (): void => clearHideTimer();
  const onTooltipLeave = (): void => scheduleHideTooltip();

  const onDocKeydown = (ev: KeyboardEvent): void => {
    if (document.querySelector("dialog[open]") !== null) return;
    if (ev.key === "Tab" && drawerOpen) {
      trapDrawerTab(ev);
      return;
    }
    if (ev.key !== "Escape") return;
    if (!tooltip.hidden) {
      hideTooltip();
      return;
    }
    if (drawerOpen) {
      ev.preventDefault();
      closeDrawer(true);
    }
  };

  const onMqChange = (): void => {
    const wasDrawerOpen = drawerOpen;
    if (!mq.matches && drawerOpen) drawerOpen = false;
    applyDomAttributes();
    opts.onStateChange();
    opts.onLayoutChanged();
    if (wasDrawerOpen && !drawerOpen) restoreDrawerFocus();
  };

  opts.sidebar.addEventListener("mouseover", onSidebarOver);
  opts.sidebar.addEventListener("mouseout", onSidebarOut);
  opts.sidebar.addEventListener("focusin", onSidebarFocusIn);
  opts.sidebar.addEventListener("focusout", onSidebarFocusOut);
  opts.sidebar.addEventListener("click", onSidebarClick);
  tooltip.addEventListener("mouseenter", onTooltipEnter);
  tooltip.addEventListener("mouseleave", onTooltipLeave);
  document.addEventListener("keydown", onDocKeydown, true);
  mq.addEventListener("change", onMqChange);

  applyDomAttributes();

  return {
    isNarrow,
    isDrawerOpen: () => drawerOpen,
    isRailVisual,
    setMode,
    toggle,
    closeDrawer,
    syncDom: applyDomAttributes,
    dispose: () => {
      drawerOpen = false;
      hideTooltip();
      applyDomAttributes();
      opts.sidebar.removeEventListener("mouseover", onSidebarOver);
      opts.sidebar.removeEventListener("mouseout", onSidebarOut);
      opts.sidebar.removeEventListener("focusin", onSidebarFocusIn);
      opts.sidebar.removeEventListener("focusout", onSidebarFocusOut);
      opts.sidebar.removeEventListener("click", onSidebarClick);
      tooltip.removeEventListener("mouseenter", onTooltipEnter);
      tooltip.removeEventListener("mouseleave", onTooltipLeave);
      document.removeEventListener("keydown", onDocKeydown, true);
      mq.removeEventListener("change", onMqChange);
      backdrop.remove();
      tooltip.remove();
    },
  };
}
