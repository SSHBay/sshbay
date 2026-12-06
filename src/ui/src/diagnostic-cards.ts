/** Actionable Diagnostic & Audit Finding Cards and Progressive Named-Slot Rendering (`UX-09`). */

import { el, statusPill } from "./dom";
import { t } from "./i18n";
import type { ContextualSlotRenderer, CoreViewId } from "./ui-extensions";
import type { HelpTopic } from "./views/help-panel";

export const ALLOWED_CORE_VIEWS: ReadonlySet<CoreViewId> = new Set<CoreViewId>([
  "fleet",
  "overview",
  "workloads",
  "updates",
  "network",
  "files",
  "review",
  "activity",
  "terminal",
  "access",
  "pro",
  "settings",
]);

export const ALLOWED_HELP_TOPICS: ReadonlySet<HelpTopic> = new Set<HelpTopic>([
  "network",
  "workloads",
  "terminal",
  "files",
  "access",
  "fleet",
  "settings",
]);

export type FindingSeverity = "err" | "warn" | "info" | "ok";

export type DiagnosticJumpTarget =
  | { kind: "view"; view: CoreViewId; serverId?: string }
  | { kind: "workloads"; serverId?: string; search?: string; subtab?: "all" | "containers"; filter?: "all" | "systemd" | "container" }
  | { kind: "workload-logs"; serverId?: string; workloadId: string }
  | { kind: "network"; serverId?: string; section?: "diagnostics" | "firewall" | "tunnels" }
  | { kind: "updates-dry-run"; serverId?: string; mode: "select-security" | "apt-refresh" | "open" }
  | { kind: "helper-setup"; serverId?: string }
  | { kind: "assets" }
  | { kind: "ssh-test"; serverId?: string }
  | { kind: "help"; topic: HelpTopic };

export interface FindingAction {
  label: string;
  target: DiagnosticJumpTarget;
  primary?: boolean;
  /** Optional context suffix appended via `.sr-only` to disambiguate repeated buttons while preserving WCAG 2.5.3 Label in Name. */
  contextHint?: string;
}

export interface DiagnosticFinding {
  id: string;
  severity: FindingSeverity;
  title: string;
  summary: string;
  why?: string;
  whatToDo?: string;
  code?: string;
  serverId?: string | null;
  badgeLabel?: string;
  evidence?: string;
  actions?: readonly FindingAction[];
}

export interface DiagnosticSlotSpec {
  id: string;
  label: string;
  pendingHint?: string;
}

export interface NamedSlotController {
  readonly element: HTMLElement;
  markPending: (slotId?: string, hint?: string) => void;
  resolveSlot: (slotId: string, content: HTMLElement | null) => void;
  failSlot: (slotId: string, message: string, errorCode?: string, why?: string, whatToDo?: string) => void;
}

export function isValidCoreViewId(value: unknown): value is CoreViewId {
  return typeof value === "string" && ALLOWED_CORE_VIEWS.has(value as CoreViewId);
}

export function isValidHelpTopic(value: unknown): value is HelpTopic {
  return typeof value === "string" && ALLOWED_HELP_TOPICS.has(value as HelpTopic);
}

export function parseSafeCoreViewJump(rawView: unknown, serverId?: string): DiagnosticJumpTarget | null {
  if (!isValidCoreViewId(rawView)) return null;
  return serverId ? { kind: "view", view: rawView, serverId } : { kind: "view", view: rawView };
}

let pendingFocusId: string | null = null;

let focusCancelBound = false;
let applyingPendingFocus = false;

function ensureFocusCancelListener(): void {
  if (focusCancelBound || typeof document === "undefined") return;
  focusCancelBound = true;
  const cancel = () => {
    if (!applyingPendingFocus && pendingFocusId) pendingFocusId = null;
  };
  document.addEventListener("focusin", cancel, true);
  document.addEventListener("input", cancel, true);
}

function applyFocusAndScroll(node: HTMLElement): void {
  const reduced = typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  applyingPendingFocus = true;
  try {
    node.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
    node.focus({ preventScroll: true });
  } finally {
    applyingPendingFocus = false;
  }
}

export function scheduleFocusById(elementId: string): void {
  ensureFocusCancelListener();
  pendingFocusId = elementId;
}

export function clearPendingFocus(): void {
  pendingFocusId = null;
}

export function consumePendingFocus(root: ParentNode = document): boolean {
  if (!pendingFocusId) return false;
  const node = root instanceof Document ? root.getElementById(pendingFocusId) : root.querySelector<HTMLElement>(`#${CSS.escape(pendingFocusId)}`);
  if (!node) return false;
  pendingFocusId = null;
  applyFocusAndScroll(node);
  return true;
}

export function captureFocusedLandmarkId(root: HTMLElement): string | null {
  const active = document.activeElement;
  if (!(active instanceof HTMLElement) || !root.contains(active) || !active.id) return null;
  return active.getAttribute("tabindex") === "-1" ? active.id : null;
}

export function restoreOrConsumeFocus(root: HTMLElement, preservedLandmarkId: string | null): void {
  if (consumePendingFocus(root) || !preservedLandmarkId) return;
  root.querySelector<HTMLElement>(`#${CSS.escape(preservedLandmarkId)}`)?.focus({ preventScroll: true });
}

export function scrollAndFocusById(elementId: string, delayMs = 80): void {
  scheduleFocusById(elementId);
  if (consumePendingFocus(document)) return;
  window.setTimeout(() => {
    consumePendingFocus(document);
  }, delayMs);
}

function severityPill(severity: FindingSeverity, label?: string): HTMLElement {
  if (severity === "err") return statusPill("err", label ?? t("diag.sevErr"));
  if (severity === "warn") return statusPill("warn", label ?? t("diag.sevWarn"));
  if (severity === "ok") return statusPill("ok", label ?? t("diag.sevOk"));
  return statusPill("accent", label ?? t("diag.sevInfo"));
}

export function renderFindingCard(
  finding: DiagnosticFinding,
  onJump?: (target: DiagnosticJumpTarget) => void,
  renderSlot?: ContextualSlotRenderer,
): HTMLElement {
  const hasGuidance = Boolean(finding.why || finding.whatToDo);
  const actions = onJump && finding.actions && finding.actions.length > 0
    ? el(
        "div",
        { className: "row-actions" },
        ...finding.actions.map((act) =>
          el(
            "button",
            {
              type: "button",
              className: act.primary ? "btn sm primary" : "btn sm",
              onClick: () => onJump(act.target),
            },
            act.label,
            act.contextHint ? el("span", { className: "sr-only" }, ` (${act.contextHint})`) : null,
          ),
        ),
      )
    : null;

  const contextSlot = renderSlot
    ? renderSlot({
        surface: "diagnostic-finding",
        serverId: finding.serverId ?? null,
        findingId: finding.id,
        severity: finding.severity,
        title: finding.title,
        summary: finding.summary,
      })
    : null;

  return el(
    "div",
    {
      className: `finding-card finding-${finding.severity}`,
      "data-finding-id": finding.id,
      ...(finding.code ? { "data-finding-code": finding.code } : {}),
    },
    el(
      "div",
      { className: "finding-head" },
      severityPill(finding.severity, finding.badgeLabel),
      el("strong", { className: "finding-title" }, finding.title),
      finding.code ? el("code", { className: "finding-code" }, finding.code) : null,
    ),
    el("p", { className: "finding-summary" }, finding.summary),
    hasGuidance
      ? el(
          "div",
          { className: "finding-guidance" },
          finding.why ? el("div", null, el("strong", null, `${t("err.whyLabel")} `), finding.why) : null,
          finding.whatToDo ? el("div", null, el("strong", null, `${t("err.whatLabel")} `), finding.whatToDo) : null,
        )
      : null,
    finding.evidence ? el("code", { className: "finding-evidence" }, finding.evidence) : null,
    actions,
    contextSlot,
  );
}

export function renderFindingsStack(
  findings: readonly DiagnosticFinding[],
  onJump?: (target: DiagnosticJumpTarget) => void,
  renderSlot?: ContextualSlotRenderer,
): HTMLElement {
  return el(
    "div",
    { className: "finding-stack" },
    ...findings.map((f) => renderFindingCard(f, onJump, renderSlot)),
  );
}

function buildPendingSlotBody(spec: DiagnosticSlotSpec, hintOverride?: string): HTMLElement[] {
  const hint = hintOverride ?? spec.pendingHint ?? t("diag.pendingCheck");
  return [
    el(
      "div",
      { className: "diag-slot-head" },
      el("strong", { className: "diag-slot-title" }, spec.label),
      el("progress", { className: "slot-progress", "aria-label": `${spec.label}: ${hint}` }),
    ),
    el("div", { className: "muted" }, hint),
    el("div", { className: "slot-skeleton-line", "aria-hidden": "true" }),
  ];
}

export function createNamedSlotGroup(specs: readonly DiagnosticSlotSpec[]): NamedSlotController {
  const element = el("div", {
    className: "diag-slot-group",
    "data-slot-group": "1",
    "aria-busy": specs.length > 0 ? "true" : "false",
  });
  const slots = new Map<string, { spec: DiagnosticSlotSpec; node: HTMLElement }>();
  const pending = new Set<string>();

  const syncBusy = () => {
    element.setAttribute("aria-busy", String(pending.size > 0));
  };

  for (const spec of specs) {
    const node = el(
      "div",
      { className: "diag-slot", "data-slot-id": spec.id, "data-slot-state": "pending" },
      ...buildPendingSlotBody(spec),
    );
    slots.set(spec.id, { spec, node });
    pending.add(spec.id);
    element.appendChild(node);
  }

  return {
    element,
    markPending(slotId?: string, hint?: string) {
      const targets = slotId ? [slotId] : Array.from(slots.keys());
      for (const id of targets) {
        const entry = slots.get(id);
        if (!entry) continue;
        entry.node.hidden = false;
        entry.node.dataset.slotState = "pending";
        entry.node.replaceChildren(...buildPendingSlotBody(entry.spec, hint));
        pending.add(id);
      }
      syncBusy();
    },
    resolveSlot(slotId: string, content: HTMLElement | null) {
      const entry = slots.get(slotId);
      if (!entry) return;
      pending.delete(slotId);
      if (content === null) {
        entry.node.dataset.slotState = "empty";
        entry.node.replaceChildren();
        entry.node.hidden = true;
      } else {
        entry.node.hidden = false;
        entry.node.dataset.slotState = "ready";
        entry.node.replaceChildren(content);
      }
      syncBusy();
    },
    failSlot(slotId: string, message: string, errorCode?: string, why?: string, whatToDo?: string) {
      const entry = slots.get(slotId);
      if (!entry) return;
      pending.delete(slotId);
      entry.node.hidden = false;
      entry.node.dataset.slotState = "error";
      const card = renderFindingCard({
        id: `slot-err-${slotId}`,
        severity: "err",
        title: entry.spec.label,
        summary: message,
        code: errorCode,
        why,
        whatToDo,
      });
      card.setAttribute("role", "alert");
      entry.node.replaceChildren(card);
      syncBusy();
    },
  };
}
