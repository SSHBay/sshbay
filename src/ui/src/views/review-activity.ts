import { el, formatTimestamp, showManagedModal, statusPill } from "../dom";
import { resolveGuidanceByCode } from "../error-rules";
import { extractBlockerCode } from "../error-rules-apt";
import { t } from "../i18n";
import type { ChangeOperation, ChangePlan } from "../types";

export interface ReviewBlockerActions {
  onRefreshUpdates?: () => void;
  onOpenTerminal?: () => void;
}

export function renderReviewView(
  plan: ChangePlan | null,
  busy: boolean,
  onDiscard: (plan: ChangePlan) => void,
  onApprove: (plan: ChangePlan) => void,
  isProd = false,
  blockerActions?: ReviewBlockerActions,
): HTMLElement {
  if (!plan) {
    return el(
      "div",
      { className: "main-inner" },
      el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "empty-state", role: busy ? "status" : undefined },
          el("strong", null, busy ? "Building change preview..." : "No change preview pending"),
          el(
            "p",
            null,
            busy
              ? "Inspecting live host state and computing a manifest digest via the remote production helper."
              : "Start a guided restart under Workloads or select packages under Updates to inspect a typed change manifest here.",
          ),
        ),
      ),
    );
  }

  const expired = Date.parse(plan.expiresAt) <= Date.now();
  const title =
    plan.kind === "aptRefresh"
      ? "Refresh package lists"
      : plan.kind === "serviceRestart"
        ? `Restart ${plan.targets[0] ?? "service"}`
        : plan.kind === "configureSshdPqKex"
          ? t("kex.planTitle")
          : `Update ${plan.targets.length} package${plan.targets.length === 1 ? "" : "s"}`;

  const pkgTable =
    plan.packages.length > 0
      ? el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el(
              "thead",
              null,
              el("tr", null, el("th", null, "Package"), el("th", null, "Effect"), el("th", null, "Installed"), el("th", null, "Candidate")),
            ),
            el(
              "tbody",
              null,
              ...plan.packages.map((p) =>
                el(
                  "tr",
                  null,
                  el("td", null, el("code", null, p.name)),
                  el("td", null, statusPill(p.effect === "upgrade" ? "accent" : "ok", p.effect)),
                  el("td", null, el("code", null, p.installedVersion ?? "new")),
                  el("td", null, el("code", null, p.candidateVersion ?? "-")),
                ),
              ),
            ),
          ),
        )
      : null;

  const blockerCode = plan.blockers.length > 0 ? extractBlockerCode(plan.blockers) : undefined;
  const blockerGuidance = blockerCode ? resolveGuidanceByCode(blockerCode) : null;
  const isAptPlan = plan.kind === "packageUpdate" || plan.kind === "aptRefresh";
  const detailLines = plan.blockers.slice(1).filter((line) => line.trim().length > 0);
  const blockerActionButtons: HTMLElement[] = [];
  if (isAptPlan && blockerActions) {
    const orderedKinds = blockerGuidance?.actions.length
      ? blockerGuidance.actions.map((a) => a.kind)
      : (["open-updates", "open-terminal"] as const);
    orderedKinds.forEach((kind, idx) => {
      if (kind === "open-updates" && blockerActions.onRefreshUpdates) {
        blockerActionButtons.push(
          el(
            "button",
            {
              type: "button",
              className: idx === 0 ? "btn sm primary" : "btn sm",
              disabled: busy,
              onClick: blockerActions.onRefreshUpdates,
            },
            t("review.refreshUpdates"),
          ),
        );
      } else if (kind === "open-terminal" && blockerActions.onOpenTerminal) {
        blockerActionButtons.push(
          el(
            "button",
            {
              type: "button",
              className: idx === 0 ? "btn sm primary" : "btn sm",
              disabled: busy,
              onClick: blockerActions.onOpenTerminal,
            },
            t("review.openTerminal"),
          ),
        );
      }
    });
  }
  const blockersBox =
    plan.blockers.length > 0
      ? el(
          "div",
          {
            className: "banner err banner-guided",
            role: "alert",
            ...(blockerCode ? { "data-blocker-code": blockerCode } : {}),
          },
          el("div", null, el("strong", null, "Blocked: "), plan.blockers[0] ?? ""),
          ...detailLines.map((line) => el("div", { className: "muted" }, line)),
          blockerGuidance
            ? el(
                "div",
                { className: "banner-guidance" },
                el("div", null, el("strong", null, `${t("err.whyLabel")} `), blockerGuidance.why),
                el("div", null, el("strong", null, `${t("err.whatLabel")} `), blockerGuidance.whatToDo),
              )
            : null,
          blockerActionButtons.length > 0 ? el("div", { className: "row-actions" }, ...blockerActionButtons) : null,
        )
      : null;

  return el(
    "div",
    { className: "main-inner" },
    isProd ? el("div", { className: "banner warn", role: "note" }, el("strong", null, t("review.prodBanner"))) : null,
    el(
      "section",
      { className: isProd ? "card env-prod" : "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", null, el("h2", null, title), el("div", { className: "muted" }, `${plan.displayName} (${plan.alias}) · ${plan.account}@${plan.endpoint}`)),
        el(
          "div",
          { className: "row-actions" },
          isProd ? statusPill("warn", t("topbar.prodBadge")) : null,
          statusPill(expired ? "err" : plan.executable ? "ok" : "warn", expired ? "Preview expired" : plan.executable ? `Valid until ${formatTimestamp(plan.expiresAt)}` : "Blocked"),
        ),
      ),
      blockersBox,
      el("p", { className: "muted" }, plan.executionDescription),
      el(
        "dl",
        { className: "kv-list" },
        kv("Adapter", plan.adapterVersion),
        kv("Host key", plan.hostKey),
        kv("Manifest SHA-256", plan.manifestHash),
        kv("Recovery", plan.recovery),
      ),
      pkgTable,
      el(
        "div",
        { className: "two-col" },
        bulletCard("Impact", plan.impact),
        bulletCard("Preconditions & verification", [...plan.preconditions, ...plan.verification]),
      ),
      el(
        "div",
        { className: "row-actions", style: "justify-content:flex-end;" },
        el("button", { type: "button", className: "btn", disabled: busy, onClick: () => onDiscard(plan) }, t("review.cancel")),
        el(
          "button",
          {
            type: "button",
            className: "btn primary",
            disabled: busy || expired || !plan.executable,
            onClick: () => openConfirmDialog(plan, title, isProd, () => onApprove(plan)),
          },
          busy ? "Submitting..." : isProd ? t("review.approveProd") : "Confirm change",
        ),
      ),
    ),
  );
}

function openConfirmDialog(plan: ChangePlan, title: string, isProd: boolean, onConfirm: () => void): void {
  let closeDialog = () => {};
  const dialog = el(
    "dialog",
    { className: "modal", "aria-label": "Confirm guided change" },
    el(
      "div",
      { className: "modal-head" },
      el("h3", null, isProd ? t("review.approveProd") : "Confirm change"),
      el("button", { type: "button", className: "btn ghost sm", onClick: () => closeDialog() }, t("common.close")),
    ),
    el(
      "div",
      { className: "modal-body" },
      isProd ? el("div", { className: "banner warn" }, t("review.prodBanner")) : null,
      el("p", null, "Approve ", el("strong", null, title), " on ", el("strong", null, `${plan.displayName} (${plan.alias})`), "?"),
      el("p", { className: "muted" }, "Once accepted by the root helper, execution continues independently on the remote host and is verified against the exact manifest digest."),
      el("div", { className: "command-box" }, `Manifest: ${plan.manifestHash}\nHost key: ${plan.hostKey}`),
    ),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn", onClick: () => closeDialog() }, t("common.cancel")),
      el(
        "button",
        {
          type: "button",
          className: "btn primary",
          onClick: () => {
            closeDialog();
            onConfirm();
          },
        },
        `Approve for ${plan.displayName}`,
      ),
    ),
  );
  closeDialog = showManagedModal(dialog);
}

export function renderActivityView(operations: ChangeOperation[]): HTMLElement {
  if (operations.length === 0) {
    return el(
      "div",
      { className: "main-inner" },
      el(
        "section",
        { className: "card" },
        el("div", { className: "empty-state" }, el("strong", null, "No operations yet"), el("p", null, "Approved and cancelled guided changes appear here with full status history.")),
      ),
    );
  }

  const rows = operations.map((op) => {
    const tone =
      op.status === "succeeded"
        ? "ok"
        : op.status === "failed"
          ? "err"
          : op.status === "outcomeUnknown"
            ? "warn"
            : op.status === "cancelled"
              ? "muted"
              : "accent";
    const label =
      op.kind === "rdpSession" && op.status === "running"
        ? "Active"
        : (op.kind === "rdpSession" || op.kind === "fileTransfer") && op.status === "succeeded"
          ? t("transfer.statusCompleted")
          : op.status === "succeeded"
            ? "Verified"
            : op.status === "outcomeUnknown"
              ? "Outcome unknown"
              : op.status.charAt(0).toUpperCase() + op.status.slice(1);
    const title =
      op.kind === "rdpSession"
        ? `RDP session: ${op.targets[0] ?? "remote host"}`
        : op.kind === "fileTransfer"
          ? t("transfer.activityTitle", { target: op.targets[0] ?? "remote file" })
          : op.kind === "aptRefresh"
            ? "Refresh package lists"
            : op.kind === "serviceRestart"
              ? `Restart ${op.targets[0] ?? "service"}`
              : op.kind === "configureSshdPqKex"
                ? t("kex.planTitle")
                : `Update ${op.targets.length} package${op.targets.length === 1 ? "" : "s"}`;
    const latest = op.events[op.events.length - 1];
    return el(
      "div",
      { className: "card", style: "padding:14px 16px;" },
      el(
        "div",
        { className: "card-head" },
        el("div", null, el("strong", null, title), el("span", { className: "muted", style: "margin-left:8px;" }, formatTimestamp(op.updatedAt))),
        statusPill(tone, label),
      ),
      latest ? el("p", { className: "muted" }, latest.detail) : null,
      el("div", { className: "muted" }, "Operation ", el("code", null, op.id)),
    );
  });

  return el("div", { className: "main-inner" }, ...rows);
}

function kv(label: string, value: string): HTMLElement {
  return el("div", { className: "kv-row" }, el("dt", null, label), el("dd", null, el("code", null, value)));
}

function bulletCard(title: string, items: string[]): HTMLElement {
  return el(
    "div",
    { className: "card", style: "background:var(--surface-subtle);padding:12px 14px;" },
    el("h3", null, title),
    items.length > 0
      ? el("ul", { style: "margin:4px 0 0 18px;padding:0;font-size:12.5px;color:var(--ink-secondary);" }, ...items.map((x) => el("li", null, x)))
      : el("p", { className: "muted" }, "None listed."),
  );
}
