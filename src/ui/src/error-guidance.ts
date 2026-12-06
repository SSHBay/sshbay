import { api, errMsg } from "./app-actions";
import { scrollAndFocusById, type DiagnosticJumpTarget } from "./diagnostic-cards";
import { el, icon, showManagedModal } from "./dom";
import {
  extractErrorCode,
  resolveGuidanceByCode,
  type ErrorActionKind,
  type ErrorGuidance,
} from "./error-rules";
import { t } from "./i18n";
import type { DirectSshConfig, ServerProfile, SshAuthMode } from "./types";
import type { HelpTopic } from "./views/help-panel";
import { populateSshDiagSlots, renderSshDiagPendingSlots } from "./views/ssh-diag-panel";

export {
  extractErrorCode,
  resolveGuidanceByCode,
  type ErrorActionKind,
  type ErrorGuidance,
  type ErrorGuidanceAction,
} from "./error-rules";

export interface NoticeState {
  tone: "ok" | "err" | "warn";
  text: string;
  errorCode?: string;
  guidance?: ErrorGuidance | null;
}

export interface NoticeBannerHandlers {
  onDismiss: () => void;
  onAction: (kind: ErrorActionKind) => void;
}

export function createNotice(tone: "ok" | "err" | "warn", text: string, err?: unknown): NoticeState {
  const errorCode = tone === "err" ? extractErrorCode(err) : undefined;
  const guidance = errorCode ? resolveGuidanceByCode(errorCode) : null;
  return { tone, text, errorCode, guidance };
}

/** Shows an error inside an open dialog: the message, plus the "What to do" line when a rule matches its code. */
export function showInlineError(box: HTMLElement, err: unknown): void {
  const guidance = resolveGuidanceByCode(extractErrorCode(err));
  const lines = [el("div", null, errMsg(err))];
  if (guidance) lines.push(el("div", { "data-error-guidance": guidance.code }, guidance.whatToDo));
  box.replaceChildren(...lines);
  box.hidden = false;
}

export function renderNoticeBanner(
  notice: NoticeState,
  handlers: NoticeBannerHandlers,
  contextualSlot?: HTMLElement | null,
): HTMLElement {
  const g = notice.guidance;
  const dismissBtn = el(
    "button",
    { type: "button", className: "icon-btn", "aria-label": t("notice.dismiss"), onClick: handlers.onDismiss },
    icon("close", 14),
  );
  const extSlot = (notice.tone === "err" || notice.tone === "warn") && contextualSlot ? contextualSlot : null;

  if (!g) {
    if (extSlot) {
      return el(
        "div",
        {
          className: `banner ${notice.tone} banner-guided`,
          style: "max-width:1160px;margin:0 auto 14px;",
          role: notice.tone === "err" ? "alert" : "status",
          ...(notice.errorCode ? { "data-error-code": notice.errorCode } : {}),
        },
        el(
          "div",
          { className: "banner-guided-head" },
          el("span", null, notice.text),
          dismissBtn,
        ),
        extSlot,
      );
    }
    return el(
      "div",
      {
        className: `banner ${notice.tone}`,
        style: "max-width:1160px;margin:0 auto 14px;",
        role: notice.tone === "err" ? "alert" : "status",
      },
      el("span", null, notice.text),
      dismissBtn,
    );
  }

  return el(
    "div",
    {
      className: `banner ${notice.tone} banner-guided`,
      style: "max-width:1160px;margin:0 auto 14px;",
      role: "alert",
      "data-error-code": g.code,
    },
    el(
      "div",
      { className: "banner-guided-head" },
      el("strong", null, notice.text),
      dismissBtn,
    ),
    el(
      "div",
      { className: "banner-guidance" },
      el("div", null, el("strong", null, `${t("err.whyLabel")} `), g.why),
      el("div", null, el("strong", null, `${t("err.whatLabel")} `), g.whatToDo),
    ),
    el(
      "div",
      { className: "row-actions" },
      ...g.actions.map((act, idx) =>
        el(
          "button",
          {
            type: "button",
            className: idx === 0 ? "btn sm primary" : "btn sm",
            onClick: () => handlers.onAction(act.kind),
          },
          act.label,
        ),
      ),
    ),
    extSlot,
  );
}

export function openQuickSshTestModal(
  target: {
    displayName: string;
    alias: string;
    direct?: DirectSshConfig | null;
    serverProfile?: ServerProfile | null;
    authMode?: SshAuthMode;
    runtimeMode?: "desktop" | "browser";
  },
  onOpenAccess?: () => void,
  onJump?: (next: DiagnosticJumpTarget) => void,
): void {
  const slots = renderSshDiagPendingSlots();
  const body = el("div", { className: "modal-body" }, slots.element);
  let closeModal = () => {};
  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": t("sshTest.modalLabel", { name: target.displayName }) },
    el(
      "div",
      { className: "modal-head" },
      el("div", { className: "row-actions" }, icon("overview", 16), el("h3", null, t("sshTest.modalTitle", { name: target.displayName }))),
      el("button", { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeModal() }, icon("close", 16)),
    ),
    body,
    el(
      "div",
      { className: "modal-foot" },
      onOpenAccess
        ? el("button", { type: "button", className: "btn sm", onClick: () => { closeModal(); onOpenAccess(); } }, t("err.act.openAccess"))
        : null,
      el("button", { type: "button", className: "btn primary sm", onClick: () => closeModal() }, t("common.close")),
    ),
  );
  closeModal = showManagedModal(dialog);

  const handleJump = onJump
    ? (next: DiagnosticJumpTarget) => {
        closeModal();
        onJump(next);
      }
    : undefined;

  const runProbe = (): void => {
    void api
      .testSshConnection(target.alias, target.direct, target.authMode)
      .then((diag) =>
        populateSshDiagSlots(slots, diag, handleJump, {
          alias: target.alias,
          direct: target.direct,
          serverProfile: target.serverProfile ?? null,
          runtimeMode: target.runtimeMode,
          onRetryTest: runProbe,
        }),
      )
      .catch((err) => {
        const code = extractErrorCode(err);
        const g = resolveGuidanceByCode(code);
        slots.failSlot("handshake", errMsg(err), code, g?.why, g?.whatToDo);
        slots.resolveSlot("trust-agent", null);
        slots.resolveSlot("kex", null);
      });
  };
  runProbe();
}

export function runErrorGuidanceAction(
  kind: ErrorActionKind,
  host: {
    navigate: (view: "access" | "fleet" | "workloads" | "network" | "updates" | "settings" | "terminal") => void;
    openHelp: (topic: HelpTopic) => void;
    currentTarget: () => {
      displayName: string;
      alias: string;
      direct?: DirectSshConfig | null;
      serverProfile?: ServerProfile | null;
      authMode?: SshAuthMode;
      runtimeMode?: "desktop" | "browser";
    } | null;
  },
): void {
  if (kind === "open-helper") {
    if (!host.currentTarget()) {
      host.navigate("fleet");
      return;
    }
    host.navigate("access");
    scrollAndFocusById("helper-setup-card");
    return;
  }
  if (kind === "guide-helper") {
    host.openHelp("access");
    return;
  }
  if (kind === "open-access") {
    host.navigate(host.currentTarget() ? "access" : "fleet");
    return;
  }
  if (kind === "open-workloads") {
    host.navigate(host.currentTarget() ? "workloads" : "fleet");
    return;
  }
  if (kind === "open-network") {
    host.navigate(host.currentTarget() ? "network" : "fleet");
    return;
  }
  if (kind === "open-updates") {
    host.navigate(host.currentTarget() ? "updates" : "fleet");
    return;
  }
  if (kind === "open-fleet" || kind === "open-assets") {
    host.navigate("fleet");
    return;
  }
  if (kind === "open-settings") {
    host.navigate("settings");
    return;
  }
  if (kind === "open-terminal") {
    host.navigate(host.currentTarget() ? "terminal" : "fleet");
    return;
  }
  if (kind === "guide-ssh") {
    host.openHelp("fleet");
    return;
  }
  if (kind === "guide-tunnel") {
    host.openHelp("network");
    return;
  }
  const target = host.currentTarget();
  if (target) {
    openQuickSshTestModal(target, () => host.navigate("access"));
  } else {
    host.navigate("fleet");
  }
}
