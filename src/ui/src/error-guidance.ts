import { api, errMsg } from "./app-actions";
import { el, icon, showManagedModal } from "./dom";
import { t } from "./i18n";
import { RpcError } from "./ipc";
import type { DirectSshConfig } from "./types";
import { renderSshDiagBanner } from "./views/ssh-diag-panel";

export type ErrorActionKind =
  | "open-helper"
  | "guide-helper"
  | "open-access"
  | "test-ssh"
  | "guide-ssh"
  | "guide-tunnel";

export interface ErrorGuidanceAction {
  kind: ErrorActionKind;
  label: string;
}

export interface ErrorGuidance {
  code: string;
  why: string;
  whatToDo: string;
  actions: ErrorGuidanceAction[];
}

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

interface GuidanceRule {
  codes: readonly string[];
  whyKey: string;
  whatKey: string;
  actions: readonly { kind: ErrorActionKind; labelKey: string }[];
}

const RULES: readonly GuidanceRule[] = [
  {
    codes: [
      "actionHelperUnavailable",
      "invalidActionResponse",
      "actionRejected",
      "probeNotAllowlisted",
      "helperSourcesUnavailable",
      "planBlocked",
      "planExpired",
      "manifestMismatch",
    ],
    whyKey: "err.helper.why",
    whatKey: "err.helper.what",
    actions: [
      { kind: "open-helper", labelKey: "err.act.openHelper" },
      { kind: "guide-helper", labelKey: "err.act.helperGuide" },
    ],
  },
  {
    codes: ["guidedAccessDenied", "shellDenied", "viewDenied"],
    whyKey: "err.access.why",
    whatKey: "err.access.what",
    actions: [{ kind: "open-access", labelKey: "err.act.openAccess" }],
  },
  {
    codes: [
      "remoteIdentityChanged",
      "remoteIdentityMismatch",
      "hostTrustRequired",
      "hostIdentityUnavailable",
      "identityChangedReconnectRequired",
      "configurationDrift",
    ],
    whyKey: "err.hostKey.why",
    whatKey: "err.hostKey.what",
    actions: [
      { kind: "test-ssh", labelKey: "err.act.testSsh" },
      { kind: "guide-ssh", labelKey: "err.act.sshGuide" },
    ],
  },
  {
    codes: [
      "nativeAuthenticationRequired",
      "timeout",
      "nativeReadTimeout",
      "nativeResolutionFailed",
      "invalidNativeResolution",
      "nativeReadFailed",
      "nativeClientUnavailable",
      "invalidProxyJump",
      "invalidDirectHost",
      "invalidDirectPort",
    ],
    whyKey: "err.sshAuth.why",
    whatKey: "err.sshAuth.what",
    actions: [{ kind: "test-ssh", labelKey: "err.act.testSsh" }],
  },
  {
    codes: [
      "portBusy",
      "portInUse",
      "invalidTunnelMode",
      "invalidPort",
      "invalidHost",
      "unsafeTunnelTarget",
      "tunnelFailed",
      "tunnelQuota",
      "duplicatePresetPort",
      "rdpLaunchFailed",
      "rdpClientUnavailable",
      "invalidRdpName",
      "invalidRdpField",
      "invalidRdpDisplay",
    ],
    whyKey: "err.tunnel.why",
    whatKey: "err.tunnel.what",
    actions: [{ kind: "guide-tunnel", labelKey: "err.act.tunnelGuide" }],
  },
];

export function extractErrorCode(err: unknown): string | undefined {
  if (err instanceof RpcError && err.code) return err.code;
  if (err && typeof err === "object" && "code" in err && typeof (err as { code?: unknown }).code === "string") {
    return (err as { code: string }).code;
  }
  return undefined;
}

export function resolveGuidanceByCode(code: string | undefined): ErrorGuidance | null {
  if (!code) return null;
  for (const rule of RULES) {
    if (rule.codes.includes(code)) {
      return {
        code,
        why: t(rule.whyKey),
        whatToDo: t(rule.whatKey),
        actions: rule.actions.map((a) => ({ kind: a.kind, label: t(a.labelKey) })),
      };
    }
  }
  return null;
}

export function createNotice(tone: "ok" | "err" | "warn", text: string, err?: unknown): NoticeState {
  const errorCode = tone === "err" ? extractErrorCode(err) : undefined;
  const guidance = errorCode ? resolveGuidanceByCode(errorCode) : null;
  return { tone, text, errorCode, guidance };
}

export function renderNoticeBanner(notice: NoticeState, handlers: NoticeBannerHandlers): HTMLElement {
  const g = notice.guidance;
  const dismissBtn = el(
    "button",
    { type: "button", className: "icon-btn", "aria-label": "Dismiss", onClick: handlers.onDismiss },
    icon("close", 14),
  );

  if (!g) {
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
  );
}

export function openQuickSshTestModal(
  target: { displayName: string; alias: string; direct?: DirectSshConfig | null },
  onOpenAccess?: () => void,
): void {
  const body = el("div", { className: "modal-body" }, el("p", { className: "muted", role: "status" }, t("sshTest.running")));
  let closeModal = () => {};
  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": `SSH & agent test for ${target.displayName}` },
    el(
      "div",
      { className: "modal-head" },
      el("div", { className: "row-actions" }, icon("overview", 16), el("h3", null, `SSH & agent test (${target.displayName})`)),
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

  void api
    .testSshConnection(target.alias, target.direct)
    .then((diag) => body.replaceChildren(renderSshDiagBanner(diag)))
    .catch((err) => body.replaceChildren(el("div", { className: "banner err", role: "alert" }, errMsg(err))));
}

export function runErrorGuidanceAction(
  kind: ErrorActionKind,
  host: {
    navigate: (view: "access" | "fleet") => void;
    openHelp: (topic: "access" | "fleet" | "network") => void;
    currentTarget: () => { displayName: string; alias: string; direct?: DirectSshConfig | null } | null;
  },
): void {
  if (kind === "open-helper") {
    if (!host.currentTarget()) {
      host.navigate("fleet");
      return;
    }
    host.navigate("access");
    window.setTimeout(() => {
      const card = document.getElementById("helper-setup-card");
      card?.scrollIntoView({ behavior: "smooth", block: "start" });
      card?.focus();
    }, 80);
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
