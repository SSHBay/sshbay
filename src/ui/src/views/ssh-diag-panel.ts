import { api, copyTextSafe, errMsg } from "../app-actions";
import {
  createNamedSlotGroup,
  type DiagnosticJumpTarget,
  type DiagnosticSlotSpec,
  type NamedSlotController,
} from "../diagnostic-cards";
import { el, icon, statusPill } from "../dom";
import { extractErrorCode, resolveGuidanceByCode } from "../error-rules";
import { t } from "../i18n";
import type { DirectSshConfig, ServerProfile, SshAuthMode, SshConnectionDiagnostic, SshKexDiagnostic } from "../types";
import { openHostKeyVerificationModal } from "./host-key-modal";

const SSH_DIAG_SLOTS = (): DiagnosticSlotSpec[] => [
  { id: "handshake", label: t("diag.slotHandshake"), pendingHint: t("sshTest.running") },
  { id: "trust-agent", label: t("diag.slotTrustAgent"), pendingHint: t("diag.pendingCheck") },
  { id: "kex", label: t("diag.slotKex"), pendingHint: t("diag.pendingCheck") },
];

function renderKexRow(kex: SshKexDiagnostic, onJump?: (target: DiagnosticJumpTarget) => void): HTMLElement {
  const pillTone = kex.status === "pqHybrid" ? "ok" : kex.status === "classical" ? "warn" : "muted";
  const pillLabel =
    kex.status === "pqHybrid"
      ? t("kex.statusPq")
      : kex.status === "classical"
        ? t("kex.statusClassical")
        : t("kex.statusUnknown");

  let guidance: string;
  if (kex.status === "pqHybrid") {
    guidance = t("kex.pqDetail");
  } else if (kex.cause === "clientUnsupported") {
    guidance = t("kex.causeClient");
  } else if (kex.cause === "serverUnsupported") {
    guidance = t("kex.causeServerOld");
  } else if (kex.cause === "serverConfigOverride") {
    guidance = t("kex.causeServerOverride");
  } else {
    guidance = t("kex.causeUnknown");
  }

  const versions = [
    kex.clientVersion ? `Client: ${kex.clientVersion}` : null,
    kex.serverSshVersion ? `Server: ${kex.serverSshVersion}` : null,
  ]
    .filter(Boolean)
    .join(" · ");

  const jumpBtn =
    onJump && kex.status === "classical"
      ? kex.cause === "clientUnsupported"
        ? el(
            "button",
            {
              type: "button",
              className: "btn sm",
              onClick: () => onJump({ kind: "view", view: "settings" }),
            },
            t("err.act.openSettings"),
          )
        : kex.cause === "serverConfigOverride"
          ? el(
              "button",
              {
                type: "button",
                className: "btn sm",
                onClick: () => onJump({ kind: "helper-setup" }),
              },
              t("err.act.openHelper"),
            )
          : null
      : null;

  return el(
    "div",
    { className: "kex-box" },
    el(
      "div",
      { className: "row-actions", style: "flex-wrap:wrap;" },
      el("strong", null, `${t("kex.label")}:`),
      statusPill(pillTone, pillLabel),
      kex.algorithm ? el("code", null, kex.algorithm) : null,
    ),
    el("div", { className: "muted" }, guidance),
    versions ? el("div", { className: "muted", style: "font-size:11.5px;" }, versions) : null,
    jumpBtn ? el("div", { className: "row-actions" }, jumpBtn) : null,
  );
}

export function renderSshDiagPendingSlots(): NamedSlotController {
  return createNamedSlotGroup(SSH_DIAG_SLOTS());
}

export interface SshDiagActionContext {
  alias?: string | null;
  direct?: DirectSshConfig | null;
  serverProfile?: ServerProfile | null;
  runtimeMode?: "desktop" | "browser";
  onRetryTest?: () => void;
}

export function populateSshDiagSlots(
  slots: NamedSlotController,
  res: SshConnectionDiagnostic,
  onJump?: (target: DiagnosticJumpTarget) => void,
  actionCtx?: SshDiagActionContext,
): void {
  const tone = res.reachable ? "ok" : "warn";
  const agentLabel = res.agentAvailable
    ? `ssh-agent (${res.agentKeyCount} key${res.agentKeyCount === 1 ? "" : "s"})`
    : res.reachable
      ? "ssh-agent: off (key file used)"
      : "ssh-agent unreachable";
  const osLabel =
    res.distroPretty ??
    (res.distroId
      ? res.distroId.toUpperCase()
      : res.detectedOsFamily && res.detectedOsFamily !== "unknown"
        ? res.detectedOsFamily
        : t("common.unknown"));
  const cmdText = res.remediationCommand?.trim() || null;
  const copyLabel = el("span", null, t("diag.copyCmd"));
  const copyBtn = cmdText
    ? el(
        "button",
        {
          type: "button",
          className: "btn sm",
          onClick: () => { void copyTextSafe(cmdText).then((ok) => { if (ok) copyLabel.textContent = t("diag.copied"); }); },
        },
        icon("copy", 13),
        copyLabel,
      )
    : null;

  slots.resolveSlot(
    "handshake",
    el(
      "div",
      { className: `banner ${tone}`, style: "flex-direction:column;align-items:stretch;gap:8px;" },
      el(
        "div",
        { className: "card-head" },
        el("strong", null, res.reachable ? t("diag.handshakeOk", { ms: String(res.latencyMs ?? "?") }) : t("diag.handshakeFail")),
        res.reachable ? statusPill(res.ubuntuSupported ? "ok" : "muted", osLabel) : null,
      ),
      el("div", null, res.detail),
      res.remediation ? el("div", { className: "muted" }, res.remediation) : null,
      cmdText ? el("pre", { className: "command-box" }, cmdText) : null,
      copyBtn ? el("div", { className: "row-actions" }, copyBtn) : null,
    ),
  );

  const codeGuidance = res.errorCode ? resolveGuidanceByCode(res.errorCode) : null;
  const trustGuidance =
    codeGuidance
      ? el(
          "div",
          { className: "finding-guidance" },
          el("div", null, el("strong", null, `${t("err.whyLabel")} `), codeGuidance.why),
          el("div", null, el("strong", null, `${t("err.whatLabel")} `), codeGuidance.whatToDo),
        )
      : res.knownHostsStatus !== "pinned"
        ? el(
            "div",
            { className: "finding-guidance" },
            el("div", null, el("strong", null, `${t("err.whyLabel")} `), t("err.hostKey.why")),
            el("div", null, el("strong", null, `${t("err.whatLabel")} `), t("err.hostKey.what")),
          )
        : !res.reachable
          ? el(
              "div",
              { className: "finding-guidance" },
              el("div", null, el("strong", null, `${t("err.whyLabel")} `), t("err.sshAuth.why")),
              el("div", null, el("strong", null, `${t("err.whatLabel")} `), t("err.sshAuth.what")),
            )
          : null;

  const isMissingKey = res.knownHostsStatus === "missing" || res.errorCode === "hostKeyMissing";
  const isMismatchKey = res.knownHostsStatus === "mismatch" || res.errorCode === "hostKeyMismatch";
  const allowDesktopTrustBtn =
    actionCtx?.runtimeMode === "desktop" && (isMissingKey || isMismatchKey);
  const trustActionBtn = allowDesktopTrustBtn
    ? el(
        "button",
        {
          type: "button",
          className: isMismatchKey ? "btn danger sm" : "btn primary sm",
          onClick: () =>
            openHostKeyVerificationModal({
              displayName: actionCtx.serverProfile?.displayName,
              serverProfile: actionCtx.serverProfile ?? null,
              alias: actionCtx.alias ?? null,
              direct: actionCtx.direct ?? null,
              onResolved: () => actionCtx.onRetryTest?.(),
            }),
        },
        icon("key", 13),
        isMismatchKey ? t("hk.rotateBtn") : t("hk.verifyBtn"),
      )
    : null;

  slots.resolveSlot(
    "trust-agent",
    el(
      "div",
      { className: "finding-card finding-info" },
      el(
        "div",
        { className: "row-actions" },
        statusPill(
          res.knownHostsStatus === "pinned" ? "ok" : res.knownHostsStatus === "revoked" ? "err" : "warn",
          `known_hosts: ${res.knownHostsStatus}`,
        ),
        statusPill(res.agentAvailable ? "accent" : "muted", agentLabel),
      ),
      trustGuidance,
      trustActionBtn || (onJump && (!res.reachable || res.knownHostsStatus !== "pinned"))
        ? el(
            "div",
            { className: "row-actions", style: "flex-wrap:wrap;" },
            trustActionBtn,
            onJump && (!res.reachable || res.knownHostsStatus !== "pinned")
              ? el("button", { type: "button", className: "btn sm", onClick: () => onJump({ kind: "help", topic: "fleet" }) }, t("err.act.sshGuide"))
              : null,
          )
        : null,
    ),
  );

  slots.resolveSlot("kex", res.kex ? renderKexRow(res.kex, onJump) : null);
}

export function renderSshDiagBanner(
  res: SshConnectionDiagnostic,
  onJump?: (target: DiagnosticJumpTarget) => void,
  actionCtx?: SshDiagActionContext,
): HTMLElement {
  const slots = renderSshDiagPendingSlots();
  populateSshDiagSlots(slots, res, onJump, actionCtx);
  return slots.element;
}

export function createConnectionTester(
  getTarget: () => {
    alias: string;
    direct?: DirectSshConfig | null;
    authMode?: SshAuthMode;
    serverProfile?: ServerProfile | null;
    runtimeMode?: "desktop" | "browser";
  },
  buttonLabel = "Test SSH & agent",
  onJump?: (target: DiagnosticJumpTarget) => void,
): { button: HTMLButtonElement; resultHost: HTMLElement } {
  const resultHost = el("div", null);
  const button = el("button", { type: "button", className: "btn sm" }, icon("overview", 14), buttonLabel);
  const runTest = async (): Promise<void> => {
    const spec = getTarget();
    button.disabled = true;
    const slots = renderSshDiagPendingSlots();
    resultHost.replaceChildren(slots.element);
    try {
      const diag = await api.testSshConnection(spec.alias, spec.direct, spec.authMode);
      populateSshDiagSlots(slots, diag, onJump, {
        alias: spec.alias,
        direct: spec.direct,
        serverProfile: spec.serverProfile ?? null,
        runtimeMode: spec.runtimeMode,
        onRetryTest: () => { void runTest(); },
      });
    } catch (err) {
      const code = extractErrorCode(err);
      const g = resolveGuidanceByCode(code);
      slots.failSlot("handshake", errMsg(err), code, g?.why, g?.whatToDo);
      slots.resolveSlot("trust-agent", null);
      slots.resolveSlot("kex", null);
    } finally {
      button.disabled = false;
    }
  };
  button.addEventListener("click", () => { void runTest(); });
  return { button, resultHost };
}
