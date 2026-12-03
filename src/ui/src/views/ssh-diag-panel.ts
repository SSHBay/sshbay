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
import type { DirectSshConfig, SshConnectionDiagnostic, SshKexDiagnostic } from "../types";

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

export function populateSshDiagSlots(
  slots: NamedSlotController,
  res: SshConnectionDiagnostic,
  onJump?: (target: DiagnosticJumpTarget) => void,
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
  const copyLabel = el("span", null, "Copy command");
  const copyBtn = res.remediation
    ? el(
        "button",
        {
          type: "button",
          className: "btn sm",
          onClick: () => { void copyTextSafe(res.remediation!).then((ok) => { if (ok) copyLabel.textContent = "Copied"; }); },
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
        el("strong", null, res.reachable ? `Verified OpenSSH handshake (${res.latencyMs ?? "?"} ms)` : "OpenSSH check failed"),
        res.reachable ? statusPill(res.ubuntuSupported ? "ok" : "muted", osLabel) : null,
      ),
      el("div", null, res.detail),
      res.remediation ? el("pre", { className: "command-box" }, res.remediation) : null,
      copyBtn ? el("div", { className: "row-actions" }, copyBtn) : null,
    ),
  );

  const trustGuidance =
    res.knownHostsStatus !== "pinned"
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

  slots.resolveSlot(
    "trust-agent",
    el(
      "div",
      { className: "finding-card finding-info" },
      el(
        "div",
        { className: "row-actions" },
        statusPill(res.knownHostsStatus === "pinned" ? "ok" : "warn", `known_hosts: ${res.knownHostsStatus}`),
        statusPill(res.agentAvailable ? "accent" : "muted", agentLabel),
      ),
      trustGuidance,
      onJump && (!res.reachable || res.knownHostsStatus !== "pinned")
        ? el(
            "div",
            { className: "row-actions" },
            el("button", { type: "button", className: "btn sm", onClick: () => onJump({ kind: "help", topic: "fleet" }) }, t("err.act.sshGuide")),
          )
        : null,
    ),
  );

  slots.resolveSlot("kex", res.kex ? renderKexRow(res.kex, onJump) : null);
}

export function renderSshDiagBanner(
  res: SshConnectionDiagnostic,
  onJump?: (target: DiagnosticJumpTarget) => void,
): HTMLElement {
  const slots = renderSshDiagPendingSlots();
  populateSshDiagSlots(slots, res, onJump);
  return slots.element;
}

export function createConnectionTester(
  getTarget: () => { alias: string; direct?: DirectSshConfig | null },
  buttonLabel = "Test SSH & agent",
  onJump?: (target: DiagnosticJumpTarget) => void,
): { button: HTMLButtonElement; resultHost: HTMLElement } {
  const resultHost = el("div", null);
  const button = el("button", { type: "button", className: "btn sm" }, icon("overview", 14), buttonLabel);
  button.addEventListener("click", async () => {
    const spec = getTarget();
    button.disabled = true;
    const slots = renderSshDiagPendingSlots();
    resultHost.replaceChildren(slots.element);
    try {
      const diag = await api.testSshConnection(spec.alias, spec.direct);
      populateSshDiagSlots(slots, diag, onJump);
    } catch (err) {
      const code = extractErrorCode(err);
      const g = resolveGuidanceByCode(code);
      slots.failSlot("handshake", errMsg(err), code, g?.why, g?.whatToDo);
      slots.resolveSlot("trust-agent", null);
      slots.resolveSlot("kex", null);
    } finally {
      button.disabled = false;
    }
  });
  return { button, resultHost };
}
