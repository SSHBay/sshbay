import { api, copyTextSafe, errMsg } from "../app-actions";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import type { DirectSshConfig, SshConnectionDiagnostic, SshKexDiagnostic } from "../types";

function renderKexRow(kex: SshKexDiagnostic): HTMLElement {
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
  );
}

export function renderSshDiagBanner(res: SshConnectionDiagnostic): HTMLElement {
  const tone = res.reachable ? "ok" : "warn";
  const agentLabel = res.agentAvailable
    ? `ssh-agent (${res.agentKeyCount} key${res.agentKeyCount === 1 ? "" : "s"})`
    : res.reachable
      ? "ssh-agent: off (key file used)"
      : "ssh-agent unreachable";
  const osLabel = res.distroPretty ?? (res.distroId ? res.distroId.toUpperCase() : "Linux");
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

  return el(
    "div",
    { className: `banner ${tone}`, style: "flex-direction:column;align-items:stretch;gap:8px;" },
    el(
      "div",
      { className: "card-head" },
      el("strong", null, res.reachable ? `Verified OpenSSH handshake (${res.latencyMs ?? "?"} ms)` : "OpenSSH check failed"),
      el(
        "div",
        { className: "row-actions" },
        statusPill(res.knownHostsStatus === "pinned" ? "ok" : "warn", `known_hosts: ${res.knownHostsStatus}`),
        statusPill(res.agentAvailable ? "accent" : "muted", agentLabel),
        res.reachable ? statusPill(res.ubuntuSupported ? "ok" : "muted", osLabel) : null,
      ),
    ),
    el("div", null, res.detail),
    res.kex ? renderKexRow(res.kex) : null,
    res.remediation ? el("pre", { className: "command-box" }, res.remediation) : null,
    copyBtn ? el("div", { className: "row-actions" }, copyBtn) : null,
  );
}

export function createConnectionTester(
  getTarget: () => { alias: string; direct?: DirectSshConfig | null },
  buttonLabel = "Test SSH & agent",
): { button: HTMLButtonElement; resultHost: HTMLElement } {
  const resultHost = el("div", null);
  const button = el("button", { type: "button", className: "btn sm" }, icon("overview", 14), buttonLabel);
  button.addEventListener("click", async () => {
    const spec = getTarget();
    button.disabled = true;
    resultHost.replaceChildren(el("div", { className: "muted", role: "status" }, "Probing OpenSSH resolution and ssh-agent..."));
    try {
      const diag = await api.testSshConnection(spec.alias, spec.direct);
      resultHost.replaceChildren(renderSshDiagBanner(diag));
    } catch (err) {
      resultHost.replaceChildren(el("div", { className: "banner err", role: "alert" }, errMsg(err)));
    } finally {
      button.disabled = false;
    }
  });
  return { button, resultHost };
}
