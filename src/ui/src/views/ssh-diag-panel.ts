import { api, copyTextSafe, errMsg } from "../app-actions";
import { el, icon, statusPill } from "../dom";
import type { DirectSshConfig, SshConnectionDiagnostic } from "../types";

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
