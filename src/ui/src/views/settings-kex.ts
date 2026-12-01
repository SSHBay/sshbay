/** Settings card for OpenSSH client binary selection and Post-Quantum Hybrid KEX posture. */

import { el, statusPill } from "../dom";
import { t } from "../i18n";
import { checkboxWithHelp } from "../info-popover";
import type { ClientKexCapabilities } from "../types";

export function renderOpenSshKexSettingsGroup(
  clientKex: ClientKexCapabilities | null,
  preferProgramFiles: boolean,
  onTogglePreferProgramFiles: (enabled: boolean) => Promise<void>,
): HTMLElement {
  const activeSource =
    clientKex?.activeSource === "programFiles"
      ? t("kex.sourceProgramFiles")
      : t("kex.sourceSystem32");

  const pqPill = clientKex
    ? statusPill(
        clientKex.supportsPqHybrid ? "ok" : "warn",
        clientKex.supportsPqHybrid ? t("kex.pqReady") : t("kex.statusClassical"),
      )
    : statusPill("muted", t("kex.statusUnknown"));

  const pqList =
    clientKex && clientKex.pqAlgorithms.length > 0
      ? clientKex.pqAlgorithms.join(", ")
      : "No PQ-hybrid KEX advertised by active OpenSSH client (requires Win32-OpenSSH 9.8+ / 10.x).";

  const chk = el("input", {
    type: "checkbox",
    checked: preferProgramFiles,
    onChange: () => {
      void onTogglePreferProgramFiles(chk.checked);
    },
  }) as HTMLInputElement;

  const verifyDetail = clientKex?.verificationDetail
    ? el("small", { className: "muted" }, clientKex.verificationDetail)
    : null;

  return el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, t("kex.settingsTitle")),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, t("kex.activeClient")),
        el(
          "small",
          null,
          clientKex
            ? `${clientKex.clientVersion ?? "OpenSSH"} · ${clientKex.clientPath}`
            : "Checking local Windows OpenSSH client...",
        ),
        el("small", null, pqList),
      ),
      el(
        "div",
        { className: "settings-ctrl", style: "flex-wrap:wrap;" },
        statusPill(clientKex?.activeSource === "programFiles" ? "accent" : "muted", activeSource),
        pqPill,
      ),
    ),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        checkboxWithHelp(t("kex.preferProgramFiles"), chk, "help.kexPreferProgramFiles"),
        verifyDetail,
      ),
      clientKex
        ? statusPill(
            clientKex.programFilesVerified ? "ok" : "muted",
            clientKex.programFilesVerified ? "Microsoft-signed" : "System32 fallback",
          )
        : null,
    ),
  );
}
