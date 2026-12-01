import { copyTextSafe } from "../app-actions";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import { checkboxWithHelp } from "../info-popover";
import type { ProductionHelperInstallResult, ProductionHelperStatus, ServerProfile } from "../types";

export interface HelperWizardData {
  profile: ServerProfile;
  connected: boolean;
  helper: ProductionHelperStatus | null;
  helperLoading: boolean;
  helperBusy: boolean;
  helperSelected: string[];
  helperAllowSshdPqKex?: boolean;
  helperResult: ProductionHelperInstallResult | null;
}

export interface HelperWizardCallbacks {
  onHelperToggle: (unit: string) => void;
  onHelperSelectAll: (units: string[]) => void;
  onHelperToggleSshdPqKex?: (allow: boolean) => void;
  onHelperRefresh: () => void;
  onHelperInstall: () => void;
}

function buildDynamicSetupCommand(baseCmd: string, selectedUnits: string[], allowSshdPqKex = false): string {
  const unitsArg = selectedUnits.join(",");
  let out = baseCmd;
  if (selectedUnits.length === 0) {
    const psStripped = out.replace(/\s+-AllowedServices\s+'[^']*'/, "");
    if (psStripped !== out) out = psStripped;
    else out = out.replace(/\s+--allowed-services\s+'[^']*'/, "");
  } else {
    const psReplaced = out.replace(/-AllowedServices\s+'[^']*'/, `-AllowedServices '${unitsArg}'`);
    if (psReplaced !== out) out = psReplaced;
    else out = out.replace(/--allowed-services\s+'[^']*'/, `--allowed-services '${unitsArg}'`);
  }
  out = out.replace(/\s+-AllowSshdPqKex\b/g, "");
  if (allowSshdPqKex && out.includes("Install-UbuntuProductionActions.ps1")) {
    out = `${out} -AllowSshdPqKex`;
  }
  return out;
}

export function renderHelperWizardCard(data: HelperWizardData, cb: HelperWizardCallbacks): HTMLElement {
  const { profile, connected, helper: h } = data;
  const allUnits = h ? Array.from(new Set([...h.allowedServices, ...h.candidateServices])).sort() : [];

  let body: HTMLElement;
  if (!connected) {
    body = el("p", { className: "muted" }, "Connect this server to run OS compatibility checks and configure the root-owned action helper.");
  } else if (data.helperLoading && !h) {
    body = el("p", { className: "muted", role: "status" }, "Checking OS release & remote helper status...");
  } else if (!h) {
    body = el("button", { type: "button", className: "btn sm", onClick: cb.onHelperRefresh }, "Check helper status");
  } else {
    const osBanner = h.ubuntuSupported
      ? el("div", { className: "banner ok" }, el("span", null, `Detected ${h.distroPretty ?? "Ubuntu"}: guided systemd & APT helper is supported.`))
      : el(
          "div",
          { className: "banner warn" },
          el(
            "span",
            null,
            h.distroPretty
              ? `Detected ${h.distroPretty}. Read-only metrics, files, tunnels, and ConPTY terminal work cleanly; the guided root action helper targets Ubuntu LTS (Debian/RHEL/Alpine adapters are planned).`
              : "Could not verify Ubuntu OS release. Guided root helper targets Ubuntu LTS; read-only views and terminal still work.",
          ),
        );

    const steps = el(
      "div",
      { className: "row-actions" },
      statusPill(profile.access.guidedActions ? "ok" : "muted", profile.access.guidedActions ? "Guided actions enabled" : "Guided actions off"),
      h.installed ? statusPill("ok", `${h.allowedServices.length} allowlisted unit(s)`) : null,
      !h.ubuntuSupported ? statusPill("warn", h.distroPretty ?? "OS check") : null,
    );

    const allowPqKex = Boolean(data.helperAllowSshdPqKex);
    const liveCmd = h.setupCommand ? buildDynamicSetupCommand(h.setupCommand, data.helperSelected, allowPqKex) : "";
    const setupBox = !h.installed && liveCmd
      ? renderCommandSnippet(
          "Manual / interactive-sudo setup command (updates with selected services below):",
          liveCmd,
        )
      : null;

    const pqOptInChk = el("input", {
      type: "checkbox",
      checked: allowPqKex,
      onChange: () => cb.onHelperToggleSshdPqKex?.(pqOptInChk.checked),
    }) as HTMLInputElement;

    body = el(
      "div",
      { style: "display:flex;flex-direction:column;gap:12px;" },
      steps,
      osBanner,
      h.installed
        ? el(
            "dl",
            { className: "kv-list" },
            kv("APT refresh / updates", `${h.aptRefresh ? "Enabled" : "Disabled"} / ${h.packageUpdate ? `Enabled (max ${h.maxPackagesPerOperation} pkgs)` : "Disabled"}`),
            kv("sshd PQ-KEX drop-in", h.sshdPqKexDropIn ? t("kex.helperPolicyOn") : t("kex.helperPolicyOff")),
            kv("Root policy SHA-256", h.policyHash ?? "Unknown"),
          )
        : setupBox,
      el(
        "div",
        { className: "card-head" },
        el("strong", null, `Allowlisted systemd services (${data.helperSelected.length} selected)`),
        allUnits.length > 0
          ? el(
              "div",
              { className: "row-actions" },
              el("button", { type: "button", className: "btn sm", onClick: () => cb.onHelperSelectAll(allUnits) }, "Select all"),
              el("button", { type: "button", className: "btn ghost sm", disabled: data.helperSelected.length === 0, onClick: () => cb.onHelperSelectAll([]) }, "Clear"),
            )
          : null,
      ),
      allUnits.length > 0
        ? el(
            "div",
            { className: "service-grid" },
            ...allUnits.map((u) =>
              el(
                "label",
                { className: "check-item" },
                el("input", { type: "checkbox", checked: data.helperSelected.includes(u), onChange: () => cb.onHelperToggle(u) }),
                el("code", null, u),
              ),
            ),
          )
        : el("p", { className: "muted" }, "No eligible systemd units discovered yet."),
      el("p", { className: "muted" }, "Includes running, failed, and stopped non-protected units. Core OS units (ssh, tailscaled, containerd, networking, dbus) stay excluded."),
      cb.onHelperToggleSshdPqKex
        ? checkboxWithHelp(t("kex.helperOptIn"), pqOptInChk, "help.kexHelperOptIn")
        : null,
      !profile.access.guidedActions
        ? el("div", { className: "banner warn" }, "Enable Guided actions in Permissions above and save before installing or updating the helper.")
        : null,
      el(
        "div",
        { className: "row-actions" },
        el(
          "button",
          {
            type: "button",
            className: "btn primary",
            disabled: !profile.access.guidedActions || data.helperBusy,
            onClick: cb.onHelperInstall,
          },
          data.helperBusy ? "Installing..." : h.installed ? "Update helper allowlist" : "Install action helper",
        ),
        el("button", { type: "button", className: "btn", disabled: data.helperLoading || data.helperBusy, onClick: cb.onHelperRefresh }, icon("refresh", 14), "Refresh helper status"),
      ),
      data.helperResult ? renderInstallResult(data.helperResult) : null,
    );
  }

  return el(
    "section",
    { id: "helper-setup-card", className: "card", tabIndex: -1 },
    el(
      "div",
      { className: "card-head" },
      el("div", null, el("h2", null, "Guided action helper setup wizard"), el("div", { className: "muted" }, "Read-only monitoring & SSH terminal need no helper. Guided restarts/APT use root-owned /usr/local/libexec/sshbay-action so SSHBay never stores sudo passwords.")),
      h ? statusPill(h.installed ? "ok" : "muted", h.installed ? "Installed" : "Not installed") : null,
    ),
    body,
  );
}

function renderCommandSnippet(label: string, command: string): HTMLElement {
  const copyLbl = el("span", null, "Copy command");
  const copyBtn = el("button", { type: "button", className: "btn sm" }, icon("copy", 13), copyLbl);
  copyBtn.addEventListener("click", async () => {
    if (await copyTextSafe(command)) copyLbl.textContent = "Copied";
  });
  return el(
    "div",
    { style: "display:flex;flex-direction:column;gap:6px;" },
    el("div", { className: "card-head" }, el("span", { className: "muted" }, label), copyBtn),
    el("pre", { className: "command-box" }, command),
  );
}

function renderInstallResult(res: ProductionHelperInstallResult): HTMLElement {
  const copyLbl = el("span", null, "Copy PowerShell command");
  const copyBtn = el("button", { type: "button", className: "btn sm" }, icon("copy", 13), copyLbl);
  if (res.command) {
    const cmd = res.command;
    copyBtn.addEventListener("click", async () => {
      if (await copyTextSafe(cmd)) copyLbl.textContent = "Copied";
    });
  }
  return el(
    "div",
    { className: res.installed ? "banner ok" : "banner warn", style: "flex-direction:column;align-items:stretch;" },
    el("div", null, res.detail),
    res.requiresInteractiveSudo && res.command ? el("pre", { className: "command-box" }, res.command) : null,
    res.requiresInteractiveSudo && res.command ? el("div", { className: "row-actions" }, copyBtn) : null,
  );
}

function kv(label: string, value: string): HTMLElement {
  return el("div", { className: "kv-row" }, el("dt", null, label), el("dd", null, el("code", null, value)));
}
