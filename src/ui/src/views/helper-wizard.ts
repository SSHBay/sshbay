import { copyTextSafe, errMsg } from "../app-actions";
import { uxApi } from "../app-actions-ux";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import { checkboxWithHelp } from "../info-popover";
import { isDesktopRuntime } from "../ipc";
import type {
  HelperCommandMode,
  HelperShellKind,
  ProductionHelperInstallResult,
  ProductionHelperStatus,
  ServerProfile,
} from "../types";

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

const savedShellByServer = new Map<string, HelperShellKind>();
const savedModeByServer = new Map<string, HelperCommandMode>();

function escapePsSingle(raw: string): string {
  return raw.replace(/['\u2018\u2019\u201a\u201b]/g, (m) => m + m);
}

function buildDynamicSetupCommand(
  helper: ProductionHelperStatus,
  selectedUnits: string[],
  allowSshdPqKex: boolean,
  shell: HelperShellKind,
  mode: HelperCommandMode,
): string {
  const isUninstall = mode === "uninstall" || mode === "uninstallDryRun";
  let out = isUninstall
    ? (helper.uninstallCommand || helper.setupCommand || "")
    : shell === "pwsh"
      ? (helper.setupCommandPwsh || helper.setupCommand || "")
      : (helper.setupCommand || "");
  if (!out) return "";

  if (shell === "pwsh" && out.startsWith("powershell.exe ")) {
    out = out.replace(/^powershell\.exe\s+-NoProfile\s+-ExecutionPolicy\s+Bypass\s+-File\s+/, "pwsh -NoProfile -File ");
  } else if (shell === "powershell" && out.startsWith("pwsh ")) {
    out = out.replace(/^pwsh\s+-NoProfile\s+-File\s+/, "powershell.exe -NoProfile -ExecutionPolicy Bypass -File ");
  }

  if (isUninstall) {
    out = out
      .replace(/\s+-AllowedServices\s+'[^']*'/, "")
      .replace(/\s+-(?:AllowSshdPqKex(?::\$false)?|DisableSshdPqKex)\b/g, "")
      .replace(/\s+-Apply\b/g, "");
    if (!/\s-Uninstall\b/.test(out)) out = `${out} -Uninstall`;
    if (mode === "uninstall") out = `${out} -Apply`;
    return out.trim();
  }

  out = out.replace(/\s+-Uninstall\b/g, "");
  const unitsArg = escapePsSingle(selectedUnits.join(","));
  if (selectedUnits.length === 0) {
    out = out.replace(/\s+-AllowedServices\s+'[^']*'/, "").replace(/\s+--allowed-services\s+'[^']*'/, "");
  } else if (/-AllowedServices\s+'[^']*'/.test(out)) {
    out = out.replace(/-AllowedServices\s+'[^']*'/, `-AllowedServices '${unitsArg}'`);
  } else if (/--allowed-services\s+'[^']*'/.test(out)) {
    out = out.replace(/--allowed-services\s+'[^']*'/, `--allowed-services '${unitsArg}'`);
  } else {
    out = out.replace(/\s+-Apply\b/, "") + ` -AllowedServices '${unitsArg}' -Apply`;
  }

  out = out.replace(/\s+-(?:AllowSshdPqKex(?::\$false)?|DisableSshdPqKex)\b/g, "");
  if (out.includes("Install-UbuntuProductionActions.ps1")) {
    if (allowSshdPqKex) {
      out = out.replace(/\s+-Apply\b/, "") + " -AllowSshdPqKex -Apply";
    } else if (helper.installed && helper.sshdPqKexDropIn) {
      out = out.replace(/\s+-Apply\b/, "") + " -DisableSshdPqKex -Apply";
    }
  }

  if (mode === "dryRun") {
    out = out.replace(/\s+-Apply\b/, "");
  } else if (!/\s-Apply\b/.test(out)) {
    out = `${out} -Apply`;
  }
  return out.trim();
}

export function renderHelperWizardCard(data: HelperWizardData, cb: HelperWizardCallbacks): HTMLElement {
  const { profile, connected, helper: h } = data;
  const desktop = isDesktopRuntime();
  const allUnits = h ? Array.from(new Set([...h.allowedServices, ...h.candidateServices])).sort() : [];

  let body: HTMLElement;
  if (!connected) {
    body = el("p", { className: "muted" }, "Connect this server to run OS compatibility checks and configure the root-owned action helper.");
  } else if (data.helperLoading && !h) {
    body = el("p", { className: "muted", role: "status" }, "Checking OS release & remote helper status...");
  } else if (!h) {
    body = el("button", { type: "button", className: "btn sm", onClick: cb.onHelperRefresh }, t("helper.checkBtn"));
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

    const driftPill = h.installed
      ? h.driftState === "upToDate"
        ? statusPill("ok", t("helper.driftUpToDate"))
        : h.driftState === "updateAvailable"
          ? statusPill("warn", t("helper.driftUpdateAvailable"))
          : statusPill("muted", t("helper.driftUnknown"))
      : null;

    const steps = el(
      "div",
      { className: "row-actions" },
      statusPill(profile.access.guidedActions ? "ok" : "muted", profile.access.guidedActions ? "Guided actions enabled" : "Guided actions off"),
      h.installed ? statusPill("ok", `${h.allowedServices.length} allowlisted unit(s)`) : null,
      driftPill,
      !h.ubuntuSupported ? statusPill("warn", h.distroPretty ?? "OS check") : null,
    );

    const contextStamps = el(
      "div",
      { className: "row-actions", "data-helper-context": "1" },
      statusPill("muted", t("helper.ctxLocalWin")),
      statusPill("muted", t("helper.ctxNoAdmin")),
      statusPill("muted", t("helper.ctxShell")),
      statusPill("muted", t("helper.ctxRemoteSudo")),
    );

    const allowPqKex = Boolean(data.helperAllowSshdPqKex);
    let currentShell: HelperShellKind = savedShellByServer.get(profile.id) ?? "powershell";
    let currentMode: HelperCommandMode = savedModeByServer.get(profile.id) ?? "apply";
    const cmdPre = el("pre", { className: "command-box" }, "");
    const uninstallHint = el("div", { className: "muted", hidden: true }, t("helper.uninstallNote"));
    const consoleErr = el("div", { className: "banner err", role: "alert", hidden: true });
    let currentCmd = "";

    const refreshCmd = () => {
      currentCmd = buildDynamicSetupCommand(h, data.helperSelected, allowPqKex, currentShell, currentMode);
      cmdPre.textContent = currentCmd;
      uninstallHint.hidden = currentMode !== "uninstall" && currentMode !== "uninstallDryRun";
    };

    const shellSel = el(
      "select",
      {
        className: "select",
        "aria-label": t("helper.shellLabel"),
        onChange: () => {
          currentShell = shellSel.value === "pwsh" ? "pwsh" : "powershell";
          savedShellByServer.set(profile.id, currentShell);
          refreshCmd();
        },
      },
      el("option", { value: "powershell", selected: currentShell === "powershell" }, t("helper.shellPs51")),
      el("option", { value: "pwsh", selected: currentShell === "pwsh" }, t("helper.shellPwsh")),
    ) as HTMLSelectElement;

    const modeSel = el(
      "select",
      {
        className: "select",
        "aria-label": t("helper.modeLabel"),
        onChange: () => {
          currentMode = (modeSel.value as HelperCommandMode) || "apply";
          savedModeByServer.set(profile.id, currentMode);
          refreshCmd();
        },
      },
      el("option", { value: "apply", selected: currentMode === "apply" }, t("helper.modeApply")),
      el("option", { value: "dryRun", selected: currentMode === "dryRun" }, t("helper.modeDryRun")),
      el("option", { value: "uninstallDryRun", selected: currentMode === "uninstallDryRun" }, t("helper.modeUninstallDryRun")),
      el("option", { value: "uninstall", selected: currentMode === "uninstall" }, t("helper.modeUninstall")),
    ) as HTMLSelectElement;

    const copyLbl = el("span", null, t("helper.copyCmd"));
    const copyBtn = el(
      "button",
      {
        type: "button",
        className: "btn sm",
        onClick: async () => {
          if (currentCmd && (await copyTextSafe(currentCmd))) {
            copyLbl.textContent = t("common.copied");
            window.setTimeout(() => { copyLbl.textContent = t("helper.copyCmd"); }, 1400);
          }
        },
      },
      icon("copy", 13),
      copyLbl,
    );

    const openConsoleBtn = desktop
      ? el(
          "button",
          {
            type: "button",
            className: "btn sm",
            title: t("helper.openConsoleHint"),
            onClick: async () => {
              consoleErr.hidden = true;
              try {
                await uxApi.openHelperPowershellConsole({
                  serverId: profile.id,
                  allowedServices: data.helperSelected,
                  shell: currentShell,
                  mode: currentMode,
                  allowSshdPqKex: allowPqKex ? true : (h.installed && h.sshdPqKexDropIn ? false : undefined),
                });
              } catch (err) {
                consoleErr.textContent = errMsg(err);
                consoleErr.hidden = false;
              }
            },
          },
          icon("terminal", 13),
          t("helper.openConsoleBtn"),
        )
      : null;

    refreshCmd();

    const setupBox = currentCmd
      ? el(
          "div",
          { style: "display:flex;flex-direction:column;gap:8px;" },
          contextStamps,
          el(
            "div",
            { className: "card-head" },
            el("div", { className: "row-actions" }, shellSel, modeSel),
            el("div", { className: "row-actions" }, copyBtn, openConsoleBtn),
          ),
          cmdPre,
          uninstallHint,
          !desktop ? el("div", { className: "muted" }, t("helper.webConsoleNote")) : null,
          consoleErr,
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
      h.installed && h.driftState === "updateAvailable"
        ? el("div", { className: "banner warn", role: "status" }, t("helper.driftHint"))
        : null,
      h.installed
        ? el(
            "dl",
            { className: "kv-list" },
            kv("APT refresh / updates", `${h.aptRefresh ? "Enabled" : "Disabled"} / ${h.packageUpdate ? `Enabled (max ${h.maxPackagesPerOperation} pkgs)` : "Disabled"}`),
            kv("sshd PQ-KEX drop-in", h.sshdPqKexDropIn ? t("kex.helperPolicyOn") : t("kex.helperPolicyOff")),
            kv("Root policy SHA-256", h.policyHash ?? "Unknown"),
            h.localBundleSha256 ? kv("Local bundle SHA-256", `${h.localBundleSha256.slice(0, 16)}...`) : null,
          )
        : null,
      setupBox,
      el(
        "div",
        { className: "card-head" },
        el("strong", null, `Allowlisted systemd services (${data.helperSelected.length} selected)`),
        allUnits.length > 0
          ? el(
              "div",
              { className: "row-actions" },
              el("button", { type: "button", className: "btn sm", onClick: () => cb.onHelperSelectAll(allUnits) }, t("helper.selectAll")),
              el("button", { type: "button", className: "btn ghost sm", disabled: data.helperSelected.length === 0, onClick: () => cb.onHelperSelectAll([]) }, t("helper.clear")),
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
      el("p", { className: "muted" }, `${t("helper.zeroServicesHint")} Core OS units (ssh, tailscaled, containerd, networking, dbus) stay excluded.`),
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
        el("button", { type: "button", className: "btn", disabled: data.helperLoading || data.helperBusy, onClick: cb.onHelperRefresh }, icon("refresh", 14), t("helper.refreshBtn")),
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
      h ? statusPill(h.installed ? "ok" : "muted", h.installed ? t("helper.installed") : t("helper.notInstalled")) : null,
    ),
    body,
  );
}

function renderInstallResult(res: ProductionHelperInstallResult): HTMLElement {
  const copyLbl = el("span", null, t("helper.copyPsCmd"));
  const copyBtn = el("button", { type: "button", className: "btn sm" }, icon("copy", 13), copyLbl);
  if (res.command) {
    const cmd = res.command;
    copyBtn.addEventListener("click", async () => {
      if (await copyTextSafe(cmd)) copyLbl.textContent = t("common.copied");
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
