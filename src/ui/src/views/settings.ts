import { copyTextSafe } from "../app-actions";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import type {
  AlertThresholds,
  AppUpdateCheckResult,
  AppUpdateSettings,
  AuditExportResult,
  ClientKexCapabilities,
  EditionInfo,
  IdentityProfile,
  ProStatus,
  ProWebhook,
  RetentionStatus,
  TimezonePref,
  WebAccessStatus,
  WorkspaceBackupImportResult,
} from "../types";
import { renderInlineHelp } from "./help-panel";
import { renderProSettingsSections, type ProSettingsCallbacks } from "./pro-settings";
import {
  renderLanguageRow,
  renderTimezoneRow,
  renderUpdaterGroup,
  renderWorkspaceBackupGroup,
  type BackupCallbacks,
  type UpdaterCallbacks,
} from "./settings-extra";
import { renderIdentitiesSettingsGroup, type IdentityCallbacks } from "./settings-identities";
import { renderOpenSshKexSettingsGroup } from "./settings-kex";

export interface SettingsExtraState {
  timezone: TimezonePref;
  locale: string;
  identities: IdentityProfile[];
  clientKex: ClientKexCapabilities | null;
  preferProgramFilesOpenSsh: boolean;
  updateSettings: AppUpdateSettings | null;
  updateResult: AppUpdateCheckResult | null;
  updateChecking: boolean;
  updateInstalling: boolean;
  lastBackupImport: WorkspaceBackupImportResult | null;
  backupBusy: boolean;
}

export interface SettingsCallbacks extends ProSettingsCallbacks, UpdaterCallbacks, BackupCallbacks, IdentityCallbacks {
  onToggleWebAccess: (enabled: boolean, port: number) => Promise<void>;
  onRotateToken: () => Promise<void>;
  onOpenInBrowser: () => Promise<void>;
  onThemeChange: (theme: "dark" | "light" | "system") => void;
  onTimezoneChange: (timezone: TimezonePref) => Promise<void>;
  onLocaleChange: (locale: string) => Promise<void>;
  onImportLocale: (jsonText: string) => Promise<void>;
  onTogglePreferProgramFilesOpenSsh: (enabled: boolean) => Promise<void>;
  onSaveThresholds: (thresholds: AlertThresholds) => Promise<void>;
  onExplorePro: () => void;
  onOpenProUrl: () => Promise<void>;
}

/** PandaCode-style Settings view: Web access, Alert thresholds, Appearance, Retention, Updates, Backup, Edition/Pro. */
export function renderSettingsView(
  web: WebAccessStatus | null,
  retention: RetentionStatus | null,
  thresholds: AlertThresholds,
  theme: "dark" | "light" | "system",
  edition: EditionInfo,
  proStatus: ProStatus | null,
  proWebhooks: ProWebhook[],
  proLastExport: AuditExportResult | null,
  extra: SettingsExtraState,
  cb: SettingsCallbacks,
  extraSections: HTMLElement[] = [],
): HTMLElement {
  const enabled = web?.enabled ?? false;
  const portInput = el("input", {
    className: "input",
    type: "number",
    min: "0",
    max: "65535",
    value: String(web?.configuredPort ?? 47323),
    "aria-label": "Web access port",
    style: "width:104px;text-align:center;font-family:var(--mono);",
  });

  const tooltip =
    "Serves this live SSHBay session to a browser with a secret access token. By default it listens only on 127.0.0.1; to reach it from another machine, forward the port over an SSH tunnel.";

  const portErr = el("div", { className: "banner err", role: "alert", hidden: true, style: "margin:0 16px 12px;" });
  const validatePort = (): number | null => {
    const p = Number.parseInt(portInput.value, 10);
    if (!Number.isFinite(p) || p < 0 || p > 65535 || (p > 0 && p < 1024)) {
      portErr.textContent = "Port must be 0 (automatic) or between 1024 and 65535.";
      portErr.hidden = false;
      return null;
    }
    portErr.hidden = true;
    return p;
  };

  const switchBtn = el("button", {
    type: "button",
    role: "switch",
    className: "switch",
    "aria-checked": enabled ? "true" : "false",
    "aria-label": "Serve in browser",
    onClick: () => {
      const p = validatePort();
      if (p !== null) void cb.onToggleWebAccess(!enabled, p);
    },
  });

  const applyPortBtn = el(
    "button",
    {
      type: "button",
      className: "btn sm",
      onClick: () => {
        const p = validatePort();
        if (p !== null) void cb.onToggleWebAccess(enabled, p);
      },
    },
    t("common.apply"),
  );

  const copyLbl = el("span", null, "Copy secret link");
  const copyUrlBtn = el("button", { type: "button", className: "btn sm" }, icon("copy", 13), copyLbl);
  if (web?.url) {
    const url = web.url;
    copyUrlBtn.addEventListener("click", async () => {
      if (await copyTextSafe(url)) copyLbl.textContent = t("common.copied");
    });
  }

  const webGroup = el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, "Web access"),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, "Serve in browser"),
        el(
          "small",
          null,
          web?.running
            ? `On · http://${web.bindAddress}:${web.activePort} · ${web.connectedClients} browser client${web.connectedClients === 1 ? "" : "s"}`
            : "Off · binds only to 127.0.0.1",
        ),
      ),
      el(
        "div",
        { className: "settings-ctrl" },
        switchBtn,
        el("button", { type: "button", className: "icon-btn", title: tooltip, "aria-label": tooltip }, icon("info", 16)),
      ),
    ),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, "Port"),
        el("small", null, "Port 1024 - 65535, or 0 for automatic"),
      ),
      el("div", { className: "settings-ctrl" }, portInput, applyPortBtn),
    ),
    web?.running && web.url
      ? el(
          "div",
          { className: "settings-row" },
          el(
            "div",
            { className: "settings-meta" },
            el("strong", null, "Live browser session"),
            el("small", null, `Authenticated with a 256-bit ephemeral token on 127.0.0.1:${web.activePort}`),
          ),
          el(
            "div",
            { className: "settings-ctrl" },
            el("button", { type: "button", className: "btn primary sm", onClick: () => { void cb.onOpenInBrowser(); } }, icon("external", 13), "Open in browser"),
            copyUrlBtn,
            el("button", { type: "button", className: "btn sm", onClick: () => { void cb.onRotateToken(); } }, "Rotate token"),
          ),
        )
      : null,
    web?.lastError ? el("div", { className: "banner err", role: "alert", style: "margin:12px 16px;" }, web.lastError) : null,
    portErr,
  );

  const cpuIn = el("input", {
    className: "input",
    type: "number",
    min: "50",
    max: "100",
    value: String(thresholds.cpuPercent),
    "aria-label": "CPU alert threshold percent",
    style: "width:76px;text-align:center;font-family:var(--mono);",
  });
  const memIn = el("input", {
    className: "input",
    type: "number",
    min: "50",
    max: "100",
    value: String(thresholds.memoryPercent),
    "aria-label": "Memory alert threshold percent",
    style: "width:76px;text-align:center;font-family:var(--mono);",
  });
  const diskIn = el("input", {
    className: "input",
    type: "number",
    min: "50",
    max: "100",
    value: String(thresholds.diskPercent),
    "aria-label": "Disk alert threshold percent",
    style: "width:76px;text-align:center;font-family:var(--mono);",
  });

  const alertsGroup = el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, "Local alert thresholds"),
    el(
      "form",
      {
        className: "settings-row",
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          await cb.onSaveThresholds({
            cpuPercent: clampPct(cpuIn.value, thresholds.cpuPercent),
            memoryPercent: clampPct(memIn.value, thresholds.memoryPercent),
            diskPercent: clampPct(diskIn.value, thresholds.diskPercent),
          });
        },
      },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, "Warning limits (%)"),
        el("small", null, "Flag servers in Fleet and Overview when CPU, memory, or root disk exceeds these percentages."),
      ),
      el(
        "div",
        { className: "settings-ctrl", style: "flex-wrap:wrap;" },
        el("label", { className: "row-actions" }, el("span", { className: "muted" }, "CPU"), cpuIn),
        el("label", { className: "row-actions" }, el("span", { className: "muted" }, "RAM"), memIn),
        el("label", { className: "row-actions" }, el("span", { className: "muted" }, "Disk"), diskIn),
        el("button", { type: "submit", className: "btn sm" }, "Save thresholds"),
      ),
    ),
  );

  const appearanceGroup = el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, t("settings.appearance")),
    el(
      "div",
      { className: "settings-row" },
      el("div", { className: "settings-meta" }, el("strong", null, t("settings.theme")), el("small", null, "Calm dark-first workspace or crisp light mode.")),
      el(
        "div",
        { className: "tabs" },
        ...([
          ["dark", t("settings.themeDark")],
          ["light", t("settings.themeLight")],
          ["system", t("settings.themeSystem")],
        ] as const).map(([mode, label]) =>
          el(
            "button",
            {
              type: "button",
              className: "tab-btn",
              "aria-pressed": theme === mode ? "true" : "false",
              onClick: () => cb.onThemeChange(mode),
            },
            label,
          ),
        ),
      ),
    ),
    renderLanguageRow(extra.locale, cb.onLocaleChange, cb.onImportLocale),
    renderTimezoneRow(extra.timezone, cb.onTimezoneChange),
  );

  const retentionGroup = el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, "Local storage & retention"),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, "SQLite WAL store (private user ACL)"),
        el(
          "small",
          null,
          retention
            ? `${retention.minuteAggregateDays}-day minute rollups (${retention.minuteBuckets} buckets) · 90-day operation history · Cleanup ${retention.state}`
            : "Local-only SQLite database in %LOCALAPPDATA%\\SSHBay",
        ),
      ),
      statusPill(retention?.state === "ready" ? "ok" : "muted", retention?.state === "ready" ? "Healthy" : "Local"),
    ),
  );

  // A Pro build shows this group only when SSHBay could not load the Pro status (see proOrEditionSections below).
  const isPro = edition.edition === "pro";
  const editionGroup = el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, "Edition & licensing"),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, edition.editionName),
        el("small", null, `Version ${edition.version} · ${edition.license} License · Local-first · no analytics, no crash reports`),
      ),
      statusPill("ok", isPro ? "Commercial" : `${edition.license} Open Source`),
    ),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, isPro ? "SSHBay Pro license" : "SSHBay Pro"),
        el(
          "small",
          null,
          isPro
            ? "SSHBay could not load the license status. The SSHBay Pro view lists each Pro capability with its status."
            : "Planned commercial edition for fleet bulk operations, proactive alerts, posture audits, and reporting.",
        ),
      ),
      el(
        "div",
        { className: "settings-ctrl" },
        el("button", { type: "button", className: "btn sm", onClick: cb.onExplorePro }, "Explore SSHBay Pro"),
        el("button", { type: "button", className: "btn ghost sm", onClick: () => { void cb.onOpenProUrl(); } }, icon("external", 13), "Learn more"),
      ),
    ),
  );

  const updaterGroup = renderUpdaterGroup(extra.updateSettings, extra.updateResult, extra.updateChecking, extra.updateInstalling, cb);
  const kexGroup = renderOpenSshKexSettingsGroup(extra.clientKex, extra.preferProgramFilesOpenSsh, cb.onTogglePreferProgramFilesOpenSsh);
  const identitiesGroup = renderIdentitiesSettingsGroup(extra.identities, cb);
  const backupGroup = renderWorkspaceBackupGroup(extra.lastBackupImport, extra.backupBusy, cb);

  const proOrEditionSections = proStatus
    ? renderProSettingsSections(proStatus, proWebhooks, proLastExport, cb)
    : [editionGroup];

  return el("div", { className: "main-inner" }, webGroup, alertsGroup, appearanceGroup, retentionGroup, updaterGroup, kexGroup, identitiesGroup, backupGroup, ...proOrEditionSections, ...extraSections, renderInlineHelp("settings"));
}

function clampPct(raw: string, fallback: number): number {
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(50, Math.min(100, n));
}
