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
  LayoutWidthMode,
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
  layoutWidth: LayoutWidthMode;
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
  onLayoutWidthChange?: (mode: LayoutWidthMode) => void;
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
    { id: "settings-web", className: "settings-group" },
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
    { id: "settings-alerts", className: "settings-group" },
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

  const widthRow = cb.onLayoutWidthChange
    ? el(
        "div",
        { className: "settings-row" },
        el(
          "div",
          { className: "settings-meta" },
          el("strong", null, t("layout.widthTitle")),
          el("small", null, t("layout.widthHint")),
        ),
        el(
          "div",
          { className: "tabs" },
          ...([
            ["comfortable", t("layout.widthComfortable")],
            ["wide", t("layout.widthWide")],
            ["full", t("layout.widthFull")],
          ] as const).map(([mode, label]) =>
            el(
              "button",
              {
                type: "button",
                className: "tab-btn",
                "aria-pressed": extra.layoutWidth === mode ? "true" : "false",
                onClick: () => cb.onLayoutWidthChange?.(mode),
              },
              label,
            ),
          ),
        ),
      )
    : null;

  const appearanceGroup = el(
    "section",
    { id: "settings-appearance", className: "settings-group" },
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
    widthRow,
    renderLanguageRow(extra.locale, cb.onLocaleChange, cb.onImportLocale),
    renderTimezoneRow(extra.timezone, cb.onTimezoneChange),
  );

  const retentionGroup = el(
    "section",
    { id: "settings-storage", className: "settings-group" },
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
    { id: "settings-edition", className: "settings-group" },
    el("div", { className: "settings-group-title" }, t("settings.editionTitle")),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, edition.editionName),
        el("small", null, t("settings.editionMeta", { version: edition.version, license: edition.license })),
      ),
      statusPill("ok", isPro ? t("settings.editionCommercial") : t("settings.editionOpenSource", { license: edition.license })),
    ),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, isPro ? t("settings.proLicenseTitle") : "SSHBay Pro"),
        el("small", null, isPro ? t("settings.proStatusFailed") : t("settings.proPlanned")),
      ),
      el(
        "div",
        { className: "settings-ctrl" },
        el("button", { type: "button", className: "btn sm", onClick: cb.onExplorePro }, t("settings.explorePro")),
        el("button", { type: "button", className: "btn ghost sm", onClick: () => { void cb.onOpenProUrl(); } }, icon("external", 13), t("settings.learnMore")),
      ),
    ),
  );

  const updaterGroup = renderUpdaterGroup(extra.updateSettings, extra.updateResult, extra.updateChecking, extra.updateInstalling, cb);
  updaterGroup.id = "settings-updates";
  const kexGroup = renderOpenSshKexSettingsGroup(extra.clientKex, extra.preferProgramFilesOpenSsh, cb.onTogglePreferProgramFilesOpenSsh);
  kexGroup.id = "settings-ssh";
  const identitiesGroup = renderIdentitiesSettingsGroup(extra.identities, cb);
  identitiesGroup.id = "settings-identities";
  const backupGroup = renderWorkspaceBackupGroup(extra.lastBackupImport, extra.backupBusy, cb);
  backupGroup.id = "settings-backup";

  const proOrEditionSections = proStatus
    ? renderProSettingsSections(proStatus, proWebhooks, proLastExport, cb)
    : [editionGroup];
  const jumpTargets: [string, string][] = [
    ["settings-web", t("layout.jumpWeb")],
    ["settings-alerts", t("layout.jumpAlerts")],
    ["settings-appearance", t("layout.jumpAppearance")],
    ["settings-storage", t("layout.jumpStorage")],
    ["settings-updates", t("layout.jumpUpdates")],
    ["settings-ssh", t("layout.jumpSsh")],
    ["settings-openssh-sync", t("layout.jumpOpensshSync")],
    ["settings-automation", t("layout.jumpAutomation")],
    ["settings-identities", t("layout.jumpIdentities")],
    ["settings-backup", t("layout.jumpBackup")],
    ...(proStatus ? [] : [["settings-edition", t("layout.jumpEdition")] as [string, string]]),
  ];
  const jumpBar = el(
    "nav",
    { className: "settings-jumpbar", "aria-label": t("layout.settingsNavLabel") },
    ...jumpTargets.map(([id, label]) =>
      el(
        "a",
        {
          href: `#${id}`,
          className: "settings-jump-link",
          onClick: (ev: Event) => {
            ev.preventDefault();
            const target = document.getElementById(id);
            if (!target) return;
            const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
            target.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
            target.tabIndex = -1;
            target.focus({ preventScroll: true });
          },
        },
        label,
      ),
    ),
  );
  const fullExtras = [...proOrEditionSections, ...extraSections];
  for (const s of fullExtras) s.classList.add("settings-span-full");

  return el(
    "div",
    { className: "main-inner" },
    jumpBar,
    el(
      "div",
      { className: "settings-grid" },
      webGroup,
      alertsGroup,
      appearanceGroup,
      retentionGroup,
      updaterGroup,
      kexGroup,
      identitiesGroup,
      backupGroup,
      ...fullExtras,
    ),
    renderInlineHelp("settings"),
  );
}

function clampPct(raw: string, fallback: number): number {
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(50, Math.min(100, n));
}
