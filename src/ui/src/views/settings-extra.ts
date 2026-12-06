import { triggerTextDownload } from "../app-tools";
import { el, formatTimestamp, icon, statusPill } from "../dom";
import { exportEnglishTemplateJson, listLocales, t } from "../i18n";
import { FALLBACK_EDITION_INFO } from "../pro-catalog";
import type {
  AppUpdateCheckResult,
  AppUpdateSettings,
  BackupSections,
  TimezonePref,
  WorkspaceBackupImportResult,
} from "../types";
import { defaultBackupSections } from "./settings-identities";

export interface UpdaterCallbacks {
  onToggleAutoUpdate: (enabled: boolean) => Promise<void>;
  onCheckUpdate: () => Promise<void>;
  onInstallUpdate: () => Promise<void>;
}

export interface BackupCallbacks {
  onExportBackup: (sections: BackupSections) => Promise<void>;
  onImportBackup: (jsonText: string, sections: BackupSections, conflictMode: "skip" | "update") => Promise<void>;
}

export function renderLanguageRow(
  locale: string,
  onLocaleChange: (next: string) => Promise<void>,
  onImportLocale: (jsonText: string) => Promise<void>,
): HTMLElement {
  const locales = listLocales();
  const sel = el(
    "select",
    {
      className: "select",
      "aria-label": "Interface language",
      onChange: (ev: Event) => {
        const next = (ev.currentTarget as HTMLSelectElement).value;
        void onLocaleChange(next);
      },
    },
    ...locales.map((p) =>
      el(
        "option",
        { value: p.code, selected: p.code.toLowerCase() === locale.toLowerCase() },
        `${p.nativeName} (${p.name} - ${p.code})`,
      ),
    ),
  );
  const langErr = el("div", { className: "banner err", style: "margin:0 16px 12px;", role: "alert", hidden: true });
  const langFileIn = el("input", {
    type: "file",
    accept: "application/json,.json",
    hidden: true,
    onChange: () => {
      const f = langFileIn.files?.[0];
      langFileIn.value = "";
      if (!f) return;
      langErr.hidden = true;
      if (f.size > 1_048_576) {
        langErr.textContent = "Language pack JSON exceeds 1 MiB size limit.";
        langErr.hidden = false;
        return;
      }
      void f.text().then((txt) => onImportLocale(txt)).catch((e) => {
        langErr.textContent = e instanceof Error ? e.message : String(e);
        langErr.hidden = false;
      });
    },
  });
  return el(
    "div",
    null,
    el(
      "div",
      { className: "settings-row" },
      langFileIn,
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, t("settings.language")),
        el("small", null, t("settings.languageDesc")),
      ),
      el(
        "div",
        { className: "settings-ctrl" },
        sel,
        el("button", { type: "button", className: "btn sm", onClick: () => triggerTextDownload("sshbay-lang-template.json", exportEnglishTemplateJson(), "application/json") }, t("settings.exportLang")),
        el("button", { type: "button", className: "btn sm", onClick: () => langFileIn.click() }, t("settings.importLang")),
      ),
    ),
    langErr,
  );
}

export function renderTimezoneRow(
  tz: TimezonePref,
  onChange: (next: TimezonePref) => Promise<void>,
): HTMLElement {
  return el(
    "div",
    { className: "settings-row" },
    el(
      "div",
      { className: "settings-meta" },
      el("strong", null, t("settings.timezone")),
      el("small", null, t("settings.tzDesc")),
    ),
    el(
      "div",
      { className: "tabs" },
      ...([
        ["local", t("settings.tzLocal")],
        ["utc", t("settings.tzUtc")],
      ] as const).map(([val, label]) =>
        el(
          "button",
          {
            type: "button",
            className: "tab-btn",
            "aria-pressed": tz === val ? "true" : "false",
            onClick: () => { void onChange(val); },
          },
          label,
        ),
      ),
    ),
  );
}

export function renderUpdaterGroup(
  settings: AppUpdateSettings | null,
  result: AppUpdateCheckResult | null,
  checking: boolean,
  installing: boolean,
  cb: UpdaterCallbacks,
): HTMLElement {
  const auto = settings?.autoCheckUpdates ?? false;
  const switchBtn = el("button", {
    type: "button",
    role: "switch",
    className: "switch",
    "aria-checked": auto ? "true" : "false",
    "aria-label": "Check for updates automatically on startup",
    onClick: () => { void cb.onToggleAutoUpdate(!auto); },
  });

  const lastChecked = settings?.lastCheckedAt ? ` · Last checked ${formatTimestamp(settings.lastCheckedAt)}` : "";
  const statusBanner = result
    ? el(
        "div",
        {
          className: `banner ${result.available ? "warn" : result.status === "up-to-date" ? "ok" : ""}`,
          style: "margin:10px 16px 14px;",
          role: "status",
        },
        el(
          "div",
          null,
          el("strong", null, result.available ? `Version ${result.latestVersion} available` : result.status === "up-to-date" ? "SSHBay is up to date" : "Update check notice"),
          el("div", { className: "muted" }, result.detail),
          result.notes ? el("pre", { className: "log-box", style: "margin-top:8px;max-height:140px;" }, result.notes) : null,
        ),
        result.available
          ? el(
              "button",
              {
                type: "button",
                className: "btn primary sm",
                disabled: installing,
                onClick: () => { void cb.onInstallUpdate(); },
              },
              installing ? "Installing..." : "Download & install",
            )
          : null,
      )
    : null;

  return el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, t("settings.updates")),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, "Signed GitHub Releases"),
        el("small", null, `Current v${settings?.currentVersion ?? FALLBACK_EDITION_INFO.version}${lastChecked} · Verified via Ed25519 signature`),
      ),
      el(
        "div",
        { className: "settings-ctrl" },
        el(
          "button",
          {
            type: "button",
            className: "btn sm",
            disabled: checking || installing,
            onClick: () => { void cb.onCheckUpdate(); },
          },
          icon("refresh", 14),
          checking ? "Checking..." : "Check now",
        ),
      ),
    ),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, "Automatic startup check (opt-in)"),
        el("small", null, auto ? "Enabled · Checks GitHub Releases once on app startup" : "Off by default · Zero background phone-home requests unless you check manually or enable this"),
      ),
      el("div", { className: "settings-ctrl" }, statusPill(auto ? "ok" : "muted", auto ? "Opted in" : "Off by default"), switchBtn),
    ),
    statusBanner,
  );
}

export function renderWorkspaceBackupGroup(
  lastImport: WorkspaceBackupImportResult | null,
  busy: boolean,
  cb: BackupCallbacks,
): HTMLElement {
  const sections: BackupSections = defaultBackupSections();
  let conflictMode: "skip" | "update" = "skip";
  const err = el("div", { className: "banner err", style: "margin:10px 16px 14px;", role: "alert", hidden: true });
  const fileIn = el("input", {
    type: "file",
    accept: "application/json,.json",
    hidden: true,
    onChange: () => {
      const f = fileIn.files?.[0];
      fileIn.value = "";
      if (!f) return;
      err.hidden = true;
      if (f.size > 8_388_608) {
        err.textContent = "Workspace backup JSON exceeds 8 MiB size limit.";
        err.hidden = false;
        return;
      }
      void f.text().then((txt) => cb.onImportBackup(txt, { ...sections }, conflictMode)).catch((e) => {
        err.textContent = e instanceof Error ? e.message : String(e);
        err.hidden = false;
      });
    },
  });

  const sectionDefs: [keyof BackupSections, string][] = [
    ["servers", t("backup.secServers")],
    ["identities", t("backup.secIdentities")],
    ["rdpProfiles", t("backup.secRdp")],
    ["assets", t("backup.secAssets")],
    ["snippets", t("backup.secSnippets")],
    ["tunnelPresets", t("backup.secPresets")],
    ["checksAndRecovery", t("backup.secChecks")],
    ["commanderHotlist", t("backup.secHotlist")],
    ["uiAndThresholds", t("backup.secUi")],
  ];

  const checksGrid = el(
    "div",
    { className: "backup-checks-grid" },
    ...sectionDefs.map(([key, label]) => {
      const chk = el("input", {
        type: "checkbox",
        checked: true,
        onChange: () => { sections[key] = chk.checked; },
      }) as HTMLInputElement;
      return el("label", { className: "check-item", style: "min-height:30px;padding:4px 8px;font-size:12.5px;" }, chk, el("span", null, label));
    }),
  );

  const conflictSel = el(
    "select",
    {
      className: "select",
      "aria-label": t("backup.conflictLabel"),
      onChange: () => { conflictMode = conflictSel.value === "update" ? "update" : "skip"; },
    },
    el("option", { value: "skip", selected: true }, t("backup.conflictSkip")),
    el("option", { value: "update" }, t("backup.conflictUpdate")),
  ) as HTMLSelectElement;

  const importSummary = lastImport
    ? el(
        "div",
        { className: "banner ok", style: "margin:10px 16px 14px;", role: "status" },
        el(
          "div",
          null,
          [
            t("backup.sumServers", { count: lastImport.serversImported }),
            lastImport.serversUpdated ? t("backup.sumServersUpdated", { count: lastImport.serversUpdated }) : null,
            lastImport.identitiesImported ? t("backup.sumIdentities", { count: lastImport.identitiesImported }) : null,
            t("backup.sumSnippets", { count: lastImport.snippetsImported }),
            t("backup.importPresets", { count: lastImport.presetsImported }),
            lastImport.rdpProfilesImported ? t("backup.importRdp", { count: lastImport.rdpProfilesImported }) : null,
            lastImport.rdpProfilesUpdated ? t("backup.sumRdpUpdated", { count: lastImport.rdpProfilesUpdated }) : null,
            lastImport.assetsImported ? t("backup.importAssets", { count: lastImport.assetsImported }) : null,
            lastImport.assetsUpdated ? t("backup.sumAssetsUpdated", { count: lastImport.assetsUpdated }) : null,
            lastImport.checksImported ? t("backup.sumChecks", { count: lastImport.checksImported }) : null,
            lastImport.hotlistImported ? t("backup.sumHotlist", { count: lastImport.hotlistImported }) : null,
            lastImport.serversSkipped > 0 ? t("backup.sumSkipped", { count: lastImport.serversSkipped }) : null,
            lastImport.strippedSecretFields > 0 ? t("backup.sumStripped", { count: lastImport.strippedSecretFields }) : null,
          ]
            .filter(Boolean)
            .join(" · "),
        ),
      )
    : null;

  return el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, t("settings.backup")),
    fileIn,
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, t("backup.v2Heading")),
        el("small", null, t("backup.v2Hint")),
      ),
      el(
        "div",
        { className: "settings-ctrl", style: "flex-wrap:wrap;" },
        conflictSel,
        el("button", { type: "button", className: "btn sm", disabled: busy, onClick: () => { void cb.onExportBackup({ ...sections }); } }, t("backup.exportBtn")),
        el("button", { type: "button", className: "btn sm", disabled: busy, onClick: () => fileIn.click() }, t("backup.importBtn")),
      ),
    ),
    checksGrid,
    importSummary,
    err,
  );
}
