import { triggerTextDownload } from "../app-tools";
import { el, formatTimestamp, icon, statusPill } from "../dom";
import { exportEnglishTemplateJson, listLocales, t } from "../i18n";
import type {
  AppUpdateCheckResult,
  AppUpdateSettings,
  TimezonePref,
  WorkspaceBackupImportResult,
} from "../types";

export interface UpdaterCallbacks {
  onToggleAutoUpdate: (enabled: boolean) => Promise<void>;
  onCheckUpdate: () => Promise<void>;
  onInstallUpdate: () => Promise<void>;
}

export interface BackupCallbacks {
  onExportBackup: () => Promise<void>;
  onImportBackup: (jsonText: string) => Promise<void>;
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
        el("small", null, `Current v${settings?.currentVersion ?? "0.1.2"}${lastChecked} · Verified via Ed25519 signature`),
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
      void f.text().then((txt) => cb.onImportBackup(txt)).catch((e) => {
        err.textContent = e instanceof Error ? e.message : String(e);
        err.hidden = false;
      });
    },
  });

  const importSummary = lastImport
    ? el(
        "div",
        { className: "banner ok", style: "margin:10px 16px 14px;", role: "status" },
        el(
          "div",
          null,
          `Imported ${lastImport.serversImported} server(s), ${lastImport.snippetsImported} snippet(s), ${lastImport.presetsImported} preset(s)` +
            (typeof lastImport.rdpProfilesImported === "number" && lastImport.rdpProfilesImported > 0
              ? `, ${lastImport.rdpProfilesImported} RDP profile(s)`
              : "") +
            (lastImport.serversSkipped > 0 ? ` (${lastImport.serversSkipped} duplicate skipped)` : "") +
            (lastImport.strippedSecretFields > 0 ? ` · Stripped ${lastImport.strippedSecretFields} secret field(s)` : "."),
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
        el("strong", null, "Secret-free JSON configuration backup"),
        el("small", null, "Exports servers, notes, tags, custom snippets, tunnel presets, RDP profiles, thresholds, language, and timezone. Passwords and tokens are never exported or imported."),
      ),
      el(
        "div",
        { className: "settings-ctrl" },
        el("button", { type: "button", className: "btn sm", disabled: busy, onClick: () => { void cb.onExportBackup(); } }, "Export backup"),
        el("button", { type: "button", className: "btn sm", disabled: busy, onClick: () => fileIn.click() }, "Import backup"),
      ),
    ),
    importSummary,
    err,
  );
}
