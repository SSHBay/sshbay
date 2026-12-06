import { api, errMsg } from "./app-actions";
import { loadAssetsStateOp } from "./asset-ops";
import { setTimezonePref } from "./dom";
import { exportCustomLocalesMap, importCustomLocaleJson, setLocale, t } from "./i18n";
import type { BackupSections, IdentityProfileInput, TimezonePref } from "./types";
import type { RouterActions, RouterContext } from "./view-context";
import type { SettingsCallbacks } from "./views/settings";

export interface ToolsHost {
  ctx: RouterContext;
  flash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
  render: () => void;
  renderBody: () => void;
  loadFleet: () => Promise<void>;
  loadSettings: () => Promise<void>;
  loadWorkspacePrefs?: () => Promise<void>;
}

export function triggerTextDownload(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function setTimezoneOp(host: ToolsHost, next: TimezonePref): Promise<void> {
  setTimezonePref(next);
  try { localStorage.setItem("sshbay_tz", next); } catch { /* ignore */ }
  host.ctx.timezone = next;
  host.render();
  try {
    const res = await api.setUiPrefs({ timezone: next });
    host.ctx.timezone = res.timezone;
    setTimezonePref(res.timezone);
  } catch { /* fallback persists in localStorage */ }
}

export async function setLocaleOp(host: ToolsHost, code: string): Promise<void> {
  const active = setLocale(code);
  host.ctx.locale = active;
  host.render();
  try {
    const res = await api.setUiPrefs({ locale: active });
    if (res.locale) {
      host.ctx.locale = setLocale(res.locale);
      host.render();
    }
  } catch { /* persists in localStorage */ }
}

export async function importCustomLocaleOp(host: ToolsHost, jsonText: string): Promise<void> {
  try {
    const pack = importCustomLocaleJson(jsonText);
    host.ctx.locale = pack.code;
    host.flash("ok", `Loaded language "${pack.nativeName}" (${pack.code}).`);
    host.render();
    await api.setUiPrefs({ locale: pack.code, customLocales: exportCustomLocalesMap() }).catch(() => {});
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

export async function saveIdentityOp(host: ToolsHost, input: IdentityProfileInput, id?: string): Promise<void> {
  const saved = await api.saveIdentityProfile(input, id);
  host.ctx.identities = await api.listIdentityProfiles().catch(() => host.ctx.identities);
  host.flash("ok", `Saved ${saved.kind.toUpperCase()} identity "${saved.name}".`);
  host.renderBody();
}

export async function deleteIdentityOp(host: ToolsHost, id: string, name: string): Promise<void> {
  try {
    await api.deleteIdentityProfile(id);
    host.ctx.identities = await api.listIdentityProfiles().catch(() => host.ctx.identities);
    host.flash("ok", `Deleted identity "${name}".`);
    host.renderBody();
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

export async function exportWorkspaceBackupOp(host: ToolsHost, sections?: BackupSections): Promise<void> {
  host.ctx.backupBusy = true;
  host.renderBody();
  try {
    const doc = await api.exportWorkspaceBackup(sections);
    const date = new Date().toISOString().slice(0, 10);
    triggerTextDownload(`sshbay-workspace-backup-${date}.json`, JSON.stringify(doc, null, 2), "application/json");
    host.flash("ok", t("backup.exportedOk"));
  } catch (err) {
    host.flash("err", errMsg(err), err);
  } finally {
    host.ctx.backupBusy = false;
    host.renderBody();
  }
}

export async function importWorkspaceBackupOp(
  host: ToolsHost,
  jsonText: string,
  sections?: BackupSections,
  conflictMode: "skip" | "update" = "skip",
): Promise<void> {
  host.ctx.backupBusy = true;
  host.renderBody();
  try {
    const payload: unknown = JSON.parse(jsonText);
    const res = await api.importWorkspaceBackup(payload, sections, conflictMode);
    host.ctx.lastBackupImport = res;
    await Promise.all([
      host.loadFleet(),
      loadAssetsStateOp(host.ctx),
      host.loadSettings(),
      host.loadWorkspacePrefs ? host.loadWorkspacePrefs() : Promise.resolve(),
    ]);
    const parts = [
      t("backup.importServers", { count: res.serversImported }),
      t("backup.importPresets", { count: res.presetsImported }),
    ];
    if (typeof res.rdpProfilesImported === "number") parts.push(t("backup.importRdp", { count: res.rdpProfilesImported }));
    const assetCount = (res.assetsImported ?? 0) + (res.assetsUpdated ?? 0);
    if (assetCount > 0) parts.push(t("backup.importAssets", { count: assetCount }));
    host.flash("ok", t("backup.importedOk", { summary: parts.join(", ") }));
  } catch (err) {
    host.flash("err", errMsg(err), err);
  } finally {
    host.ctx.backupBusy = false;
    host.renderBody();
  }
}

export async function toggleAutoUpdateOp(host: ToolsHost, enabled: boolean): Promise<void> {
  try {
    host.ctx.updateSettings = await api.setUpdateSettings(enabled);
    host.flash("ok", enabled ? "Startup update check enabled (opt-in)." : "Startup update check turned off.");
    host.renderBody();
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

export async function checkUpdateOp(host: ToolsHost, silentIfCurrent = false): Promise<void> {
  host.ctx.updateChecking = true;
  host.renderBody();
  try {
    const res = await api.checkAppUpdate();
    host.ctx.updateResult = res;
    if (res.available) {
      host.flash("warn", `SSHBay v${res.latestVersion} is available. Review & install under Settings → Application updates.`);
    } else if (!silentIfCurrent) {
      host.flash(res.status === "up-to-date" ? "ok" : "warn", res.detail);
    }
  } catch (err) {
    if (!silentIfCurrent) host.flash("err", errMsg(err), err);
  } finally {
    host.ctx.updateChecking = false;
    host.renderBody();
  }
}

export async function exportSnippetsCatalogOp(
  flash: ToolsHost["flash"],
): Promise<void> {
  try {
    const doc = await api.exportSnippetsCatalog();
    const date = new Date().toISOString().slice(0, 10);
    triggerTextDownload(`sshbay-snippets-${date}.json`, JSON.stringify(doc, null, 2), "application/json");
    flash("ok", "Exported snippets catalog JSON.");
  } catch (err) {
    flash("err", errMsg(err), err);
  }
}

export async function importSnippetsCatalogOp(
  jsonText: string,
  reloadSnippets: () => Promise<void>,
  flash: ToolsHost["flash"],
): Promise<void> {
  try {
    const res = await api.importSnippetsCatalog(JSON.parse(jsonText), "skip");
    await reloadSnippets();
    flash("ok", `Imported ${res.snippetsImported} snippet(s).`);
  } catch (err) {
    flash("err", errMsg(err), err);
  }
}

export async function togglePreferProgramFilesOpenSshOp(host: ToolsHost, enabled: boolean): Promise<void> {
  try {
    const prefs = await api.setUiPrefs({ preferProgramFilesOpenSsh: enabled });
    host.ctx.preferProgramFilesOpenSsh = Boolean(prefs.preferProgramFilesOpenSsh ?? enabled);
    const kex = await api.getSshClientKexInfo().catch(() => null);
    if (kex && typeof kex.clientPath === "string") host.ctx.clientKex = kex;
    host.flash(
      "ok",
      host.ctx.preferProgramFilesOpenSsh
        ? "Preferring Microsoft-signed %ProgramFiles%\\OpenSSH when verified."
        : "Using Windows inbox System32\\OpenSSH.",
    );
    host.renderBody();
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

export async function installUpdateOp(host: ToolsHost): Promise<void> {
  host.ctx.updateInstalling = true;
  host.renderBody();
  try {
    await api.installAppUpdate();
    host.flash("ok", "Downloading verified update and restarting SSHBay...");
  } catch (err) {
    host.flash("err", errMsg(err), err);
    host.ctx.updateInstalling = false;
    host.renderBody();
  }
}

export function buildSettingsRouteCallbacks(
  ctx: RouterContext,
  act: RouterActions,
  reloadPro: () => Promise<void>,
): SettingsCallbacks {
  const toolsHost: ToolsHost = {
    ctx,
    flash: act.flash,
    render: act.render,
    renderBody: act.renderBody,
    loadFleet: act.loadFleet,
    loadSettings: act.loadSettings,
    loadWorkspacePrefs: act.loadWorkspacePrefs,
  };
  return {
    onToggleWebAccess: async (enabled, port) => {
      try {
        ctx.webAccess = await api.setWebAccess(enabled, port);
        act.flash("ok", enabled ? `Web access enabled on 127.0.0.1:${ctx.webAccess.activePort}.` : "Web access turned off.");
        act.render();
      } catch (err) {
        act.flash("err", errMsg(err), err);
        await act.loadSettings();
        act.render();
      }
    },
    onRotateToken: async () => {
      try {
        ctx.webAccess = await api.rotateWebToken();
        act.flash("ok", "Web access token rotated. Existing browser tabs must re-open the new link.");
        act.renderBody();
      } catch (err) { act.flash("err", errMsg(err), err); }
    },
    onOpenInBrowser: async () => {
      try { await api.openWebInBrowser(); } catch (err) { act.flash("err", errMsg(err), err); }
    },
    onThemeChange: (t) => act.setTheme(t),
    onLayoutWidthChange: (mode) => act.setLayoutWidth(mode),
    onTimezoneChange: (tz) => setTimezoneOp(toolsHost, tz),
    onLocaleChange: (loc) => setLocaleOp(toolsHost, loc),
    onImportLocale: (txt) => importCustomLocaleOp(toolsHost, txt),
    onTogglePreferProgramFilesOpenSsh: (en) => togglePreferProgramFilesOpenSshOp(toolsHost, en),
    onToggleAutoUpdate: (en) => toggleAutoUpdateOp(toolsHost, en),
    onCheckUpdate: () => checkUpdateOp(toolsHost),
    onInstallUpdate: () => installUpdateOp(toolsHost),
    onExportBackup: (sec) => exportWorkspaceBackupOp(toolsHost, sec),
    onImportBackup: (txt, sec, mode) => importWorkspaceBackupOp(toolsHost, txt, sec, mode),
    onSaveIdentity: (input, id) => saveIdentityOp(toolsHost, input, id),
    onDeleteIdentity: (id, name) => deleteIdentityOp(toolsHost, id, name),
    onSaveThresholds: async (next) => {
      try {
        ctx.thresholds = await api.setThresholds(next);
        act.flash("ok", `Alert thresholds saved (CPU ${ctx.thresholds.cpuPercent}% · RAM ${ctx.thresholds.memoryPercent}% · Disk ${ctx.thresholds.diskPercent}%).`);
        act.render();
      } catch (err) { act.flash("err", errMsg(err), err); }
    },
    onExplorePro: () => act.navigate("pro"),
    onOpenProUrl: act.openProUrl,
    onActivateLicense: async (key) => {
      ctx.proStatus = await api.proActivateLicense(key);
      await Promise.all([reloadPro(), act.loadSettings()]);
      act.flash("ok", "SSHBay Pro license activated.");
      act.render();
    },
    onDeactivateLicense: async () => {
      ctx.proStatus = await api.proDeactivateLicense();
      ctx.proWebhooks = [];
      if (ctx.metricRange === "30d" || ctx.metricRange === "90d") ctx.metricRange = "1h";
      await act.loadSettings();
      act.flash("ok", "SSHBay Pro license deactivated.");
      act.render();
    },
    onAddWebhook: async (name, provider, url, chatId, secret) => {
      await api.proAddWebhook(name, provider, url, chatId, secret);
      ctx.proWebhooks = await api.proListWebhooks();
      act.flash("ok", `Added webhook "${name}".`);
      act.renderBody();
    },
    onToggleWebhook: async (id, enabled) => {
      await api.proToggleWebhook(id, enabled);
      ctx.proWebhooks = await api.proListWebhooks();
      act.renderBody();
    },
    onTestWebhook: async (id) => {
      const updated = await api.proTestWebhook(id);
      ctx.proWebhooks = ctx.proWebhooks.map((w) => (w.id === id ? updated : w));
      act.flash(updated.lastStatus === "ok" ? "ok" : "err", `Test sent to "${updated.name}" (${updated.lastDetail ?? "OK"}).`);
      act.renderBody();
    },
    onDeleteWebhook: async (id) => {
      await api.proDeleteWebhook(id);
      ctx.proWebhooks = await api.proListWebhooks();
      act.flash("ok", "Webhook removed.");
      act.renderBody();
    },
    onExportAudit: async (format) => {
      try {
        const res = await api.proExportAudit(format);
        ctx.proLastExport = res;
        triggerTextDownload(res.filename, res.content, format === "json" ? "application/json" : "text/csv");
        act.flash("ok", `Exported ${res.operationCount} operations (${res.filename}).`);
        act.renderBody();
      } catch (err) { act.flash("err", errMsg(err), err); }
    },
  };
}
