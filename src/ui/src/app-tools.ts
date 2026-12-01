import { api, errMsg } from "./app-actions";
import { setTimezonePref } from "./dom";
import { importCustomLocaleJson, setLocale } from "./i18n";
import type { RouterContext } from "./view-router";
import type { TimezonePref } from "./types";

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
    await api.setUiPrefs({ locale: pack.code }).catch(() => {});
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}

export async function exportWorkspaceBackupOp(host: ToolsHost): Promise<void> {
  host.ctx.backupBusy = true;
  host.renderBody();
  try {
    const doc = await api.exportWorkspaceBackup();
    const date = new Date().toISOString().slice(0, 10);
    triggerTextDownload(`sshbay-workspace-backup-${date}.json`, JSON.stringify(doc, null, 2), "application/json");
    host.flash("ok", "Exported secret-free workspace backup JSON.");
  } catch (err) {
    host.flash("err", errMsg(err), err);
  } finally {
    host.ctx.backupBusy = false;
    host.renderBody();
  }
}

export async function importWorkspaceBackupOp(host: ToolsHost, jsonText: string): Promise<void> {
  host.ctx.backupBusy = true;
  host.renderBody();
  try {
    const payload: unknown = JSON.parse(jsonText);
    const res = await api.importWorkspaceBackup(payload);
    host.ctx.lastBackupImport = res;
    await Promise.all([
      host.loadFleet(),
      host.loadSettings(),
      host.loadWorkspacePrefs ? host.loadWorkspacePrefs() : Promise.resolve(),
    ]);
    const rdpPart = typeof res.rdpProfilesImported === "number" ? `, ${res.rdpProfilesImported} RDP profile(s)` : "";
    host.flash("ok", `Backup imported (${res.serversImported} server(s), ${res.presetsImported} preset(s)${rdpPart}).`);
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
