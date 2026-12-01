import { el, formatAge, icon, statusPill } from "../dom";
import type { AuditExportResult, ProStatus, ProWebhook } from "../types";

export interface ProSettingsCallbacks {
  onActivateLicense: (key: string) => Promise<void>;
  onDeactivateLicense: () => Promise<void>;
  onAddWebhook: (name: string, provider: ProWebhook["provider"], url: string, chatId: string, secret: string) => Promise<void>;
  onToggleWebhook: (id: string, enabled: boolean) => Promise<void>;
  onTestWebhook: (id: string) => Promise<void>;
  onDeleteWebhook: (id: string) => Promise<void>;
  onExportAudit: (format: "json" | "csv") => Promise<void>;
}

export function renderProSettingsSections(
  status: ProStatus,
  webhooks: ProWebhook[],
  lastExport: AuditExportResult | null,
  cb: ProSettingsCallbacks,
): HTMLElement[] {
  return [
    renderLicenseGroup(status, cb),
    renderWebhooksGroup(status.licensed, webhooks, cb),
    renderAuditGroup(status.licensed, lastExport, cb),
  ];
}

function renderLicenseGroup(status: ProStatus, cb: ProSettingsCallbacks): HTMLElement {
  const keyIn = el("input", {
    className: "input",
    type: "text",
    placeholder: "SBPRO1.<payload>.<signature>",
    "aria-label": "SSHBay Pro license key",
    style: "flex:1;min-width:240px;font-family:var(--mono);",
  });
  const licErr = el("div", { className: "banner err", role: "alert", hidden: true, style: "margin:0 16px 12px;" });
  const guard = async (job: () => Promise<void>) => {
    licErr.hidden = true;
    try { await job(); } catch (e) { licErr.textContent = e instanceof Error ? e.message : String(e); licErr.hidden = false; }
  };

  const summary = status.licensed
    ? `${status.tier?.toUpperCase() ?? "PRO"} · ${status.email ?? "Licensed"} · ${status.retentionDays}-day rollup retention${status.expiresAt ? ` · Updates until ${status.expiresAt.slice(0, 10)}` : ""}`
    : "Enter an offline signed SBPRO1 license key to unlock extended rollup retention, alert webhooks, and signed audit exports.";
  const statusNoteBanner = !status.licensed && status.statusNote
    ? el("div", { className: "banner warn", role: "status", style: "margin:0 16px 12px;" }, status.statusNote)
    : null;

  return el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, "SSHBay Pro License"),
    el(
      "div",
      { className: "settings-row" },
      el("div", { className: "settings-meta" }, el("strong", null, status.licensed ? "License active" : "Unlicensed"), el("small", null, summary)),
      statusPill(status.licensed ? "ok" : "muted", status.licensed ? "Active" : "Free Core"),
    ),
    statusNoteBanner,
    status.licensed
      ? el(
          "div",
          { className: "settings-row" },
          el("div", { className: "settings-meta" }, el("strong", null, "Manage license"), el("small", null, `License ID: ${status.licenseId ?? "Unknown"}`)),
          el("button", { type: "button", className: "btn danger sm", onClick: () => { void guard(() => cb.onDeactivateLicense()); } }, "Deactivate license"),
        )
      : el(
          "form",
          {
            className: "settings-row",
            onSubmit: async (ev: Event) => {
              ev.preventDefault();
              await guard(async () => { await cb.onActivateLicense(keyIn.value.trim()); keyIn.value = ""; });
            },
          },
          keyIn,
          el("button", { type: "submit", className: "btn primary sm" }, "Activate license"),
        ),
    licErr,
  );
}

function renderWebhooksGroup(licensed: boolean, webhooks: ProWebhook[], cb: ProSettingsCallbacks): HTMLElement {
  const err = el("div", { className: "banner err", role: "alert", hidden: true, style: "margin:10px 16px;" });
  const guard = async (job: () => Promise<void>): Promise<boolean> => {
    err.hidden = true;
    try { await job(); return true; }
    catch (e) { err.textContent = e instanceof Error ? e.message : String(e); err.hidden = false; return false; }
  };

  const nameIn = el("input", { className: "input", placeholder: "Name (e.g. Ops Discord)", "aria-label": "Webhook name", maxLength: 60, disabled: !licensed });
  const providerIn = el(
    "select",
    { className: "select", "aria-label": "Webhook provider", disabled: !licensed },
    ...(["discord", "slack", "telegram", "ntfy", "generic"] as const).map((p) =>
      el("option", { value: p }, p === "ntfy" ? "ntfy" : p.charAt(0).toUpperCase() + p.slice(1)),
    ),
  );
  const urlIn = el("input", { className: "input", type: "url", placeholder: "https://...", "aria-label": "Webhook HTTPS URL", disabled: !licensed });
  const chatIn = el("input", { className: "input", placeholder: "Telegram chat ID (if Telegram)", "aria-label": "Telegram chat ID", disabled: !licensed });
  const secretIn = el("input", { className: "input", type: "password", placeholder: "HMAC secret (Generic optional)", "aria-label": "Webhook signing secret", disabled: !licensed });

  const table = webhooks.length > 0
    ? el(
        "div",
        { className: "table-wrap", style: "padding:0 16px 8px;" },
        el(
          "table",
          { className: "data-table" },
          el("thead", null, el("tr", null, ...["Name", "Provider", "Endpoint", "Last delivery", ""].map((h) => el("th", null, h)))),
          el(
            "tbody",
            null,
            ...webhooks.map((w) =>
              el(
                "tr",
                null,
                el("td", null, el("strong", null, w.name)),
                el("td", null, w.provider),
                el("td", null, el("code", null, w.maskedUrl)),
                el(
                  "td",
                  null,
                  w.lastStatus
                    ? statusPill(w.lastStatus === "ok" ? "ok" : "err", `${w.lastStatus.toUpperCase()} · ${w.lastDetail ?? ""}`)
                    : statusPill("muted", w.enabled ? "Ready" : "Paused"),
                  w.lastSentAt ? el("div", { className: "muted" }, formatAge(w.lastSentAt)) : null,
                ),
                el(
                  "td",
                  null,
                  el(
                    "div",
                    { className: "row-actions" },
                    el("button", { type: "button", className: "btn sm", disabled: !licensed, "aria-label": `Test webhook ${w.name}`, onClick: () => { void guard(() => cb.onTestWebhook(w.id)); } }, "Test"),
                    el("button", { type: "button", className: "btn ghost sm", disabled: !licensed, "aria-label": `${w.enabled ? "Pause" : "Enable"} webhook ${w.name}`, onClick: () => { void guard(() => cb.onToggleWebhook(w.id, !w.enabled)); } }, w.enabled ? "Pause" : "Enable"),
                    el("button", { type: "button", className: "btn ghost sm", disabled: !licensed, "aria-label": `Delete webhook ${w.name}`, onClick: () => { void guard(() => cb.onDeleteWebhook(w.id)); } }, "Delete"),
                  ),
                ),
              ),
            ),
          ),
        ),
      )
    : el("div", { className: "settings-row" }, el("small", { className: "muted" }, licensed ? "No external alert webhooks configured yet." : "Activate an SSHBay Pro license above to add Discord, Slack, Telegram, ntfy, or HMAC-signed webhooks."));

  return el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, "External alert webhooks"),
    table,
    el(
      "form",
      {
        className: "settings-row",
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          if (await guard(() => cb.onAddWebhook(nameIn.value.trim(), providerIn.value as ProWebhook["provider"], urlIn.value.trim(), chatIn.value.trim(), secretIn.value))) {
            nameIn.value = "";
            urlIn.value = "";
            chatIn.value = "";
            secretIn.value = "";
          }
        },
      },
      el("div", { className: "row-actions", style: "width:100%;" }, nameIn, providerIn, urlIn, chatIn, secretIn, el("button", { type: "submit", className: "btn sm", disabled: !licensed }, icon("plus", 14), "Add webhook")),
    ),
    err,
  );
}

function renderAuditGroup(licensed: boolean, lastExport: AuditExportResult | null, cb: ProSettingsCallbacks): HTMLElement {
  return el(
    "section",
    { className: "settings-group" },
    el("div", { className: "settings-group-title" }, "Signed audit export"),
    el(
      "div",
      { className: "settings-row" },
      el(
        "div",
        { className: "settings-meta" },
        el("strong", null, "Operation audit log (JSON / CSV)"),
        el("small", null, lastExport ? `Latest: ${lastExport.filename} · ${lastExport.operationCount} operations · SHA-256 ${lastExport.sha256.slice(0, 16)}…` : "Exports guided operation history with a canonical SHA-256 integrity digest."),
      ),
      el(
        "div",
        { className: "settings-ctrl" },
        el("button", { type: "button", className: "btn sm", disabled: !licensed, onClick: () => { void cb.onExportAudit("json"); } }, "Export JSON"),
        el("button", { type: "button", className: "btn sm", disabled: !licensed, onClick: () => { void cb.onExportAudit("csv"); } }, "Export CSV"),
      ),
    ),
  );
}
