import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const origin = "http://127.0.0.1:47369";
const distDir = fileURLToPath(new URL("../../src/ui/dist", import.meta.url));
const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const webToken = "e".repeat(64);

async function mountMockApp(page, handleInvoke) {
  await page.route(`${origin}/**`, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      const result = await handleInvoke(body.cmd, body.args ?? {});
      if (result && result.__error) {
        return route.fulfill({ status: result.status ?? 400, json: { code: result.code, message: result.message } });
      }
      return route.fulfill({ json: result ?? null });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html")
      ? "text/html"
      : rel.endsWith(".js")
        ? "application/javascript"
        : rel.endsWith(".svg")
          ? "image/svg+xml"
          : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });
}

async function installDesktopShim(page) {
  await page.addInitScript(() => {
    let nextId = 1;
    window.__LAST_CLIPBOARD__ = "";
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: async (text) => { window.__LAST_CLIPBOARD__ = String(text); } },
    });
    window.__TAURI_INTERNALS__ = {
      transformCallback: () => nextId++,
      unregisterCallback: () => {},
      invoke: async (tauriCmd, payload) => {
        if (tauriCmd === "plugin:event|listen") return payload.handler;
        if (tauriCmd === "plugin:event|unlisten") return null;
        if (tauriCmd !== "invoke_cmd") return 1;
        const r = await fetch("/api/invoke", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const d = await r.json();
        if (!r.ok) throw d;
        return d;
      },
    };
  });
}

async function setTheme(page, theme) {
  await page.evaluate(async (th) => {
    document.documentElement.setAttribute("data-theme", th);
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    await Promise.all(
      document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished.catch(() => null)),
    );
  }, theme);
}

function makeBaseHandler(autoState) {
  return async (cmd, args) => {
    switch (cmd) {
      case "list_fleet": return [];
      case "discover_ssh_hosts": return [];
      case "list_assets": return [];
      case "list_asset_suggestions": return [];
      case "list_rdp_profiles": return [];
      case "list_rdp_sessions": return [];
      case "list_identity_profiles": return [];
      case "list_tunnels": return [];
      case "list_tunnel_presets": return [];
      case "list_detached_panes": return [];
      case "list_log_streams": return [];
      case "list_snippets": return [];
      case "list_server_tags": return {};
      case "list_schema_backups": return [];
      case "get_alert_thresholds": return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      case "get_retention": return { minuteBuckets: 0, operations: 0, maxMetricDays: 7, maxOperationDays: 30 };
      case "get_web_access": return { enabled: false, configuredPort: 47323, url: null, token: null };
      case "get_edition_info": return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.4", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      case "get_extensions": return [];
      case "get_ui_prefs": return { theme: "dark", locale: autoState.locale ?? "en", timezone: "local", layoutWidth: "standard", preferProgramFilesOpenSsh: false, commanderClassicTab: false };
      case "get_update_settings": return { enabled: false, channel: "stable", autoCheck: false };
      case "get_ssh_client_kex_info": return { version: "OpenSSH_9.8", supportsMlKem: true, activeSource: "system32", activeSshPath: "C:\\Windows\\System32\\OpenSSH\\ssh.exe", preferProgramFiles: false, programFilesVerified: false, verificationDetail: "ok" };
      case "get_openssh_config_sync_status": return { dropInPath: "C:\\Users\\test\\.ssh\\sshbay.conf", dropInExists: false, includePresent: false, externalModified: false, syncedAliases: [], directServerCount: 0, wslNote: "Windows OpenSSH only" };
      case "automation_get_status": return autoState.status;
      case "automation_set_config":
        autoState.status = { ...autoState.status, enabled: Boolean(args.enabled), pipeListening: Boolean(args.enabled), config: { ...autoState.status.config, enabled: Boolean(args.enabled) } };
        return autoState.status;
      case "automation_list_clients": return { clients: autoState.clients };
      case "automation_start_pairing": {
        const pairing = {
          pairingId: "pair-1",
          clientKind: "cli",
          clientSlug: args.slug,
          label: args.label,
          scopes: args.scopes,
          requireSessionPrompt: false,
          expiresAt: "2026-12-07T13:00:00Z",
          remainingAttempts: 5,
        };
        autoState.status = { ...autoState.status, pendingPairing: pairing };
        return { pairing, pairingCode: "sbp_0123456789abcdef0123456789abcdef" };
      }
      case "automation_cancel_pairing":
        autoState.status = { ...autoState.status, pendingPairing: null };
        return autoState.status;
      case "automation_issue_script_token": {
        const created = {
          id: "cli-script-1",
          slug: args.slug,
          label: args.label,
          kind: "cli",
          scopes: args.scopes,
          allowedAssetIds: [],
          allowedTags: args.allowedTags ?? [],
          requireSessionPrompt: false,
          rateLimitPerMin: 60,
          tokenFingerprint: "112233445566",
          createdAt: "2026-12-07T12:00:00Z",
          lastUsedAt: null,
          expiresAt: "2026-12-07T13:00:00Z",
          revokedAt: null,
          active: true,
        };
        autoState.clients = [...autoState.clients, created];
        return { client: created, token: "sba_v1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
      }
      case "automation_revoke_client":
        autoState.clients = autoState.clients.map((c) => c.id === args.clientId ? { ...c, active: false, revokedAt: "2026-12-07T12:00:00Z" } : c);
        return autoState.clients.find((c) => c.id === args.clientId);
      case "automation_delete_client":
        autoState.clients = autoState.clients.filter((c) => c.id !== args.clientId);
        return { deleted: true };
      case "automation_verify_unlock":
        autoState.status = { ...autoState.status, workstationLocked: false };
        return autoState.status;
      case "automation_list_audit": return { entries: autoState.audit };
      case "automation_clear_audit":
        autoState.audit = [];
        return { cleared: true };
      default: return null;
    }
  };
}

test("Desktop #settings-automation enables IPC, starts pairing, revokes clients, and passes WCAG 2.2 AA", async ({ page }) => {
  await installDesktopShim(page);
  const autoState = {
    status: {
      enabled: false,
      pipeListening: false,
      ready: true,
      workstationLocked: false,
      shuttingDown: false,
      lifecycleEpoch: 1,
      pipeName: "\\\\.\\pipe\\sshbay-automation-v1-0123456789abcdef",
      activeClientCount: 1,
      pendingPairing: null,
      config: { enabled: false, allowProMcp: false, defaultRateLimitPerMin: 60, maxConcurrentRequestsPerClient: 4, auditRetentionDays: 90, updatedAt: "" },
    },
    clients: [{
      id: "cli-1",
      slug: "workstation",
      label: "Workstation CLI",
      kind: "cli",
      scopes: ["read:inventory", "read:status"],
      allowedAssetIds: [],
      allowedTags: ["staging"],
      requireSessionPrompt: false,
      rateLimitPerMin: 60,
      tokenFingerprint: "000000000000",
      createdAt: "2026-12-07T10:00:00Z",
      lastUsedAt: "2026-12-07T11:00:00Z",
      expiresAt: null,
      revokedAt: null,
      active: true,
    }],
    audit: [{
      id: "a-1",
      occurredAt: "2026-12-07T11:00:00Z",
      clientId: "cli-1",
      clientSlug: "workstation",
      clientKind: "cli",
      capability: "core.assets.list",
      outcome: "ok",
      errorCode: null,
      durationMs: 4,
      targetSummary: null,
      lifecycleEpoch: 1,
    }],
  };

  await mountMockApp(page, makeBaseHandler(autoState));
  await page.goto(origin);
  await page.getByRole("button", { name: /settings/i }).click();

  const card = page.locator("#settings-automation");
  await expect(card).toBeVisible();
  await expect(card).toContainText("Local CLI & Automation");
  await expect(card).toContainText("workstation");

  // Toggle automation ON.
  const toggle = card.getByRole("switch", { name: /Enable local Named Pipe automation/i });
  await expect(toggle).toHaveAttribute("aria-checked", "false");
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-checked", "true");

  // Start pairing modal, run axe on open dialog, and verify 60-second code appears.
  await card.getByRole("button", { name: /Pair CLI client/i }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  for (const theme of ["dark", "light"]) {
    await setTheme(page, theme);
    const dlgAxe = await new AxeBuilder({ page }).include("dialog.modal").withTags(AXE_TAGS).analyze();
    expect(dlgAxe.violations, `modal axe violations in ${theme}`).toEqual([]);
  }
  await dialog.getByRole("button", { name: /Pair CLI client/i }).click();
  await expect(card).toContainText("sbp_0123456789abcdef0123456789abcdef");

  // Issue script token and verify .banner.ok passes WCAG 2.2 AA in both themes.
  await card.getByRole("button", { name: /Issue script token/i }).click();
  const scriptDialog = page.getByRole("dialog");
  await expect(scriptDialog).toBeVisible();
  await scriptDialog.getByRole("button", { name: /Issue script token/i }).click();
  await expect(card).toContainText("sba_v1_");

  // Revoke existing client using accessible row-specific name, then Remove it.
  await card.getByRole("button", { name: /Revoke.*Workstation CLI/i }).click();
  await expect(card).toContainText("Revoked");
  await card.getByRole("button", { name: /Remove.*Workstation CLI/i }).click();
  await expect(card).not.toContainText("Workstation CLI");

  // Clear local automation activity log.
  await card.getByRole("button", { name: /Clear log/i }).click();
  await expect(card).toContainText("No local automation requests recorded yet.");

  // WCAG 2.2 AA check on full card (with active banners + rows) in dark & light themes.
  for (const theme of ["dark", "light"]) {
    await setTheme(page, theme);
    const axe = await new AxeBuilder({ page }).include("#settings-automation").withTags(AXE_TAGS).analyze();
    expect(axe.violations, `axe violations in ${theme}`).toEqual([]);
  }
});

test("Desktop #settings-automation supports Verify unlock and German (de) locale", async ({ page }) => {
  await installDesktopShim(page);
  const autoState = {
    locale: "de",
    status: {
      enabled: true,
      pipeListening: true,
      ready: true,
      workstationLocked: true,
      shuttingDown: false,
      lifecycleEpoch: 2,
      pipeName: "\\\\.\\pipe\\sshbay-automation-v1-0123456789abcdef",
      activeClientCount: 0,
      pendingPairing: null,
      config: { enabled: true, allowProMcp: false, defaultRateLimitPerMin: 60, maxConcurrentRequestsPerClient: 4, auditRetentionDays: 90, updatedAt: "" },
    },
    clients: [],
    audit: [],
  };

  await mountMockApp(page, makeBaseHandler(autoState));
  await page.goto(origin);
  await page.getByRole("button", { name: /einstellungen/i }).click();

  const card = page.locator("#settings-automation");
  await expect(card).toBeVisible();
  await expect(card).toContainText("Lokale CLI & Automatisierung");
  await expect(card).toContainText("Sitzung gesperrt");
  const verifyBtn = card.getByRole("button", { name: /Entsperrung prüfen/i });
  await expect(verifyBtn).toBeVisible();
  await verifyBtn.click();
  await expect(card).toContainText("Sitzung bestätigt");

  const axe = await new AxeBuilder({ page }).include("#settings-automation").withTags(AXE_TAGS).analyze();
  expect(axe.violations).toEqual([]);
});

test("Web Access renders #settings-automation as Desktop-only and passes WCAG 2.2 AA", async ({ page }) => {
  const autoState = { status: null, clients: [], audit: [] };
  await mountMockApp(page, makeBaseHandler(autoState));
  await page.goto(`${origin}/#token=${webToken}`);
  await page.getByRole("button", { name: /settings/i }).click();

  const card = page.locator("#settings-automation");
  await expect(card).toBeVisible();
  await expect(card).toContainText("Desktop only");
  await expect(card).toContainText("cannot be changed from browser Web Access");

  const axe = await new AxeBuilder({ page }).include("#settings-automation").withTags(AXE_TAGS).analyze();
  expect(axe.violations).toEqual([]);
});
