import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const token = "b".repeat(64);
const serverId = "20000000-0000-4000-8000-000000000001";

async function mountStaticAndApi(page, handler) {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  await page.route("http://127.0.0.1:47325/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      const res = handler(body.cmd, body.args ?? {});
      if (res && res.__error) {
        return route.fulfill({ status: res.status ?? 400, json: { code: res.code, message: res.message } });
      }
      return route.fulfill({ json: res });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });
}

function baseSnapshot() {
  const now = new Date().toISOString();
  return {
    profile: {
      id: serverId,
      displayName: "Wave2 Host",
      alias: "wave2-eu",
      generation: 1,
      policyRevision: 1,
      access: { view: true, guidedActions: true, interactiveShell: true },
      target: { hostKey: "SHA256:" + "A".repeat(43), machineId: "c".repeat(32), account: "ops", endpoint: "203.0.113.44:22" },
    },
    connection: {
      state: "connected",
      revision: "rev-1",
      hostKey: "SHA256:" + "A".repeat(43),
      account: "ops",
      endpoint: "203.0.113.44:22",
      diagnostic: null,
      diagnosticDetail: null,
    },
    metrics: {
      identity: { machineId: "c".repeat(32), bootId: "boot-2", account: "ops", hostname: "wave2-eu", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
      cpuPercent: 12, memoryPercent: 30, diskPercent: 25, uptimeSeconds: 90000,
      memoryTotalBytes: 8 * 1024 ** 3, memoryAvailableBytes: 5.5 * 1024 ** 3, load1: 0.2, cpus: 4, rebootRequired: false,
      cpuState: "fresh", memoryState: "fresh", diskState: "fresh", uptimeState: "fresh",
      disks: [{ mount: "/", totalBytes: 80 * 1024 ** 3, availableBytes: 60 * 1024 ** 3, usedPercent: 25, totalInodes: 5000000, availableInodes: 4900000, inodePercent: 2 }],
    },
    workloads: {
      identity: { machineId: "c".repeat(32), bootId: "boot-2", account: "ops", hostname: "wave2-eu", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
      systemdState: "fresh", dockerState: "fresh", pm2State: "unsupported",
      items: [{ id: "nginx.service", name: "nginx.service", kind: "systemd", owner: "Systemd", runtime: "running", health: "unconfigured", restarts: 0, guidedRestart: true, detail: "Allowlisted unit." }],
    },
    updates: {
      identity: { machineId: "c".repeat(32), bootId: "boot-2", account: "ops", hostname: "wave2-eu", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
      state: "fresh",
      indexUpdatedAt: new Date(Date.now() - 48 * 3600_000).toISOString(),
      automaticUpdates: "Timer active / enabled",
      constraints: "Candidate pin policy read.",
      items: [
        { name: "openssl", installed: "3.0.13-0ubuntu3.1", candidate: "3.0.13-0ubuntu3.4", category: "security", origin: "Ubuntu:noble-security", eligible: true, reason: "Security update." },
      ],
    },
    cpuHistory: [10, 12], memoryHistory: [30, 30], diskHistory: [25, 25], errors: {},
  };
}

test("Stage 2A (UX-08): actionable error guidance banners and Updates null-capabilities pre-check", async ({ page }) => {
  const snap = baseSnapshot();
  let nextPreviewError = null;
  let nextTunnelError = null;
  let nextConnectError = null;
  let capabilities = null;
  const calls = [];

  await mountStaticAndApi(page, (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "list_fleet") return [snap];
    if (cmd === "discover_ssh_hosts") return [];
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "list_snippets" || cmd === "list_terminals" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "get_extensions") return [];
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47325, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return { rawSampleHours: 24, minuteAggregateDays: 7, operationDays: 90, databaseBytes: 4096 };
    if (cmd === "get_edition_info") return { editionId: "open-source", editionName: "SSHBay Open Source", licenseName: "Apache-2.0", appVersion: "0.1.0", proWebsiteUrl: "https://sshbay.com/pro" };
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en" };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.0", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_server_detail") return { snapshot: snap, capabilities, operations: [] };
    if (cmd === "get_checks") return { revision: 1, endpoints: [], recovery: [] };
    if (cmd === "get_production_helper") return { installed: false, allowedServices: [], candidateServices: ["nginx.service"], aptRefresh: true, packageUpdate: true, maxPackagesPerOperation: 20, policyHash: null, distroId: "ubuntu", distroPretty: "Ubuntu 24.04 LTS", ubuntuSupported: true, setupCommand: "pwsh -File Install-UbuntuProductionActions.ps1" };
    if (cmd === "get_host_diagnostics") return { observedAt: new Date().toISOString(), firewall: "Status: active", ports: [], topProcesses: [], sessions: [], containerStats: [] };
    if (cmd === "preview_action" && nextPreviewError) return { __error: true, ...nextPreviewError };
    if (cmd === "start_tunnel" && nextTunnelError) return { __error: true, ...nextTunnelError };
    if (cmd === "refresh_server" && nextConnectError) return { __error: true, ...nextConnectError };
    if (cmd === "test_ssh_connection") {
      return { reachable: true, latencyMs: 11, resolvedAccount: "ops", resolvedEndpoint: "203.0.113.44:22", knownHostsStatus: "pinned", agentAvailable: true, agentKeyCount: 2, distroId: "ubuntu", distroPretty: "Ubuntu 24.04 LTS", ubuntuSupported: true, detail: "SSH handshake succeeded.", remediation: null };
    }
    return {};
  });

  await page.goto(`http://127.0.0.1:47325/#token=${token}`);
  await page.getByRole("button", { name: "Open", exact: true }).click();

  // 1. Updates view with capabilities === null blocks blind refresh/change and shows Setup helper
  await page.getByRole("button", { name: /^Updates/ }).first().click();
  await expect(page.getByRole("button", { name: "Review package list refresh" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Review package change/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Setup helper" }).first()).toBeVisible();
  await page.getByRole("button", { name: "Setup helper" }).first().click();
  await expect(page.locator("#helper-setup-card")).toBeVisible();

  // 2. Helper error -> "Open helper setup" + "Helper guide"
  nextPreviewError = { code: "actionHelperUnavailable", message: "Helper unavailable", status: 503 };
  await page.getByRole("button", { name: "Workloads", exact: true }).click();
  await page.locator("details.workload-row summary").first().click();
  await page.getByRole("button", { name: "Review restart" }).click();
  await expect(page.locator(".banner-guided")).toBeVisible();
  await expect(page.locator(".banner-guidance")).toContainText("Why?");
  await expect(page.locator(".banner-guidance")).toContainText("What to do:");
  await expect(page.getByRole("button", { name: "Open helper setup" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Helper guide" })).toBeVisible();
  const axeBanner = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeBanner.violations).toEqual([]);
  await page.getByRole("button", { name: "Helper guide" }).click();
  await expect(page.locator("dialog[open]")).toContainText("SSHBay Help & Guides");
  await page.locator("dialog[open]").getByRole("button", { name: "Close" }).first().click();

  // 3. Permission error -> "Open Access & checks" (workload row stays open via openIds)
  nextPreviewError = { code: "guidedDenied", message: "Guided actions disabled", status: 403 };
  await page.getByRole("button", { name: "Workloads", exact: true }).click();
  await page.getByRole("button", { name: "Review restart" }).click();
  await expect(page.getByRole("button", { name: "Open Access & checks" })).toBeVisible();

  // 4. Host key error -> "Test SSH & agent" + "SSH guide"
  nextConnectError = { code: "hostKeyMismatch", message: "Host key mismatch", status: 409 };
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByRole("button", { name: "Test SSH & agent", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "SSH guide", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Test SSH & agent", exact: true }).click();
  await expect(page.locator("dialog[open]")).toContainText("Verified OpenSSH handshake");
  await page.locator("dialog[open]").getByRole("button", { name: "Close" }).first().click();

  // 4b. SSH auth / timeout error -> "Test SSH & agent"
  nextConnectError = { code: "sshAuthFailed", message: "Permission denied (publickey)", status: 503 };
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByRole("button", { name: "Test SSH & agent", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "SSH guide", exact: true })).toHaveCount(0);

  // 5. Tunnel portBusy -> "Tunnel guide"
  nextTunnelError = { code: "portBusy", message: "Local port 15432 is busy", status: 409 };
  await page.getByRole("button", { name: "Network & tunnels", exact: true }).click();
  await page.getByLabel("Local port").fill("15432");
  await page.getByLabel("Remote port").fill("5432");
  await page.getByRole("button", { name: "Start tunnel" }).click();
  await expect(page.getByRole("button", { name: "Tunnel guide", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Tunnel guide", exact: true }).click();
  await expect(page.locator("dialog[open]")).toContainText("SSH tunnels (-L / -R / -D)");
});
