import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const token = "c".repeat(64);
const serverId = "30000000-0000-4000-8000-000000000001";

async function mountStaticAndApi(page, handler) {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  await page.route("http://127.0.0.1:47326/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      const res = await handler(body.cmd, body.args ?? {});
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

function bastionSnapshot() {
  const now = new Date().toISOString();
  return {
    profile: {
      id: serverId,
      displayName: "EU Bastion",
      alias: "bastion-eu",
      generation: 1,
      policyRevision: 1,
      access: { view: true, guidedActions: false, interactiveShell: true },
      target: { hostKey: "SHA256:" + "B".repeat(43), machineId: "d".repeat(32), account: "ops", endpoint: "203.0.113.55:22" },
    },
    connection: {
      state: "connected",
      revision: "rev-rdp",
      hostKey: "SHA256:" + "B".repeat(43),
      account: "ops",
      endpoint: "203.0.113.55:22",
      diagnostic: null,
      diagnosticDetail: null,
    },
    metrics: null,
    workloads: null,
    updates: null,
    cpuHistory: [],
    memoryHistory: [],
    diskHistory: [],
    errors: {},
  };
}

test("OS-13: native RDP profiles (bastion -L and direct), 1-click launch/focus/disconnect, palette, activity log, and Dark/Light WCAG AA", async ({ page }) => {
  const snap = bastionSnapshot();
  const calls = [];
  const profiles = [];
  let sessions = [];
  let operations = [];
  let nextId = 1;

  await mountStaticAndApi(page, (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "list_fleet") return [snap];
    if (cmd === "discover_ssh_hosts" || cmd === "list_snippets" || cmd === "list_terminals" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "get_extensions" || cmd === "list_detached_panes" || cmd === "list_log_streams" || cmd === "list_identity_profiles") return [];
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47326, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
    if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.0", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en" };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.0", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations };
    if (cmd === "get_host_diagnostics") return { observedAt: new Date().toISOString(), firewall: "Status: active", ports: [], topProcesses: [], sessions: [], containerStats: [] };
    if (cmd === "list_rdp_profiles") return profiles;
    if (cmd === "list_rdp_sessions") return sessions;
    if (cmd === "save_rdp_profile") {
      const now = new Date().toISOString();
      const item = {
        id: args.id ?? `rdp-${nextId++}`,
        name: args.name,
        bastionServerId: args.bastionServerId ?? null,
        targetHost: args.targetHost,
        targetPort: args.targetPort ?? 3389,
        localPort: args.localPort ?? 0,
        username: args.username ?? null,
        domain: args.domain ?? null,
        screenMode: args.screenMode ?? "windowed",
        width: args.width ?? 1600,
        height: args.height ?? 900,
        resizeMode: args.resizeMode ?? "dynamic",
        colorDepth: args.colorDepth ?? 32,
        scaleFactor: args.scaleFactor ?? 0,
        authLevel: args.authLevel ?? 2,
        restrictedAdmin: Boolean(args.restrictedAdmin),
        adminSession: Boolean(args.adminSession),
        clipboard: args.clipboard !== false,
        audioPlayback: args.audioPlayback ?? "off",
        microphone: Boolean(args.microphone),
        printers: Boolean(args.printers),
        smartcards: Boolean(args.smartcards),
        keyboardHook: args.keyboardHook ?? "fullscreen",
        driveRedirection: Boolean(args.driveRedirection),
        experienceProfile: args.experienceProfile ?? "auto",
        autoReconnect: Boolean(args.autoReconnect),
        notes: args.notes ?? null,
        identityProfileId: args.identityProfileId ?? null,
        createdAt: now,
        updatedAt: now,
      };
      const idx = profiles.findIndex((p) => p.id === item.id);
      if (idx >= 0) profiles[idx] = item;
      else profiles.push(item);
      return item;
    }
    if (cmd === "delete_rdp_profile") {
      const idx = profiles.findIndex((p) => p.id === args.id);
      if (idx >= 0) profiles.splice(idx, 1);
      sessions = sessions.filter((s) => s.profileId !== args.id);
      return { deleted: true };
    }
    if (cmd === "launch_rdp_session") {
      const p = profiles.find((x) => x.id === args.profileId);
      const now = new Date().toISOString();
      const sess = {
        sessionId: `rsess-${p.id}`,
        profileId: p.id,
        profileName: p.name,
        bastionServerId: p.bastionServerId,
        bastionName: p.bastionServerId ? snap.profile.displayName : null,
        connectAddress: p.bastionServerId ? "127.0.0.1:13389" : `${p.targetHost}:${p.targetPort}`,
        targetHost: p.targetHost,
        targetPort: p.targetPort,
        localPort: p.bastionServerId ? 13389 : null,
        tunnelId: p.bastionServerId ? "tun-rdp-1" : null,
        pid: 4820,
        startedAt: now,
      };
      sessions = [sess];
      operations = [
        {
          id: `rdp-${sess.sessionId}`,
          planId: `rdp-plan-${sess.sessionId}`,
          serverId,
          generation: 1,
          policyRevision: 1,
          displayName: snap.profile.displayName,
          alias: snap.profile.alias,
          endpoint: sess.connectAddress,
          account: p.username ?? "CredSSP",
          hostKey: snap.profile.target.hostKey,
          kind: "rdpSession",
          targets: [`${p.name} (${p.targetHost}:${p.targetPort})`],
          status: "running",
          updatedAt: now,
          events: [{ status: "running", occurredAt: now, detail: "Started native RDP over pinned SSH -L tunnel 127.0.0.1:13389 -> 10.0.1.25:3389 (strict NLA/TLS)." }],
        },
      ];
      return sess;
    }
    if (cmd === "focus_rdp_session") return { focused: true };
    if (cmd === "disconnect_rdp_session") {
      sessions = [];
      if (operations[0]) {
        const now = new Date().toISOString();
        operations[0] = {
          ...operations[0],
          status: "succeeded",
          updatedAt: now,
          events: [
            ...operations[0].events,
            { status: "succeeded", occurredAt: now, detail: "Disconnected from SSHBay; ephemeral .rdp removed and SSH tunnel closed." },
          ],
        };
      }
      return { disconnected: true };
    }
    return {};
  });

  await page.goto(`http://127.0.0.1:47326/#token=${token}`);
  await expect(page.getByText("Remote Desktop (RDP & SSH -L) (0)")).toBeVisible();

  // 1. Create a Direct RDP profile right from Fleet Overview and prove zero password inputs exist.
  await page.getByRole("button", { name: "New RDP profile" }).click();
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await page.getByLabel("RDP profile name").fill("Direct-Win-Lab");
  await page.getByLabel("Target RDP host").fill("10.0.2.50");
  await page.getByRole("button", { name: "Save RDP profile" }).click();
  await expect(page.getByText("Direct-Win-Lab", { exact: true })).toBeVisible();

  // 2. Navigate to Network & tunnels on EU Bastion and create a 1-click SSH -L bastion RDP profile.
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await page.getByRole("navigation").getByRole("button", { name: "Network & tunnels", exact: true }).click();
  await page.getByRole("button", { name: "New RDP profile" }).click();
  await page.getByLabel("RDP profile name").fill("Win-SQL-01");
  await page.getByLabel("Target RDP host").fill("10.0.1.25");
  await page.getByLabel("RDP username").fill("Administrator");
  await page.getByLabel("RDP domain").fill("CORP");
  await page.getByRole("button", { name: "Save RDP profile" }).click();
  await expect(page.getByText("Win-SQL-01", { exact: true })).toBeVisible();
  await expect(page.getByText("CORP\\Administrator", { exact: true })).toBeVisible();

  // 3. 1-click Launch RDP -> verifies active session row, Focus, and Dark + Light WCAG 2.2 AA compliance.
  await page.getByRole("button", { name: "Launch RDP Win-SQL-01" }).click();
  await expect(page.getByText("127.0.0.1:13389 -> 10.0.1.25:3389", { exact: true })).toBeVisible();
  await expect(page.getByText("Active (PID 4820)", { exact: true })).toBeVisible();

  const axeDark = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeDark.violations).toEqual([]);
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "light"));
  await page.waitForTimeout(250);
  const axeLight = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeLight.violations).toEqual([]);
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "dark"));

  await page.getByRole("button", { name: "Focus RDP Win-SQL-01" }).first().click();
  expect(calls.some((c) => c.cmd === "focus_rdp_session" && c.args.sessionId === "rsess-rdp-2")).toBe(true);

  await page.getByRole("button", { name: "Disconnect RDP Win-SQL-01" }).click();
  expect(calls.some((c) => c.cmd === "disconnect_rdp_session" && c.args.sessionId === "rsess-rdp-2")).toBe(true);

  // 4. Activity view records the RDP session launch & teardown cleanly.
  await page.getByRole("navigation").getByRole("button", { name: "Activity", exact: true }).click();
  await expect(page.getByText("RDP session: Win-SQL-01 (10.0.1.25:3389)")).toBeVisible();
  await expect(page.getByText(/ephemeral \.rdp removed and SSH tunnel closed/)).toBeVisible();

  // 5. Command Palette (Ctrl+K) exposes Launch RDP entries.
  await page.getByRole("button", { name: "Ctrl+K" }).click();
  await expect(page.getByText("Launch RDP: Win-SQL-01")).toBeVisible();
  await page.keyboard.press("Escape");

  // 6. SSHBay Pro comparison table accurately lists OS-13 as implemented (no longer "Planned:") while PRO-16 stays Planned.
  await page.getByRole("button", { name: /SSHBay Pro/ }).click();
  const proTable = page.locator("table.data-table").first();
  await expect(proTable).toContainText("Native RDP launcher & 1-click RDP-over-SSH tunnel (-L)");
  await expect(proTable).not.toContainText("Planned: Native RDP launcher");
  await expect(proTable).toContainText("PRO-16");
});
