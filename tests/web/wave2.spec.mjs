import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const token = "b".repeat(64);
const serverId = "20000000-0000-4000-8000-000000000001";

function mockEditionInfo() {
  return {
    edition: "open-source",
    editionName: "SSHBay Open Source",
    license: "Apache-2.0",
    version: "0.1.0",
    proUrl: "https://sshbay.com/pro",
    isPlaceholderUrl: false,
  };
}

function mockRetentionStatus() {
  return {
    rawMetricHours: 24,
    minuteAggregateDays: 7,
    operationDays: 90,
    cleanupIntervalMinutes: 5,
    state: "ready",
    lastCleanupAt: new Date().toISOString(),
    rawSamples: 0,
    minuteBuckets: 12,
    walReclaimed: true,
    permanentReplayMarkers: true,
  };
}

async function mountStaticAndApi(page, handler) {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  await page.route("http://127.0.0.1:47325/**", async (route) => {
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

test("Stage 2A (UX-08): actionable error guidance for real Rust codes, modal focus restore, and Updates pre-check", async ({ page }) => {
  const snap = baseSnapshot();
  let nextPreviewError = null;
  let nextTunnelError = null;
  let nextConnectError = null;
  const capabilities = null;

  await mountStaticAndApi(page, (cmd) => {
    if (cmd === "list_fleet") return [snap];
    if (cmd === "discover_ssh_hosts") return [];
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "list_snippets" || cmd === "list_terminals" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "get_extensions") return [];
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47325, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return mockRetentionStatus();
    if (cmd === "get_edition_info") return mockEditionInfo();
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

  // 2. Real Rust helper error -> "Open helper setup" + "Helper guide"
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
  const helpDialog = page.locator("dialog[open]");
  await expect(helpDialog).toContainText("SSHBay Help & Guides");
  await expect(helpDialog).toContainText("/etc/sshbay-actions/policy.json");
  await expect(helpDialog).not.toContainText("/etc/sshbay/policy.json");
  await helpDialog.getByRole("button", { name: "Files (Commander)" }).click();
  await expect(helpDialog).toContainText("F9 (or Alt+Left / Alt+Right) switches panes");
  await expect(helpDialog).toContainText("F2");
  await expect(helpDialog).not.toContainText("Tab switches panes");
  const axeHelp = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeHelp.violations).toEqual([]);
  await helpDialog.getByRole("button", { name: "Close" }).first().click();

  // 3. Real Rust permission error (guidedAccessDenied) -> "Open Access & checks"
  nextPreviewError = { code: "guidedAccessDenied", message: "Guided actions disabled", status: 403 };
  await page.getByRole("button", { name: "Workloads", exact: true }).click();
  await page.getByRole("button", { name: "Review restart" }).click();
  await expect(page.getByRole("button", { name: "Open Access & checks" })).toBeVisible();

  // 4. Real Rust host key / drift error (configurationDrift) -> "Test SSH & agent" + "SSH guide" + focus restore
  nextConnectError = { code: "configurationDrift", message: "OpenSSH alias configuration changed.", status: 409 };
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  const testSshBtn = page.getByRole("button", { name: "Test SSH & agent", exact: true });
  await expect(testSshBtn).toBeVisible();
  await expect(page.getByRole("button", { name: "SSH guide", exact: true })).toBeVisible();
  await testSshBtn.click();
  await expect(page.locator("dialog[open]")).toContainText("Verified OpenSSH handshake");
  await page.locator("dialog[open]").getByRole("button", { name: "Close" }).first().click();
  await expect(testSshBtn).toBeFocused();

  // 4b. Real Rust auth error (nativeAuthenticationRequired) -> "Test SSH & agent"
  nextConnectError = { code: "nativeAuthenticationRequired", message: "Permission denied (publickey)", status: 503 };
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByRole("button", { name: "Test SSH & agent", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "SSH guide", exact: true })).toHaveCount(0);

  // 5. Real Rust tunnel error (tunnelFailed) -> "Tunnel guide"
  nextTunnelError = { code: "tunnelFailed", message: "Could not start tunnel", status: 503 };
  await page.getByRole("button", { name: "Network & tunnels", exact: true }).click();
  await page.getByLabel("Local port").fill("15432");
  await page.getByLabel("Remote port").fill("5432");
  await page.getByRole("button", { name: "Start tunnel" }).click();
  await expect(page.getByRole("button", { name: "Tunnel guide", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Tunnel guide", exact: true }).click();
  await expect(page.locator("dialog[open]")).toContainText("SSH tunnels (-L / -R / -D)");
});

test("Stage 2B (OS-08): Commander focus/Tab a11y, overwrite & F6 Move confirms, symlink chmod block, F3/F7/F8", async ({ page }) => {
  const snap = baseSnapshot();
  const calls = [];
  let remoteEntries = [
    { name: "app.conf", path: "/etc/app.conf", kind: "file", size: 1024, mode: "-rw-r--r--", modeOctal: "0644", owner: "root", group: "root", modifiedAt: new Date().toISOString() },
    { name: "current", path: "/etc/current", kind: "link", size: 12, mode: "lrwxrwxrwx", modeOctal: "0777", owner: "ops", group: "ops", modifiedAt: new Date().toISOString(), symlinkTarget: "/opt/release-4" },
  ];
  const localEntries = [
    { name: "deploy.yaml", path: "C:\\Users\\ops\\deploy.yaml", kind: "file", size: 2048, mode: "-rw-r--r--", modifiedAt: new Date().toISOString() },
  ];

  await mountStaticAndApi(page, (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "list_fleet") return [snap];
    if (cmd === "discover_ssh_hosts") return [];
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "list_snippets" || cmd === "list_terminals" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "get_extensions") return [];
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47325, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return mockRetentionStatus();
    if (cmd === "get_edition_info") return mockEditionInfo();
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en" };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.0", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
    if (cmd === "commander_list_local") {
      return {
        path: args.path || "C:\\Users\\ops",
        parent: "C:\\Users",
        roots: [{ label: "Home", path: "C:\\Users\\ops", kind: "home" }, { label: "C:", path: "C:\\", kind: "drive" }],
        truncated: false,
        entries: localEntries,
      };
    }
    if (cmd === "commander_list_remote") {
      return { path: args.path || "/etc", parent: "/", homeDir: "/home/ops", truncated: false, entries: remoteEntries };
    }
    if (cmd === "commander_preview_remote") {
      return { path: args.path, size: 1024, truncated: false, binary: false, content: "server_name sshbay.local;\nlisten 443;\n", hexPreview: "00000000  73 65 72 76 65 72 5f 6e  61 6d 65 20 73 73 68 62 |server_name sshb|\n" };
    }
    if (cmd === "commander_stat_remote") {
      const isLink = args.path === "/etc/current";
      return {
        path: args.path, name: isLink ? "current" : "app.conf", kind: isLink ? "link" : "file", size: isLink ? 12 : 1024,
        mode: isLink ? "lrwxrwxrwx" : "-rw-r--r--", modeOctal: isLink ? "0777" : "0644",
        owner: "root", group: "root", modifiedAt: new Date().toISOString(), symlinkTarget: isLink ? "/opt/release-4" : null,
        sha256: args.includeSha256 ? "a".repeat(64) : null,
      };
    }
    if (cmd === "commander_remote_chmod") return { ok: true, mode: "-rwxr-xr-x", modeOctal: args.modeOctal };
    if (cmd === "commander_remote_mkdir") {
      remoteEntries = [...remoteEntries, { name: args.name, path: `${args.parentDir}/${args.name}`, kind: "dir", size: 0, mode: "drwxr-xr-x", modeOctal: "0755", owner: "ops", group: "ops", modifiedAt: new Date().toISOString() }];
      return { path: `${args.parentDir}/${args.name}` };
    }
    if (cmd === "commander_upload") {
      if (!args.overwrite) {
        return { __error: true, status: 409, code: "fileExists", message: "Destination file already exists." };
      }
      return { transferId: "tr-1", serverId, direction: "upload", sourcePath: args.localPath, destPath: `${args.remoteDir}/deploy.yaml`, bytesTransferred: 2048, totalBytes: 2048, status: "completed", sha256: "f".repeat(64) };
    }
    if (cmd === "commander_local_delete") return { deleted: true };
    if (cmd === "commander_remote_delete") {
      remoteEntries = remoteEntries.filter((e) => e.path !== args.path);
      return { deleted: true };
    }
    return {};
  });

  await page.goto(`http://127.0.0.1:47325/#token=${token}`);
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await page.getByRole("button", { name: "Files", exact: true }).click();

  await expect(page.getByRole("heading", { name: "SSHBay Commander" })).toBeVisible();
  await expect(page.getByText("deploy.yaml")).toBeVisible();
  await expect(page.getByText("app.conf")).toBeVisible();

  // HIGH-01: Sequential typing in quick-filter keeps focus on the input without losing keystrokes
  const rightFilter = page.getByLabel("Filter right pane");
  await rightFilter.click();
  await rightFilter.pressSequentially("app");
  await expect(rightFilter).toBeFocused();
  await expect(page.getByText("1 item (filtered from 2)")).toBeVisible();
  await rightFilter.fill("");

  // HIGH-01: Regular Tab navigation is NEVER trapped inside Commander grid
  const cmdGrid = page.locator(".cmd-grid");
  await cmdGrid.focus();
  await page.keyboard.press("Tab");
  const activeTagAfterTab = await page.evaluate(() => document.activeElement?.tagName);
  expect(activeTagAfterTab).toBe("BUTTON");

  // Multi-select checkbox & size sum
  await page.getByLabel("Select app.conf").check();
  await expect(page.getByText("1 selected · 1.0 KiB")).toBeVisible();

  // New tab in right pane
  await page.getByRole("button", { name: "New tab in right pane" }).click();
  await expect(page.locator('[data-pane-side="right"] .cmd-tab')).toHaveCount(2);

  // F3 Text/Hex Viewer with search + focus restoration (LOW-02)
  const f3Btn = page.getByRole("button", { name: "F3 View" });
  await f3Btn.click();
  await expect(page.locator("dialog[open]")).toContainText("server_name sshbay.local");
  await page.locator("dialog[open]").getByLabel("Search viewer content").fill("443");
  await expect(page.locator("dialog[open]")).toContainText("1/1 lines");
  await page.locator("dialog[open]").getByRole("button", { name: "Hex", exact: true }).click();
  await expect(page.locator("dialog[open] .log-box")).toContainText("73 65 72 76");
  await page.locator("dialog[open]").getByRole("button", { name: "Close" }).first().click();
  await expect(f3Btn).toBeFocused();

  // Alt+Enter Properties on regular file -> chmod + SHA-256
  await page.getByRole("button", { name: "Alt+Enter Properties" }).click();
  await page.locator("dialog[open]").getByRole("button", { name: "Compute SHA-256" }).click();
  await expect(page.locator("dialog[open]")).toContainText("a".repeat(16));
  await page.locator("dialog[open]").getByLabel("Owner execute").check();
  await page.locator("dialog[open]").getByRole("button", { name: "Apply chmod on Production" }).click();
  expect(calls.some((c) => c.cmd === "commander_remote_chmod" && c.args.modeOctal === "0744")).toBe(true);

  // MED-06: Alt+Enter Properties on symlink disables chmod checkboxes cleanly
  await page.getByLabel("Select app.conf").uncheck();
  await page.getByLabel("Select current").check();
  await page.getByRole("button", { name: "Alt+Enter Properties" }).click();
  await expect(page.locator("dialog[open]")).toContainText("/opt/release-4");
  await expect(page.locator("dialog[open]")).toContainText("Permissions cannot be changed directly on symlinks.");
  await expect(page.locator("dialog[open]").getByLabel("Owner execute")).toBeDisabled();
  await page.locator("dialog[open]").getByRole("button", { name: "Close" }).first().click();
  await page.getByLabel("Select current").uncheck();

  // F7 Mkdir
  await page.getByRole("button", { name: "F7 Mkdir" }).click();
  await page.locator("dialog[open] input").fill("releases");
  await page.locator("dialog[open]").getByRole("button", { name: "Create folder" }).click();
  await expect(page.getByText("releases/")).toBeVisible();

  // MED-06: Switch to Left pane (F9), F6 Move -> Move confirm modal -> fileExists -> Overwrite confirm modal -> retry overwrite=true
  await page.getByRole("button", { name: "F9 Switch pane" }).click();
  await page.getByRole("button", { name: "F6 Move" }).click();
  await expect(page.locator("dialog[open]")).toContainText("Confirm F6 Move");
  await page.locator("dialog[open]").getByRole("button", { name: "Move on Production" }).click();
  await expect(page.locator("dialog[open]")).toContainText("Destination already exists");
  await page.locator("dialog[open]").getByRole("button", { name: "Overwrite on Production" }).click();
  expect(calls.some((c) => c.cmd === "commander_upload" && c.args.overwrite === true)).toBe(true);

  // Switch back to Right (Remote) & F8 Delete with Production DELETE confirm
  await page.getByRole("button", { name: "F9 Switch pane" }).click();
  await page.getByRole("button", { name: "F8 Delete" }).click();
  const delBtn = page.locator("dialog[open]").getByRole("button", { name: "Delete on Production" });
  await expect(delBtn).toBeDisabled();
  await page.locator("dialog[open]").getByLabel("Confirm Production delete").fill("DELETE");
  await expect(delBtn).toBeEnabled();
  await delBtn.click();
  expect(calls.some((c) => c.cmd === "commander_remote_delete")).toBe(true);

  // Directory Hotlist (Ctrl+D)
  await page.getByRole("button", { name: "Ctrl+D Hotlist" }).click();
  await expect(page.locator("dialog[open]")).toContainText("Directory Hotlist (Ctrl+D)");
  await page.locator("dialog[open]").getByRole("button", { name: "Close" }).first().click();

  const axeCmd = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeCmd.violations).toEqual([]);
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "light"));
  await page.waitForTimeout(250);
  const axeCmdLight = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeCmdLight.violations).toEqual([]);
});

test("Stage 2C (OS-12): loopback Web Access unblocked by desktop detached panes, desktop Focus/Dock & detached sub-window", async ({ page }) => {
  const snap = baseSnapshot();
  let detachedList = [
    { label: `pane-files-${serverId.slice(0, 12)}`, pane: "files", serverId, title: "SSHBay · Wave2 Host · SSHBay Commander" },
  ];
  const calls = [];

  await mountStaticAndApi(page, (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "list_fleet") return [snap];
    if (cmd === "discover_ssh_hosts") return [];
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "list_snippets" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "get_extensions") return [];
    if (cmd === "list_terminals") return [{ sessionId: "term-1", serverId, displayName: "Wave2 Host", alias: "wave2-eu", account: "ops", endpoint: "203.0.113.44:22" }];
    if (cmd === "get_terminal_replay") return { sessionId: args.sessionId, data: Buffer.from("replay-line-ok\r\n").toString("base64"), seq: 5 };
    if (cmd === "list_detached_panes") return detachedList;
    if (cmd === "dock_tool_pane") { detachedList = detachedList.filter((p) => p.label !== args.label); return { docked: true }; }
    if (cmd === "focus_detached_pane") return { focused: true };
    if (cmd === "start_tunnel") return { __error: true, status: 409, code: "portBusy", message: "Local port busy" };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47325, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return mockRetentionStatus();
    if (cmd === "get_edition_info") return mockEditionInfo();
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en" };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.0", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
    if (cmd === "get_host_diagnostics") return { observedAt: new Date().toISOString(), firewall: "Status: active", ports: [], topProcesses: [], sessions: [], containerStats: [] };
    if (cmd === "commander_list_local") return { path: "C:\\Users\\ops", parent: "C:\\Users", roots: [], truncated: false, entries: [] };
    if (cmd === "commander_list_remote") return { path: "/etc", parent: "/", homeDir: "/home/ops", truncated: false, entries: [] };
    return {};
  });

  // 1. MED-03: Loopback browser mode is NEVER blocked by desktop detached panes, and hides Pop out
  await page.goto(`http://127.0.0.1:47325/#token=${token}`);
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await page.getByRole("navigation").getByRole("button", { name: "Network & tunnels", exact: true }).click();
  await expect(page.getByRole("button", { name: /Pop out/ })).toHaveCount(0);
  await page.getByRole("button", { name: "Files", exact: true }).click();
  await expect(page.getByText(/is open in a detached window/)).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "SSHBay Commander" })).toBeVisible();

  // 2. Detached terminal sub-window (?detached=1&pane=terminal) -> compact Production topbar, replay seq call, Dock back, 0 axe violations
  await page.goto(`http://127.0.0.1:47325/?detached=1&pane=terminal&label=pane-terminal-2000&serverId=${serverId}#token=${token}`);
  await expect(page.locator("header.detached-topbar.env-prod")).toBeVisible();
  await expect(page.locator("header.detached-topbar .pill-warn", { hasText: "Production" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Dock back" })).toBeVisible();
  expect(calls.some((c) => c.cmd === "get_terminal_replay" && c.args.sessionId === "term-1")).toBe(true);
  const axeDetached = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeDetached.violations).toEqual([]);

  // 3. MED-05: Detached network sub-window flashes tunnel errors and opens Tunnel guide directly in sub-window
  await page.goto(`http://127.0.0.1:47325/?detached=1&pane=network&label=pane-network-2000&serverId=${serverId}#token=${token}`);
  await page.getByLabel("Local port").fill("15432");
  await page.getByLabel("Remote port").fill("5432");
  await page.getByRole("button", { name: "Start tunnel" }).click();
  await expect(page.getByRole("button", { name: "Tunnel guide", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Tunnel guide", exact: true }).click();
  await expect(page.locator("dialog[open]")).toContainText("SSH tunnels (-L / -R / -D)");

  // 4. Desktop runtime mode (__TAURI_INTERNALS__) shows Focus window / Dock back placeholder
  const desktopPage = await page.context().newPage();
  await mountStaticAndApi(desktopPage, (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "list_fleet") return [snap];
    if (cmd === "discover_ssh_hosts" || cmd === "list_snippets" || cmd === "list_terminals" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "get_extensions") return [];
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "list_detached_panes") return detachedList;
    if (cmd === "focus_detached_pane") return { focused: true };
    if (cmd === "dock_tool_pane") { detachedList = detachedList.filter((p) => p.label !== args.label); return { docked: true }; }
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47325, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return mockRetentionStatus();
    if (cmd === "get_edition_info") return mockEditionInfo();
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en" };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.0", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
    if (cmd === "commander_list_local") return { path: "C:\\Users\\ops", parent: "C:\\Users", roots: [], truncated: false, entries: [] };
    if (cmd === "commander_list_remote") return { path: "/etc", parent: "/", homeDir: "/home/ops", truncated: false, entries: [] };
    return {};
  });
  await desktopPage.addInitScript((tok) => {
    window.__TAURI_INTERNALS__ = {
      transformCallback: () => 1,
      invoke: async (tauriCmd, payload) => {
        if (tauriCmd !== "invoke_cmd") return 1;
        const r = await fetch("/api/invoke", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-SSHBay-Token": tok },
          body: JSON.stringify(payload),
        });
        const d = await r.json();
        if (!r.ok) throw d;
        return d;
      },
    };
  }, token);
  await desktopPage.goto("http://127.0.0.1:47325/");
  await desktopPage.getByRole("button", { name: "Open", exact: true }).click();
  await desktopPage.getByRole("button", { name: "Files", exact: true }).click();
  await expect(desktopPage.getByText(/is open in a detached window/)).toBeVisible();
  await desktopPage.getByRole("button", { name: "Focus window" }).click();
  expect(calls.some((c) => c.cmd === "focus_detached_pane")).toBe(true);
  await desktopPage.getByRole("button", { name: "Dock back" }).click();
  expect(calls.some((c) => c.cmd === "dock_tool_pane")).toBe(true);
  await expect(desktopPage.getByRole("heading", { name: "SSHBay Commander" })).toBeVisible();
  await desktopPage.close();
});

test("Stage 2D (OS-09): live log filter keeps focus, stream controls, and Compose stack Up/Restart/Down", async ({ page }) => {
  const snap = baseSnapshot();
  const calls = [];
  const inv = {
    observedAt: new Date().toISOString(),
    runtimes: ["docker"],
    containers: [
      { id: "c101", name: "api-web", runtime: "docker", image: "nginx:1.27", state: "running", status: "Up 2h", ports: "127.0.0.1:8080->80/tcp", createdAt: new Date().toISOString(), composeProject: "coolify-app" },
    ],
    stacks: [
      { name: "coolify-app", runtime: "docker", services: 2, running: 2, status: "running", workingDir: "/data/coolify/applications/abc", externalManager: "Coolify" },
    ],
    images: [], volumes: [], networks: [],
  };

  let pushWsEvent = null;
  await page.routeWebSocket("ws://127.0.0.1:47325/api/events", (ws) => {
    ws.onMessage((raw) => {
      try {
        const msg = JSON.parse(String(raw));
        if (msg.type === "auth") {
          ws.send(JSON.stringify({ type: "ready" }));
          pushWsEvent = (event, payload) => ws.send(JSON.stringify({ type: "event", event, payload }));
        }
      } catch { /* ignore */ }
    });
  });

  await mountStaticAndApi(page, (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "list_fleet") return [snap];
    if (cmd === "discover_ssh_hosts" || cmd === "list_snippets" || cmd === "list_terminals" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "get_extensions" || cmd === "list_detached_panes") return [];
    if (cmd === "list_log_streams") {
      return [
        { streamId: "orphan-other", serverId: "other-srv-1", kind: "systemd", targetId: "redis.service", runtime: null },
      ];
    }
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47325, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return mockRetentionStatus();
    if (cmd === "get_edition_info") return mockEditionInfo();
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en" };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.0", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
    if (cmd === "list_containers") return inv;
    if (cmd === "start_log_stream") return { streamId: "stream-99", serverId, kind: args.kind, targetId: args.targetId, runtime: args.runtime ?? null };
    if (cmd === "stop_log_stream") return { stopped: true };
    if (cmd === "compose_stack_action") return { ok: true, runtime: args.runtime, project: args.project, action: args.action, detail: "done" };
    return {};
  });

  await page.goto(`http://127.0.0.1:47325/#token=${token}`);
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await page.getByRole("button", { name: "Workloads", exact: true }).click();

  // 1. Live log streaming (-f) for systemd unit + REM-01 in-place DOM sync preserving filter focus under active batches
  await page.locator("details.workload-row summary").first().click();
  await page.getByRole("button", { name: "Follow live (-f)" }).click();
  await expect(page.getByText("Live logs: nginx.service")).toBeVisible();
  const logFilter = page.getByLabel("Filter live log stream");
  await logFilter.click();
  await logFilter.pressSequentially("err");
  await expect(logFilter).toBeFocused();
  await expect(logFilter).toHaveValue("err");
  await expect.poll(() => Boolean(pushWsEvent)).toBe(true);
  pushWsEvent("log-stream-data", { streamId: "stream-99", lines: ["info: booted", "error: upstream reset"] });
  await expect(page.locator('[data-live-log-pre="1"]')).toHaveText("error: upstream reset");
  await expect(page.locator('[data-live-log-meta="1"]')).toContainText("2/2000 buffered lines");
  await expect(logFilter).toBeFocused();
  await page.locator("#main").getByRole("button", { name: "Pause", exact: true }).click();
  await expect(page.locator("#main").getByRole("button", { name: "Resume", exact: true })).toBeVisible();
  pushWsEvent("log-stream-data", { streamId: "stream-99", lines: ["error: while paused"] });
  await expect(page.locator('[data-live-log-pill="1"]')).toContainText("Paused (+1)");
  // REM-02: Closing a detached pane-logs window for another server stops its orphaned backend stream
  pushWsEvent("detached-panes-changed", [
    { label: "pane-logs-othersrv1-redisservice", pane: "logs", serverId: "other-srv-1", title: "Redis", targetKind: "systemd", targetId: "redis.service" },
  ]);
  pushWsEvent("detached-panes-changed", []);
  await expect.poll(() => calls.some((c) => c.cmd === "stop_log_stream" && c.args.streamId === "orphan-other")).toBe(true);
  await page.getByRole("button", { name: "Stop stream" }).click();
  expect(calls.some((c) => c.cmd === "stop_log_stream" && c.args.streamId === "stream-99")).toBe(true);

  // 2. Containers & Stacks -> Compose stacks -> Coolify warning + Up/Restart + 2-click Production Down confirm
  await page.getByRole("tab", { name: "Containers & Stacks" }).click();
  await page.getByRole("button", { name: /Compose stacks/ }).click();
  await expect(page.getByText(/Externally managed stacks \(such as Coolify\)/)).toBeVisible();
  await expect(page.getByText("Managed by Coolify")).toBeVisible();
  await page.getByRole("button", { name: "Restart", exact: true }).click();
  expect(calls.some((c) => c.cmd === "compose_stack_action" && c.args.project === "coolify-app" && c.args.action === "restart")).toBe(true);

  await page.getByRole("button", { name: "Down", exact: true }).click();
  await expect(page.getByRole("button", { name: "Confirm down (Production)" })).toBeVisible();
  await page.getByRole("button", { name: "Confirm down (Production)" }).click();
  expect(calls.some((c) => c.cmd === "compose_stack_action" && c.args.project === "coolify-app" && c.args.action === "down")).toBe(true);

  const axe2d = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axe2d.violations).toEqual([]);
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "light"));
  await page.waitForTimeout(250);
  const axe2dLight = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axe2dLight.violations).toEqual([]);
});

test("Stage 2E (OS-10 & OS-11): Inspectors, Split-Broadcast role=alert & Light-theme WCAG AA, and Terminal DnD upload", async ({ page }) => {
  const snap = baseSnapshot();
  const calls = [];
  let termSeq = 0;

  await mountStaticAndApi(page, (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "list_fleet") return [snap];
    if (cmd === "discover_ssh_hosts" || cmd === "list_terminals" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "get_extensions" || cmd === "list_detached_panes" || cmd === "list_log_streams") return [];
    if (cmd === "list_snippets") return [{ id: "sn-1", title: "Uptime check", category: "System", command: "uptime", builtin: true }];
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47325, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return mockRetentionStatus();
    if (cmd === "get_edition_info") return mockEditionInfo();
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en" };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.0", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
    if (cmd === "get_checks") return { revision: 1, endpoints: [], recovery: [] };
    if (cmd === "get_production_helper") return { installed: false, allowedServices: [], candidateServices: [], aptRefresh: true, packageUpdate: true, maxPackagesPerOperation: 20, policyHash: null, distroId: "ubuntu", distroPretty: "Ubuntu 24.04 LTS", ubuntuSupported: true, setupCommand: "" };
    if (cmd === "get_host_diagnostics") return { observedAt: new Date().toISOString(), firewall: "Status: active", ports: [], topProcesses: [], sessions: [], containerStats: [] };
    if (cmd === "get_system_schedule_firewall") {
      return {
        observedAt: new Date().toISOString(),
        timers: [{ unit: "apt-daily.timer", activates: "apt-daily.service", nextRun: "2026-11-30 06:00", lastRun: "2026-11-29 06:00", left: "14h" }],
        cronJobs: [{ source: "/etc/cron.d/backup", schedule: "0 3 * * *", user: "root", command: "/usr/local/bin/backup.sh" }],
        firewall: { backend: "ufw", status: "active", defaultIncoming: "deny", defaultOutgoing: "allow", rules: [{ index: 1, to: "22/tcp", action: "ALLOW IN", from: "Anywhere", comment: "SSH" }] },
      };
    }
    if (cmd === "inspect_ssh_agent_keys") {
      return {
        status: "available",
        detail: "Found 1 public key identity(ies) loaded in local ssh-agent.",
        keys: [{ keyType: "ssh-ed25519", fingerprint: "SHA256:FakePublicTestFingerprint000000000000000000", comment: "ops@workstation" }],
      };
    }
    if (cmd === "open_terminal") {
      termSeq += 1;
      return { sessionId: `sess-${termSeq}`, serverId, displayName: "Wave2 Host", alias: "wave2-eu", account: "ops", endpoint: "203.0.113.44:22" };
    }
    if (cmd === "commander_upload_bytes") {
      return { transferId: "tr-drop-1", serverId, direction: "upload", sourcePath: args.fileName, destPath: `${args.remoteDir}/${args.fileName}`, bytesTransferred: 10, totalBytes: 10, status: "completed", sha256: "e".repeat(64) };
    }
    if (cmd === "terminal_write" || cmd === "terminal_resize" || cmd === "close_terminal") return { ok: true };
    return {};
  });

  await page.goto(`http://127.0.0.1:47325/#token=${token}`);
  await page.getByRole("button", { name: "Open", exact: true }).click();

  // 1. Network & tunnels -> UFW rules, Systemd timers, Cron jobs
  await page.getByRole("navigation").getByRole("button", { name: "Network & tunnels", exact: true }).click();
  await page.getByRole("button", { name: "Inspect timers, cron & UFW" }).click();
  await expect(page.getByText("22/tcp")).toBeVisible();
  await expect(page.getByText("ALLOW IN")).toBeVisible();
  await page.getByRole("button", { name: /Systemd timers/ }).click();
  await expect(page.getByText("apt-daily.timer")).toBeVisible();
  await page.getByRole("button", { name: /Cron jobs/ }).click();
  await expect(page.getByText("/usr/local/bin/backup.sh")).toBeVisible();

  // 2. Access & checks -> Local Windows SSH-Agent public key inspector
  await page.getByRole("button", { name: "Access & checks", exact: true }).click();
  await page.getByRole("button", { name: "Inspect ssh-agent keys" }).click();
  await expect(page.getByText("SHA256:FakePublicTestFingerprint000000000000000000")).toBeVisible();
  await expect(page.getByText("ops@workstation")).toBeVisible();
  const axeInsp = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeInsp.violations).toEqual([]);

  // 3. Terminal -> Split view + Broadcast input OFF by default -> ON with role=alert + Light-theme WCAG 2.2 AA check (MED-07 / LOW-02)
  await page.getByRole("button", { name: "Terminal", exact: true }).click();
  await page.getByRole("button", { name: /Open SSH terminal/ }).click();
  await page.getByRole("button", { name: /Open SSH terminal/ }).click();
  await page.getByRole("button", { name: "Split view" }).click();

  const bcBtn = page.getByRole("button", { name: "Broadcast input", exact: true });
  await expect(bcBtn).toHaveAttribute("aria-pressed", "false");
  await bcBtn.click();
  const bcBanner = page.locator(".broadcast-banner");
  await expect(bcBanner).toContainText("PRODUCTION WARNING");
  await expect(bcBanner).toHaveAttribute("role", "alert");

  // MED-07: Switch to Light theme while .broadcast-banner is active, wait for 120ms CSS transition, and assert 0 axe WCAG 2.2 AA violations
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "light"));
  await page.waitForTimeout(250);
  const axeLight = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeLight.violations).toEqual([]);

  // HIGH-03: OS-11 Terminal Drag-and-Drop File Upload modal + axe + commander_upload_bytes
  await page.locator(".terminal-shell").first().evaluate((el) => {
    const dt = new DataTransfer();
    dt.items.add(new File(["hello-drop"], "release.tar.gz", { type: "application/gzip" }));
    el.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
  });
  const dropDialog = page.locator("dialog[open]");
  await expect(dropDialog).toContainText("Upload dropped file(s) to server");
  await expect(dropDialog).toContainText("Production server:");
  await expect(dropDialog.getByLabel("Remote target directory")).toHaveValue("/home/ops");
  const axeDrop = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeDrop.violations).toEqual([]);
  await dropDialog.getByRole("button", { name: "Upload to Production" }).click();
  await expect(page.locator('.banner.ok[role="status"]')).toContainText("Uploaded 1 file(s) to /home/ops");
  expect(calls.some((c) => c.cmd === "commander_upload_bytes" && c.args.remoteDir === "/home/ops" && c.args.fileName === "release.tar.gz" && c.args.overwrite === false)).toBe(true);

  // Click Ctrl+C on first pane -> writes to BOTH sess-1 and sess-2
  const writesBefore = calls.filter((c) => c.cmd === "terminal_write").length;
  await page.getByRole("button", { name: "Ctrl+C" }).first().click();
  const newWrites = calls.filter((c) => c.cmd === "terminal_write").slice(writesBefore);
  const targets = new Set(newWrites.map((w) => w.args.sessionId));
  expect(targets.has("sess-1") && targets.has("sess-2")).toBe(true);

  // Closing one pane resets broadcast to OFF cleanly
  await page.getByRole("button", { name: "Close session" }).first().click();
  await expect(page.locator(".broadcast-banner")).toHaveCount(0);

  const axeTerm = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeTerm.violations).toEqual([]);
});

test("REM-03: terminal hydration orders replay before newer live chunks and drops duplicate seq", async ({ page }) => {
  const snap = baseSnapshot();
  const termInfo = { sessionId: "sess-rehyd", serverId, displayName: "Wave2 Host", alias: "wave2-eu", account: "ops", endpoint: "203.0.113.44:22" };
  let pushWsEvent = null;
  let releaseReplay = null;
  const replayRequested = new Promise((resolve) => {
    releaseReplay = resolve;
  });
  let replayGateResolve = null;

  await page.routeWebSocket("ws://127.0.0.1:47325/api/events", (ws) => {
    ws.onMessage((raw) => {
      try {
        const msg = JSON.parse(String(raw));
        if (msg.type === "auth") {
          ws.send(JSON.stringify({ type: "ready" }));
          pushWsEvent = (event, payload) => ws.send(JSON.stringify({ type: "event", event, payload }));
        }
      } catch { /* ignore */ }
    });
  });

  await mountStaticAndApi(page, async (cmd) => {
    if (cmd === "list_fleet") return [snap];
    if (cmd === "list_terminals") return [termInfo];
    if (cmd === "get_terminal_replay") {
      releaseReplay();
      await new Promise((resolve) => { replayGateResolve = resolve; });
      return {
        sessionId: "sess-rehyd",
        data: Buffer.from("ALPHA_HISTORY\r\n", "utf8").toString("base64"),
        seq: 5,
      };
    }
    if (cmd === "discover_ssh_hosts" || cmd === "list_snippets" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "get_extensions" || cmd === "list_detached_panes" || cmd === "list_log_streams") return [];
    if (cmd === "list_server_tags") return {};
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47325, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return mockRetentionStatus();
    if (cmd === "get_edition_info") return mockEditionInfo();
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en" };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.0", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
    if (cmd === "terminal_resize" || cmd === "terminal_write") return { ok: true };
    return {};
  });

  await page.goto(`http://127.0.0.1:47325/#token=${token}`);
  await replayRequested;
  await expect.poll(() => Boolean(pushWsEvent)).toBe(true);
  // Emit a duplicate chunk (seq 5 <= replay seq 5) and a newer live chunk (seq 6 > 5) while replay is in flight.
  pushWsEvent("terminal-output", { sessionId: "sess-rehyd", data: Buffer.from("ALPHA_HISTORY\r\n", "utf8").toString("base64"), seq: 5 });
  pushWsEvent("terminal-output", { sessionId: "sess-rehyd", data: Buffer.from("BETA_LIVE\r\n", "utf8").toString("base64"), seq: 6 });
  await page.waitForTimeout(80);
  replayGateResolve();

  await page.getByRole("button", { name: "Open", exact: true }).click();
  await page.getByRole("button", { name: "Terminal", exact: true }).click();

  // Verify Ctrl+Shift+F opens and closes terminal search even while xterm.js textarea has focus
  const xtermInput = page.locator(".xterm-helper-textarea").first();
  await xtermInput.focus();
  await page.keyboard.press("Control+Shift+KeyF");
  const searchIn = page.getByLabel("Find in terminal scrollback");
  await expect(page.locator(".terminal-search-bar")).toBeVisible();
  await expect(searchIn).toBeFocused();
  await searchIn.fill("ALPHA_HISTORY");
  await expect(page.locator(".terminal-search-bar")).toContainText("1 / 1");
  await searchIn.fill("BETA_LIVE");
  await expect(page.locator(".terminal-search-bar")).toContainText("1 / 1");
  await page.keyboard.press("Control+Shift+KeyF");
  await expect(page.locator(".terminal-search-bar")).toBeHidden();

  // Verify Saved command snippets category input uses clear placeholder + datalist instead of prefilled "Custom"
  const catInput = page.getByLabel("Snippet category (optional, defaults to Custom)");
  await expect(catInput).toHaveValue("");
  await expect(catInput).toHaveAttribute("placeholder", "Category (opt., e.g. Logs)");
  await expect(page.locator("#snippet-category-options option[value='Logs']")).toHaveCount(1);

  const rowsText = await page.locator(".xterm-rows").innerText();
  expect(rowsText.indexOf("ALPHA_HISTORY")).toBeGreaterThanOrEqual(0);
  expect(rowsText.indexOf("BETA_LIVE")).toBeGreaterThan(rowsText.indexOf("ALPHA_HISTORY"));
});

test("German (de) Wave 2 localization renders translated Commander and RDP labels with 0 axe violations", async ({ page }) => {
  const snap = baseSnapshot();
  let locale = "en";
  await mountStaticAndApi(page, (cmd, args) => {
    if (cmd === "list_fleet") return [snap];
    if (cmd === "discover_ssh_hosts" || cmd === "list_snippets" || cmd === "list_terminals" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "list_detached_panes" || cmd === "get_extensions" || cmd === "list_rdp_profiles" || cmd === "list_rdp_sessions") return [];
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47325, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return mockRetentionStatus();
    if (cmd === "get_edition_info") return mockEditionInfo();
    if (cmd === "get_ui_prefs") return { timezone: "local", locale };
    if (cmd === "set_ui_locale") { locale = String(args.locale || "en"); return { timezone: "local", locale }; }
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.2", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
    if (cmd === "commander_list_local") return { path: "C:\\Users\\ops", parent: "C:\\Users", roots: [{ label: "C:\\", path: "C:\\" }], truncated: false, entries: [] };
    if (cmd === "commander_list_remote") return { path: "/etc", parent: "/", homeDir: "/home/ops", truncated: false, entries: [] };
    return {};
  });

  await page.goto(`http://127.0.0.1:47325/#token=${token}`);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByLabel("Interface language").selectOption("de");
  await expect(page.getByRole("heading", { name: "Einstellungen" })).toBeVisible();

  // Check Wave 2 German RDP strings on fleet overview
  await page.getByRole("navigation").getByRole("button", { name: "Alle Server" }).click();
  await expect(page.getByRole("button", { name: "Neues RDP-Profil" })).toBeVisible();
  await expect(page.getByText("Striktes NLA · Keine Passwörter")).toBeVisible();

  // Check Wave 2 German Commander strings
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await page.getByRole("navigation").getByRole("button", { name: "Dateien", exact: true }).click();
  await expect(page.getByRole("button", { name: "F3 Ansehen" })).toBeVisible();
  await expect(page.getByRole("button", { name: "F9 Seite wechseln" })).toBeVisible();
  const axeDe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeDe.violations).toEqual([]);

  // Restore English locale so shared localStorage stays clean
  await page.getByRole("button", { name: "Einstellungen" }).click();
  await page.getByLabel("Interface language").selectOption("en");
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
});
