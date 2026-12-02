import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");
const { createServer: createViteServer } = requireWeb("vite");

const token = "d".repeat(64);
const serverId = "40000000-0000-4000-8000-000000000001";
const serverId2 = "40000000-0000-4000-8000-000000000002";
const containerHexId = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const origin = "http://127.0.0.1:47331";

function buildBaseSnapshot(now, id = serverId, displayName = "Prod Core", alias = "prod-core") {
  return {
    profile: {
      id,
      displayName,
      alias,
      generation: 1,
      policyRevision: 1,
      access: { view: true, guidedActions: true, interactiveShell: true },
      target: {
        account: "ops",
        endpoint: "203.0.113.42:22",
        hostKey: "SHA256:" + "A".repeat(43),
      },
    },
    connection: {
      state: "connected",
      revision: "rev-wp1",
      hostKey: "SHA256:" + "A".repeat(43),
      account: "ops",
      endpoint: "203.0.113.42:22",
      diagnostic: null,
      diagnosticDetail: null,
    },
    metrics: {
      identity: { hostname: alias, hostKey: "SHA256:" + "A".repeat(43), observedAt: now },
      cpuPercent: 95,
      cpuState: "ok",
      load1: 3.4,
      cpus: 4,
      memoryPercent: 52,
      memoryState: "ok",
      memoryAvailableBytes: 4 * 1024 ** 3,
      memoryTotalBytes: 8 * 1024 ** 3,
      diskPercent: 89,
      diskState: "ok",
      disks: [
        { mount: "/", usedPercent: 89, availableBytes: 8 * 1024 ** 3, totalBytes: 80 * 1024 ** 3, inodePercent: 22 },
      ],
      uptimeSeconds: 86400 * 12,
      rebootRequired: true,
    },
    workloads: {
      identity: { hostname: alias, hostKey: "SHA256:" + "A".repeat(43), observedAt: now },
      systemdState: "degraded",
      dockerState: "running",
      items: [
        {
          id: "nginx.service",
          name: "nginx.service",
          kind: "systemd",
          owner: "systemd",
          runtime: "failed",
          health: "failing",
          guidedRestart: true,
          detail: "Unit entered failed state with exit code 1.",
          restarts: 3,
        },
        {
          id: containerHexId,
          name: "api-worker",
          kind: "container",
          owner: "docker",
          runtime: "failed",
          health: "failing",
          guidedRestart: false,
          detail: "Container exited with code 137.",
          restarts: 2,
        },
      ],
    },
    updates: {
      identity: { hostname: alias, hostKey: "SHA256:" + "A".repeat(43), observedAt: now },
      indexUpdatedAt: now,
      automaticUpdates: "unattended-upgrades active",
      items: [
        {
          name: "openssl",
          category: "security",
          origin: "Ubuntu-Security",
          installed: "3.0.13-1",
          candidate: "3.0.13-2",
          eligible: true,
          reason: "Ubuntu security update",
        },
      ],
    },
    cpuHistory: [45, 72, 95],
    memoryHistory: [48, 50, 52],
    diskHistory: [88, 89, 89],
    errors: {
      containers: "nativeReadTimeout",
    },
  };
}

async function mountMockApp(page, handleInvoke) {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));

  await page.route(`${origin}/**`, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      const result = await handleInvoke(body.cmd, body.args ?? {});
      if (result && result.__error) {
        return route.fulfill({
          status: result.status ?? 400,
          json: { code: result.code, message: result.message },
        });
      }
      return route.fulfill({ json: result });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });
}

test("UX-09 runtime allowlist validators and structured firewall parser reject unsafe inputs and avoid false positives", async () => {
  const uiRoot = fileURLToPath(new URL("../../src/ui", import.meta.url));
  const vite = await createViteServer({
    root: uiRoot,
    logLevel: "silent",
    server: { middlewareMode: true, hmr: false },
    appType: "custom",
  });
  try {
    const cards = await vite.ssrLoadModule("/src/diagnostic-cards.ts");
    const nav = await vite.ssrLoadModule("/src/diagnostic-nav.ts");

    expect(cards.isValidCoreViewId("workloads")).toBe(true);
    expect(cards.isValidCoreViewId("settings")).toBe(true);
    for (const bad of ["javascript:alert(1)", "https://evil.example", "ext:plugin", "__proto__", "constructor", "", null, undefined, 42]) {
      expect(cards.isValidCoreViewId(bad)).toBe(false);
      expect(cards.parseSafeCoreViewJump(bad)).toBeNull();
    }
    expect(cards.parseSafeCoreViewJump("updates", serverId)).toEqual({ kind: "view", view: "updates", serverId });

    expect(cards.isValidHelpTopic("network")).toBe(true);
    for (const badTopic of ["https://sshbay.com", "all", "__proto__", "", null, 123]) {
      expect(cards.isValidHelpTopic(badTopic)).toBe(false);
    }

    // Real diagnostics.rs systemctl is-active format: active UFW or nftables must NOT trigger false positive
    expect(nav.isFirewallInactive("ufw: active · nftables: inactive · fail2ban: inactive")).toBe(false);
    expect(nav.isFirewallInactive("ufw: inactive · nftables: active · fail2ban: inactive")).toBe(false);
    expect(nav.isFirewallInactive("UFW: Status: active")).toBe(false);
    // Inactive firewalls MUST warn even when fail2ban (IDS, not firewall) is active
    expect(nav.isFirewallInactive("ufw: inactive · nftables: inactive · fail2ban: active")).toBe(true);
    expect(nav.isFirewallInactive("UFW: Status: inactive")).toBe(true);
    expect(nav.isFirewallInactive("disabled")).toBe(true);
    expect(nav.isFirewallInactive("unknown")).toBe(false);

    // executeDiagnosticJump: global view ignores serverId, mode="open" preserves updates group, detail===null & switchingServer wait for loadDetail
    const now = new Date().toISOString();
    const s1 = buildBaseSnapshot(now, serverId, "Prod Core", "prod-core");
    const s2 = buildBaseSnapshot(now, serverId2, "Staging Edge", "staging-edge");
    const navCalls = [];
    const logCalls = [];
    const previewCalls = [];
    const loadDetailCalls = [];
    const ctx = {
      view: "fleet",
      serverId,
      fleet: [s1, s2],
      detail: null,
      workloadsState: { subtab: "all", filter: "all", search: "", openIds: new Set(), logsByTarget: {} },
      updatesState: { group: "ubuntu", selected: [] },
      scheduleTab: "timers",
    };
    const act = {
      navigate: (view, sid) => {
        navCalls.push([view, sid]);
        if (sid !== undefined && sid !== ctx.serverId) {
          ctx.serverId = sid;
          ctx.detail = null;
          ctx.workloadsState = { subtab: "all", filter: "all", search: "", openIds: new Set(), logsByTarget: {} };
          ctx.updatesState = { group: "security", selected: [] };
        }
        ctx.view = view;
      },
      renderBody: () => {},
      loadDetail: async (sid) => {
        loadDetailCalls.push(sid);
        const snap = sid === serverId2 ? s2 : s1;
        ctx.detail = {
          snapshot: snap,
          capabilities: { capabilityVersion: 2, maxPackagesPerOperation: 20, allowedLocalProbes: [], features: [], sshdPqKexDropIn: false, sshdKex: null },
          operations: [],
        };
      },
      loadLogs: async (sid, item) => { logCalls.push([sid, item.id]); },
      previewAction: async (p, kind, targets) => { previewCalls.push([p.id, kind, targets]); },
    };

    // Global view jump must not pass serverId (never triggers resetServerContext)
    nav.executeDiagnosticJump({ kind: "view", view: "settings", serverId: serverId2 }, ctx, act);
    expect(navCalls[navCalls.length - 1]).toEqual(["settings", undefined]);
    expect(ctx.serverId).toBe(serverId);

    // detail === null on active serverId: workload-logs waits for loadDetail and loads container logs
    nav.executeDiagnosticJump({ kind: "workload-logs", serverId, workloadId: containerHexId }, ctx, act);
    await new Promise((r) => setTimeout(r, 10));
    expect(loadDetailCalls).toEqual([serverId]);
    expect(ctx.workloadsState.search).toBe("api-worker");
    expect(logCalls).toEqual([[serverId, containerHexId]]);

    // mode="open" preserves existing updates group ("ubuntu")
    ctx.updatesState.group = "ubuntu";
    nav.executeDiagnosticJump({ kind: "updates-dry-run", serverId, mode: "open" }, ctx, act);
    expect(ctx.updatesState.group).toBe("ubuntu");

    // switchingServer + mode="apt-refresh" loads detail for serverId2 and triggers dry-run previewAction("aptRefresh")
    nav.executeDiagnosticJump({ kind: "updates-dry-run", serverId: serverId2, mode: "apt-refresh" }, ctx, act);
    await new Promise((r) => setTimeout(r, 10));
    expect(ctx.serverId).toBe(serverId2);
    expect(previewCalls).toEqual([[serverId2, "aptRefresh", []]]);
  } finally {
    await vite.close();
  }
});

test("UX-09 standalone OSS: actionable finding cards, Docker container logs jump, realistic firewall/port posture, progressive named slots, failSlot, Dark/Light & DE axe-core", async ({ page }) => {
  const now = new Date().toISOString();
  const snap = buildBaseSnapshot(now);
  let theme = "dark";
  let locale = "en";
  let nextPreviewError = null;
  let diagCall = 0;
  let sshCall = 0;
  let releaseDiag1 = null;
  let releaseSched = null;
  let releaseSsh2 = null;
  const diagGate1 = new Promise((resolve) => { releaseDiag1 = resolve; });
  const schedGate = new Promise((resolve) => { releaseSched = resolve; });
  const sshGate2 = new Promise((resolve) => { releaseSsh2 = resolve; });

  await mountMockApp(page, async (cmd, args) => {
    if (cmd === "list_fleet") return [snap];
    if (cmd === "get_server_detail") {
      return {
        snapshot: snap,
        capabilities: {
          capabilityVersion: 2,
          maxPackagesPerOperation: 20,
          allowedLocalProbes: [],
          features: ["localProbe", "configureSshdPqKex"],
          sshdPqKexDropIn: true,
          sshdKex: null,
        },
        operations: [],
      };
    }
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47331, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: now, rawSamples: 10, minuteBuckets: 5, walReclaimed: true, permanentReplayMarkers: true };
    if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.3", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
    if (cmd === "get_ui_prefs") return { timezone: "local", locale, theme, terminalFontSize: 14, preferProgramFilesOpenSsh: false };
    if (cmd === "set_ui_prefs") {
      if (args.theme) theme = args.theme;
      if (args.locale) locale = args.locale;
      return { timezone: "local", locale, theme, terminalFontSize: 14, preferProgramFilesOpenSsh: false };
    }
    if (cmd === "get_ssh_client_kex_info") {
      return {
        clientPath: "C:\\Windows\\System32\\OpenSSH\\ssh.exe",
        activeSource: "system32",
        clientVersion: "OpenSSH_for_Windows_9.5p2",
        supportsPqHybrid: false,
        pqAlgorithms: [],
        supportedKex: ["curve25519-sha256"],
        programFilesVerified: false,
        verificationDetail: "Not installed",
      };
    }
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.3", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "read_workload_logs") {
      if (args.targetId === containerHexId) {
        return {
          target: containerHexId,
          source: "docker logs api-worker",
          observedAt: now,
          lines: ["2026-12-02T15:01:00Z api-worker OOMKilled (exit 137)"],
        };
      }
      return {
        target: args.targetId ?? "nginx.service",
        source: "journalctl -u nginx.service",
        observedAt: now,
        lines: ["Dec 02 15:00:01 prod-core nginx[901]: bind() to 0.0.0.0:443 failed"],
      };
    }
    if (cmd === "get_host_diagnostics") {
      diagCall += 1;
      if (diagCall === 1) {
        await diagGate1;
        return {
          firewall: "ufw: active · nftables: inactive · fail2ban: inactive",
          observedAt: now,
          sessions: ["ops pts/0"],
          ports: [
            { proto: "udp", address: "0.0.0.0", port: "*" },
            { proto: "tcp", address: "0.0.0.0", port: "22" },
          ],
          topProcesses: [
            { pid: 901, user: "www-data", cpuPercent: 42.5, memPercent: 8.2, command: "nginx: worker" },
          ],
          containerStats: [],
        };
      }
      return {
        firewall: "ufw: inactive · nftables: inactive · fail2ban: active",
        observedAt: now,
        sessions: ["ops pts/0"],
        ports: [
          { proto: "udp", address: "0.0.0.0", port: "*" },
          { proto: "tcp", address: "0.0.0.0", port: "5432" },
          { proto: "tcp", address: "0.0.0.0", port: "22" },
        ],
        topProcesses: [
          { pid: 901, user: "www-data", cpuPercent: 42.5, memPercent: 8.2, command: "nginx: worker" },
        ],
        containerStats: [],
      };
    }
    if (cmd === "get_system_schedule_firewall") {
      await schedGate;
      return {
        observedAt: now,
        firewall: { backend: "ufw", status: "inactive", defaultIncoming: "deny", defaultOutgoing: "allow", rules: [] },
        timers: [],
        cronJobs: [],
      };
    }
    if (cmd === "test_ssh_connection") {
      sshCall += 1;
      if (sshCall === 1) {
        return { __error: true, status: 503, code: "nativeAuthenticationRequired", message: "Permission denied (publickey)." };
      }
      await sshGate2;
      return {
        reachable: true,
        latencyMs: 28,
        knownHostsStatus: "pinned",
        agentAvailable: true,
        agentKeyCount: 1,
        distroId: "ubuntu",
        distroPretty: "Ubuntu 24.04 LTS",
        ubuntuSupported: true,
        detail: "OpenSSH handshake succeeded (classical KEX).",
        remediation: null,
        kex: {
          algorithm: "curve25519-sha256",
          status: "classical",
          cause: "clientUnsupported",
          clientPqSupported: false,
          clientVersion: "OpenSSH_for_Windows_9.5p2",
          serverSshVersion: "OpenSSH_9.9p1 Ubuntu",
        },
      };
    }
    if (cmd === "get_checks") return { revision: 1, endpoints: [], recovery: [] };
    if (cmd === "get_production_helper") {
      return {
        installed: true,
        policyHash: "f".repeat(64),
        allowedServices: ["nginx.service"],
        candidateServices: ["nginx.service"],
        aptRefresh: true,
        packageUpdate: true,
        maxPackagesPerOperation: 20,
        distroPretty: "Ubuntu 24.04 LTS",
        ubuntuSupported: true,
        sshdPqKexDropIn: false,
      };
    }
    if (cmd === "preview_action" && nextPreviewError) {
      const err = nextPreviewError;
      nextPreviewError = null;
      return { __error: true, ...err };
    }
    if (cmd === "get_metric_history") return { range: "1h", points: [] };
    if (cmd === "list_terminals" || cmd === "list_snippets" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "list_detached_panes" || cmd === "list_rdp_profiles" || cmd === "list_rdp_sessions" || cmd === "discover_ssh_hosts" || cmd === "get_extensions" || cmd === "list_identity_profiles") {
      return [];
    }
    return { ok: true };
  });

  await page.goto(`${origin}/#token=${token}`);
  await page.getByRole("button", { name: "Open", exact: true }).click();

  // Standalone OSS: zero AR-02 contextual slot wrappers mounted when no extensions exist
  await expect(page.locator(".ext-context-slot")).toHaveCount(0);

  // Overview renders actionable UX-09 finding cards with Why? / What to do and passes Dark + Light axe-core
  await expect(page.locator('[data-finding-id="workload-failed-nginx.service"]')).toBeVisible();
  await expect(page.locator(`[data-finding-id="workload-failed-${containerHexId}"]`)).toBeVisible();
  await expect(page.locator('[data-finding-id="security-updates"]')).toBeVisible();
  await expect(page.locator('[data-finding-id="threshold-cpu"]')).toBeVisible();
  await expect(page.locator('[data-finding-id="collector-containers"]')).toContainText("Why?");
  await expect(page.locator('[data-finding-id="collector-containers"]')).toContainText("What to do:");
  const axeOverviewDark = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeOverviewDark.violations).toEqual([]);

  await page.getByRole("button", { name: "Switch theme", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  const axeOverviewLight = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeOverviewLight.violations).toEqual([]);
  await page.getByRole("button", { name: "Switch theme", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  // Typed 1-click jump: Open logs on failed Docker container (id !== name) finds row and loads container logs
  await page.locator(`[data-finding-id="workload-failed-${containerHexId}"]`).getByRole("button", { name: /Open logs/ }).click();
  await expect(page.getByText("No matching workloads")).toHaveCount(0);
  await expect(page.locator("pre.log-box")).toContainText("api-worker OOMKilled (exit 137)");

  // Typed 1-click jump: Open logs on failed systemd unit
  await page.getByRole("navigation").getByRole("button", { name: "Overview", exact: true }).click();
  await page.locator('[data-finding-id="workload-failed-nginx.service"]').getByRole("button", { name: /Open logs/ }).click();
  await expect(page.locator("pre.log-box")).toContainText("bind() to 0.0.0.0:443 failed");

  // Typed 1-click jump: Updates dry-run pre-selects eligible Ubuntu security packages
  await page.getByRole("navigation").getByRole("button", { name: "Overview", exact: true }).click();
  await page.locator('[data-finding-id="security-updates"]').getByRole("button", { name: "Updates dry-run", exact: true }).click();
  await expect(page.getByRole("button", { name: "Review package change (1)" })).toBeEnabled();

  // Progressive named-slot skeletons on Network & tunnels while get_host_diagnostics is pending
  await page.getByRole("navigation").getByRole("button", { name: "Network & tunnels", exact: true }).click();
  const netGroup = page.locator('#network-diag-card [data-slot-group="1"]');
  await expect(netGroup).toHaveAttribute("aria-busy", "true");
  await expect(netGroup.locator('[data-slot-state="pending"]')).toHaveCount(4);
  await expect(netGroup.locator("progress.slot-progress")).toHaveCount(4);
  const axeNetPending = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeNetPending.violations).toEqual([]);

  // Resolve #1 (active UFW + non-numeric * port): zero false-positive posture warnings
  releaseDiag1();
  await expect(netGroup).toHaveAttribute("aria-busy", "false");
  await expect(page.locator('[data-finding-id="posture-firewall-inactive"]')).toHaveCount(0);
  await expect(page.locator('[data-finding-id="posture-wildcard-ports"]')).toHaveCount(0);

  // Refresh diagnostics -> #2 (inactive UFW + active fail2ban + 0.0.0.0:5432 + 0.0.0.0:*): warns cleanly without *
  await page.getByRole("button", { name: "Refresh diagnostics" }).click();
  await expect(page.locator('[data-finding-id="posture-firewall-inactive"]')).toBeVisible();
  await expect(page.locator('[data-finding-id="posture-wildcard-ports"]')).toContainText("tcp 0.0.0.0:5432");
  await expect(page.locator('[data-finding-id="posture-wildcard-ports"]')).not.toContainText("0.0.0.0:*");
  const axeNetReady = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeNetReady.violations).toEqual([]);
  await page.locator('[data-finding-id="posture-firewall-inactive"]').getByRole("button", { name: /Inspect firewall/ }).click();
  await expect(page.locator("#schedule-firewall-card")).toBeFocused();

  // Schedule/firewall inspector renders 3 progressive named-slot skeletons while pending
  await page.getByRole("button", { name: "Inspect timers, cron & UFW" }).click();
  const schedGroup = page.locator('#schedule-firewall-card [data-slot-group="1"]');
  await expect(schedGroup).toHaveAttribute("aria-busy", "true");
  await expect(schedGroup.locator('[data-slot-state="pending"]')).toHaveCount(3);
  releaseSched();
  await expect(page.locator("#schedule-firewall-card")).toContainText("UFW: inactive");

  // Access & checks SSH test: #1 tests failSlot with error guidance; #2 tests pending slots + Classical KEX jump
  await page.getByRole("navigation").getByRole("button", { name: "Access & checks", exact: true }).click();
  await page.getByRole("button", { name: "Test SSH & agent" }).click();
  const sshGroup = page.locator('section.card [data-slot-group="1"]');
  await expect(sshGroup).toHaveAttribute("aria-busy", "false");
  await expect(sshGroup.locator('[data-slot-id="handshake"][data-slot-state="error"] [role="alert"]')).toContainText("Why?");
  await expect(sshGroup.locator('[data-slot-id="handshake"][data-slot-state="error"]')).toContainText("nativeAuthenticationRequired");

  await page.getByRole("button", { name: "Test SSH & agent" }).click();
  await expect(sshGroup).toHaveAttribute("aria-busy", "true");
  await expect(sshGroup.locator('[data-slot-state="pending"]')).toHaveCount(3);
  releaseSsh2();
  await expect(sshGroup).toHaveAttribute("aria-busy", "false");
  await expect(page.getByText("Classical KEX", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Open Settings", exact: true }).click();
  await expect(page.getByText("OpenSSH Client & Post-Quantum KEX")).toBeVisible();

  // Extended error-guidance.ts RPC rules: planNotFound -> Open Updates, containerNotFound -> Open Workloads, diagnosticsFailed -> Open Network & tunnels
  nextPreviewError = { code: "planNotFound", message: "Change preview expired.", status: 404 };
  await page.getByRole("navigation").getByRole("button", { name: "Workloads", exact: true }).click();
  await page.getByRole("button", { name: "Review restart" }).first().click();
  await expect(page.locator(".banner-guided")).toHaveAttribute("data-error-code", "planNotFound");
  await page.locator(".banner-guided").getByRole("button", { name: "Open Updates" }).click();
  await expect(page.getByRole("heading", { name: "Package candidates" })).toBeVisible();

  nextPreviewError = { code: "containerNotFound", message: "Container missing.", status: 404 };
  await page.getByRole("button", { name: "Review package list refresh" }).click();
  await expect(page.locator(".banner-guided")).toHaveAttribute("data-error-code", "containerNotFound");
  await page.locator(".banner-guided").getByRole("button", { name: "Open Workloads" }).click();
  await expect(page.getByRole("heading", { name: /Workload inventory/ })).toBeVisible();

  nextPreviewError = { code: "diagnosticsFailed", message: "Diagnostics collector failed.", status: 503 };
  await page.getByRole("button", { name: "Review restart" }).first().click();
  await expect(page.locator(".banner-guided")).toHaveAttribute("data-error-code", "diagnosticsFailed");
  await page.locator(".banner-guided").getByRole("button", { name: "Open Network & tunnels" }).click();
  await expect(page.locator("#network-diag-card")).toBeVisible();

  // Switch to German locale, verify fully localized finding cards, and run DE axe-core scan
  await page.locator("aside").getByRole("button", { name: /^Settings/ }).click();
  await page.getByLabel("Interface language", { exact: true }).selectOption("de");
  await page.getByRole("navigation").getByRole("button", { name: "Übersicht", exact: true }).click();
  await expect(page.locator('[data-finding-id="threshold-cpu"]')).toContainText("Hohe CPU-Last (95%)");
  await expect(page.locator('[data-finding-id="reboot-required"]')).toContainText("Neustart erforderlich");
  await expect(page.locator('[data-finding-id="security-updates"]')).toContainText("1 Ubuntu-Sicherheitsupdate");
  await expect(page.locator('[data-finding-id="security-updates"]')).toContainText("Updates-Vorschau");
  const axeOverviewDe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeOverviewDe.violations).toEqual([]);
  await page.locator("aside").getByRole("button", { name: /^Einstellungen/ }).click();
  await page.getByLabel("Interface language", { exact: true }).selectOption("en");
});

test("AR-02 generic contextual UI slot isolates errors, prevents async races, preserves panels across background polls, and covers all 4 surfaces", async ({ page }) => {
  const now = new Date().toISOString();
  const snap1 = buildBaseSnapshot(now, serverId, "Prod Core", "prod-core");
  let pushWsEvent = null;
  let nextPreviewError = { code: "planNotFound", message: "Preview expired.", status: 404 };

  await page.addInitScript(() => {
    window.__EXT_RESOLVERS__ = [];
    window.__EXT_NON_PANEL_COUNT__ = 0;
    window.__SSHBAY_UI_EXTENSIONS__ = [
      {
        id: "broken-context-plugin",
        name: "Broken Context Plugin",
        contextualActions: () => {
          throw new Error("simulated plugin failure");
        },
      },
      {
        id: "generic-context-plugin",
        name: "Generic Context Plugin",
        contextualActions: (_host, target) => [
          {
            id: `inspect-${target.surface}`,
            label: `Inspect ${target.surface}`,
            icon: "info",
            opensPanel: true,
            onInvoke: (_h, fresh, panelSlot) => {
              const p = document.createElement("p");
              if (fresh.surface === "diagnostic-finding") {
                p.textContent = `Finding context: ${fresh.findingId} (${fresh.severity})`;
              } else if (fresh.surface === "updates-summary") {
                p.textContent = `Updates context: ${fresh.securityCount} security / ${fresh.eligibleCount} eligible`;
              } else if (fresh.surface === "workload-logs") {
                p.textContent = `Logs context (${fresh.targetName}): ${fresh.lines.length} line(s) | ${fresh.lines[fresh.lines.length - 1] ?? ""}`;
              } else {
                p.textContent = `Error context: ${fresh.errorCode ?? "unknown"} - ${fresh.message}`;
              }
              panelSlot.replaceChildren(p);
            },
          },
          {
            id: `async-${target.surface}`,
            label: `Async ${target.surface}`,
            opensPanel: true,
            onInvoke: (_h, fresh, panelSlot) => {
              const loading = document.createElement("p");
              loading.textContent = `In-flight ${fresh.surface}...`;
              panelSlot.replaceChildren(loading);
              return new Promise((resolve) => {
                window.__EXT_RESOLVERS__.push(() => {
                  const done = document.createElement("p");
                  done.textContent = `Stale async ${fresh.surface}`;
                  panelSlot.replaceChildren(done);
                  resolve();
                });
              });
            },
          },
          {
            id: `throw-${target.surface}`,
            label: `Throw ${target.surface}`,
            opensPanel: true,
            onInvoke: () => {
              throw new Error("simulated onInvoke crash");
            },
          },
          {
            id: `noop-${target.surface}`,
            label: `Action ${target.surface}`,
            opensPanel: false,
            onInvoke: () => {
              window.__EXT_NON_PANEL_COUNT__ += 1;
            },
          },
        ],
      },
    ];
  });

  await page.routeWebSocket("ws://127.0.0.1:47331/api/events", (ws) => {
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

  await mountMockApp(page, async (cmd, args) => {
    if (cmd === "list_fleet") return [snap1];
    if (cmd === "get_server_detail") {
      return {
        snapshot: snap1,
        capabilities: { capabilityVersion: 2, maxPackagesPerOperation: 20, allowedLocalProbes: [], features: [], sshdPqKexDropIn: false, sshdKex: null },
        operations: [],
      };
    }
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47331, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: now, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
    if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.3", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en", theme: "dark", terminalFontSize: 14, preferProgramFilesOpenSsh: false };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.3", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_metric_history") return { range: "1h", points: [] };
    if (cmd === "get_checks") return { revision: 1, endpoints: [], recovery: [] };
    if (cmd === "get_production_helper") {
      return { installed: true, policyHash: "f".repeat(64), allowedServices: ["nginx.service"], candidateServices: ["nginx.service"], aptRefresh: true, packageUpdate: true, maxPackagesPerOperation: 20, distroPretty: "Ubuntu 24.04 LTS", ubuntuSupported: true, sshdPqKexDropIn: false };
    }
    if (cmd === "test_ssh_connection") {
      return {
        reachable: true, latencyMs: 18, knownHostsStatus: "pinned", agentAvailable: true, agentKeyCount: 1,
        distroId: "ubuntu", distroPretty: "Ubuntu 24.04 LTS", ubuntuSupported: true,
        detail: "OpenSSH handshake succeeded.", remediation: null, kex: null,
      };
    }
    if (cmd === "read_workload_logs") {
      return { target: "nginx.service", source: "journalctl", observedAt: now, lines: ["bounded line 1", "bounded line 2"] };
    }
    if (cmd === "start_log_stream") {
      return { streamId: "stream-wp1", serverId, kind: args.kind, targetId: args.targetId, runtime: args.runtime ?? null };
    }
    if (cmd === "stop_log_stream") return { stopped: true };
    if (cmd === "preview_action") {
      return { __error: true, ...nextPreviewError };
    }
    if (cmd === "list_terminals" || cmd === "list_snippets" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "list_detached_panes" || cmd === "list_rdp_profiles" || cmd === "list_rdp_sessions" || cmd === "discover_ssh_hosts" || cmd === "get_extensions" || cmd === "list_identity_profiles") {
      return [];
    }
    return { ok: true };
  });

  await page.goto(`${origin}/#token=${token}`);
  await page.getByRole("button", { name: "Open", exact: true }).first().click();

  // Surface 1: diagnostic-finding contextual slot with aria-controls, async in-flight/stale guard, non-panel isolation, error recovery & background snapshot-changed survival
  const findingCard = page.locator('[data-finding-id="workload-failed-nginx.service"]');
  const findingBtn = findingCard.locator('[data-context-action="inspect-diagnostic-finding"]');
  const asyncBtn = findingCard.locator('[data-context-action="async-diagnostic-finding"]');
  const throwBtn = findingCard.locator('[data-context-action="throw-diagnostic-finding"]');
  const noopBtn = findingCard.locator('[data-context-action="noop-diagnostic-finding"]');
  const findingPanel = findingCard.locator('[data-context-panel="1"]');

  await expect(findingBtn).toHaveAttribute("aria-expanded", "false");
  const pair = await findingCard.evaluate((el) => {
    const p = el.querySelector('[data-context-panel="1"]');
    const b = el.querySelector('[data-context-action="inspect-diagnostic-finding"]');
    return { panelId: p?.getAttribute("id"), ariaControls: b?.getAttribute("aria-controls") };
  });
  expect(pair.panelId).toMatch(/^sshbay-ext-panel-\d+$/);
  expect(pair.ariaControls).toBe(pair.panelId);

  // Async action shows in-flight content immediately, then collapsing cancels stale async resolution
  await asyncBtn.click();
  await expect(asyncBtn).toHaveAttribute("aria-expanded", "true");
  await expect(findingPanel).toContainText("In-flight diagnostic-finding...");
  await asyncBtn.click();
  await expect(asyncBtn).toHaveAttribute("aria-expanded", "false");
  await expect(findingPanel).toBeHidden();
  await page.evaluate(() => { for (const r of window.__EXT_RESOLVERS__) r(); });
  await expect(findingPanel).toBeHidden();
  await expect(asyncBtn).toHaveAttribute("aria-expanded", "false");

  // Throwing onInvoke recovers cleanly (panel hidden, aria-expanded false)
  await throwBtn.click();
  await expect(throwBtn).toHaveAttribute("aria-expanded", "false");
  await expect(findingPanel).toBeHidden();

  // Open inspect panel, invoke non-panel action -> panel & aria-expanded remain intact
  await findingBtn.click();
  await expect(findingBtn).toHaveAttribute("aria-expanded", "true");
  await expect(findingPanel).toContainText("Finding context: workload-failed-nginx.service (err)");
  await noopBtn.click();
  await expect.poll(() => page.evaluate(() => window.__EXT_NON_PANEL_COUNT__)).toBe(1);
  await expect(findingBtn).toHaveAttribute("aria-expanded", "true");
  await expect(findingPanel).toContainText("Finding context: workload-failed-nginx.service (err)");

  // Background snapshot-changed event must NOT wipe open contextual panel
  await expect.poll(() => Boolean(pushWsEvent)).toBe(true);
  pushWsEvent("snapshot-changed", { serverId });
  await page.waitForTimeout(150);
  await expect(findingBtn).toHaveAttribute("aria-expanded", "true");
  await expect(findingPanel).toContainText("Finding context: workload-failed-nginx.service (err)");

  const axeFindingSlot = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeFindingSlot.violations).toEqual([]);
  await findingBtn.click();
  await expect(findingBtn).toHaveAttribute("aria-expanded", "false");
  await expect(findingPanel).toBeHidden();

  // Surface 2: updates-summary contextual slot
  await page.getByRole("navigation").getByRole("button", { name: /^Updates/ }).click();
  const updatesBtn = page.locator('[data-context-surface="updates-summary"] [data-context-action="inspect-updates-summary"]');
  await updatesBtn.click();
  await expect(page.locator('[data-context-surface="updates-summary"] [data-context-panel="1"]')).toContainText("Updates context: 1 security / 1 eligible");

  // Surface 3: workload-logs (bounded + live stream lazy getter receiving streamed lines)
  await page.getByRole("navigation").getByRole("button", { name: "Workloads", exact: true }).click();
  await page.locator("details.workload-row summary").first().click();
  await page.getByRole("button", { name: "View bounded logs (60 lines)" }).click();
  const boundedBtn = page.locator('details.workload-row [data-context-surface="workload-logs"] [data-context-action="inspect-workload-logs"]');
  await boundedBtn.click();
  await expect(page.locator('details.workload-row [data-context-panel="1"]')).toContainText("Logs context (nginx.service): 2 line(s) | bounded line 2");

  await page.getByRole("button", { name: "Follow live (-f)" }).first().click();
  await expect(page.locator('[data-live-log-stream="stream-wp1"]')).toBeVisible();
  pushWsEvent("log-stream-data", { streamId: "stream-wp1", lines: ["live alpha", "live critical error"] });
  await expect(page.locator('[data-live-log-pre="1"]')).toContainText("live critical error");
  const liveBtn = page.locator('[data-live-log-stream="stream-wp1"] [data-context-action="inspect-workload-logs"]');
  await liveBtn.click();
  await expect(page.locator('[data-live-log-stream="stream-wp1"] [data-context-panel="1"]')).toContainText("Logs context (nginx.service): 2 line(s) | live critical error");

  // Surface 4a: guided error-notice contextual slot survives background snapshot-changed
  await page.getByRole("button", { name: "Review restart" }).first().click();
  const noticeSlot = page.locator('.banner-guided [data-context-surface="error-notice"]');
  await noticeSlot.locator('[data-context-action="inspect-error-notice"]').click();
  await expect(noticeSlot.locator('[data-context-panel="1"]')).toContainText("Error context: planNotFound - Preview expired.");
  pushWsEvent("snapshot-changed", { serverId });
  await page.waitForTimeout(150);
  await expect(noticeSlot.locator('[data-context-panel="1"]')).toContainText("Error context: planNotFound - Preview expired.");
  const axeErrorSlot = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeErrorSlot.violations).toEqual([]);

  // Surface 4b: unguided error-notice (!g && extSlot) renders cleanly and opens panel
  nextPreviewError = { code: "customUnknownError", message: "Custom unmapped failure.", status: 500 };
  await page.locator(".banner-guided").getByRole("button", { name: "Open Updates" }).click();
  await page.getByRole("button", { name: "Review package list refresh" }).click();
  const unguidedSlot = page.locator('.banner-guided[data-error-code="customUnknownError"] [data-context-surface="error-notice"]');
  await unguidedSlot.locator('[data-context-action="inspect-error-notice"]').click();
  await expect(unguidedSlot.locator('[data-context-panel="1"]')).toContainText("Error context: customUnknownError - Custom unmapped failure.");

  // Helper-setup jump focuses #helper-setup-card and SSH test slots survive background snapshot-changed
  nextPreviewError = { code: "actionHelperUnavailable", message: "Helper offline.", status: 503 };
  await page.getByRole("navigation").getByRole("button", { name: /^Updates/ }).click();
  await page.getByRole("button", { name: "Review package list refresh" }).click();
  await page.locator(".banner-guided").getByRole("button", { name: "Open helper setup" }).click();
  await expect(page.locator("#helper-setup-card")).toBeFocused();
  await page.getByRole("button", { name: "Test SSH & agent" }).click();
  await expect(page.getByText("Verified OpenSSH handshake (18 ms)")).toBeVisible();
  pushWsEvent("snapshot-changed", { serverId });
  await page.waitForTimeout(150);
  await expect(page.getByText("Verified OpenSSH handshake (18 ms)")).toBeVisible();
});
