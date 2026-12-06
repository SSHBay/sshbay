import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const origin = "http://127.0.0.1:47355";
const distDir = fileURLToPath(new URL("../../src/ui/dist", import.meta.url));
const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const serverId = "50000000-0000-4000-8000-000000000001";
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
    const callbacks = new Map();
    const listeners = new Map();
    let nextId = 1;
    window.__LAST_CLIPBOARD__ = "";
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async (text) => {
          window.__LAST_CLIPBOARD__ = String(text);
        },
      },
    });
    window.__TAURI_INTERNALS__ = {
      transformCallback: (cb) => {
        const id = nextId++;
        callbacks.set(id, cb);
        return id;
      },
      unregisterCallback: (id) => { callbacks.delete(id); },
      invoke: async (tauriCmd, payload) => {
        if (tauriCmd === "plugin:event|listen") {
          const list = listeners.get(payload.event) ?? [];
          list.push(payload.handler);
          listeners.set(payload.event, list);
          return payload.handler;
        }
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

function makeServerSnapshot() {
  const now = new Date().toISOString();
  return {
    profile: {
      id: serverId,
      displayName: "Bastion Core",
      alias: "bastion-core",
      generation: 1,
      policyRevision: 1,
      access: { view: true, guidedActions: true, interactiveShell: true },
      target: { hostKey: "SHA256:" + "A".repeat(43), machineId: "a".repeat(32), account: "ops", endpoint: "198.51.100.10:22" },
    },
    connection: {
      state: "connected",
      revision: "rev-1",
      hostKey: "SHA256:" + "A".repeat(43),
      account: "ops",
      endpoint: "198.51.100.10:22",
      diagnostic: null,
      diagnosticDetail: null,
    },
    metrics: {
      identity: { machineId: "a".repeat(32), bootId: "boot-1", account: "ops", hostname: "bastion-core", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
      cpuPercent: 18,
      memoryPercent: 25,
      diskPercent: 19,
      uptimeSeconds: 86400,
      memoryTotalBytes: 8_000_000_000,
      memoryAvailableBytes: 6_000_000_000,
      load1: 0.3,
      cpus: 4,
      rebootRequired: false,
      cpuState: "fresh",
      memoryState: "fresh",
      diskState: "fresh",
      uptimeState: "fresh",
      disks: [{ mount: "/", totalBytes: 64_000_000_000, availableBytes: 52_000_000_000, usedPercent: 19, totalInodes: 2000000, availableInodes: 1950000, inodePercent: 2 }],
    },
    workloads: {
      identity: { machineId: "a".repeat(32), bootId: "boot-1", account: "ops", hostname: "bastion-core", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
      systemdState: "fresh",
      dockerState: "fresh",
      pm2State: "unsupported",
      items: [],
    },
    updates: {
      identity: { machineId: "a".repeat(32), bootId: "boot-1", account: "ops", hostname: "bastion-core", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
      state: "fresh",
      indexUpdatedAt: now,
      automaticUpdates: "Timer active",
      constraints: "OK",
      items: [],
    },
    cpuHistory: [12, 18],
    memoryHistory: [24, 25],
    diskHistory: [19, 19],
    errors: {},
  };
}

test.describe("WP-05, WP-06 & WP-07 Responsive Layout, Collapsible Sidebar & Guided RDP CredSSP", () => {
  test("7-viewport DPI matrix, container queries, chart cap, workspace width prefs, and split-terminal resize", async ({ page }) => {
    const snap = makeServerSnapshot();
    const calls = [];
    let uiPrefs = {
      timezone: "local",
      locale: "en",
      theme: "dark",
      themeExplicit: true,
      layoutWidth: "wide",
      sidebarMode: "pinned",
    };
    const terminals = [
      { sessionId: "term-1", serverId, displayName: "Bastion Core", alias: "bastion-core", cols: 100, rows: 30, startedAt: new Date().toISOString() },
      { sessionId: "term-2", serverId, displayName: "Bastion Core", alias: "bastion-core", cols: 100, rows: 30, startedAt: new Date().toISOString() },
    ];

    await installDesktopShim(page);
    await mountMockApp(page, (cmd, args) => {
      calls.push({ cmd, args });
      if (cmd === "list_fleet") return [snap];
      if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
      if (cmd === "get_metric_history") {
        return {
          range: "1h",
          bucketMinutes: 1,
          points: [
            { at: "2026-12-06T12:00:00Z", cpu: 15, memory: 24, disk: 19, samples: 1 },
            { at: "2026-12-06T12:05:00Z", cpu: 20, memory: 25, disk: 19, samples: 1 },
          ],
          cpu: { latest: 20, avg: 17.5, peak: 20 },
          memory: { latest: 25, avg: 24.5, peak: 25 },
          disk: { latest: 19, avg: 19, peak: 19 },
        };
      }
      if (cmd === "get_ui_prefs") return uiPrefs;
      if (cmd === "set_ui_prefs") {
        uiPrefs = { ...uiPrefs, ...args };
        return uiPrefs;
      }
      if (cmd === "list_terminals") return terminals;
      if (cmd === "get_terminal_replay") return { sessionId: args.sessionId, data: "", seq: 0 };
      if (cmd === "terminal_resize") return { resized: true };
      if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.4", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 2, minuteBuckets: 2, walReclaimed: true, permanentReplayMarkers: true };
      if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47323, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
      if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.4", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
      if (cmd === "commander_list_local") return { path: "C:\\Users\\ops", parent: "C:\\Users", roots: [{ label: "C:", path: "C:\\", kind: "drive" }], truncated: false, entries: [] };
      if (cmd === "commander_list_remote") return { path: "/home/ops", parent: "/home", homeDir: "/home/ops", truncated: false, entries: [] };
      if (cmd === "list_server_tags" || cmd === "get_server_auth_modes" || cmd === "get_server_transfer_protocols") return {};
      if (cmd === "get_transfer_settings") return { maxConcurrent: 2, bandwidthCapKbps: 0, preserveTimestamps: true };
      return [];
    });

    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(origin);
    await page.getByRole("button", { name: "Open", exact: true }).click();
    await expect(page.locator(".history-svg")).toBeVisible();

    const viewports = [
      [640, 460],
      [853, 480],
      [960, 540],
      [1280, 720],
      [1920, 1080],
      [3440, 1440],
      [5120, 1440],
    ];
    for (const [width, height] of viewports) {
      await page.setViewportSize({ width, height });
      const metrics = await page.evaluate(() => {
        const svg = document.querySelector(".history-svg");
        return {
          scrollW: document.documentElement.scrollWidth,
          clientW: document.documentElement.clientWidth,
          svgH: svg ? svg.getBoundingClientRect().height : 0,
        };
      });
      expect(metrics.scrollW).toBeLessThanOrEqual(metrics.clientW);
      expect(metrics.svgH).toBeLessThanOrEqual(280);
    }

    await page.setViewportSize({ width: 1920, height: 1080 });
    await page.getByRole("button", { name: "Settings", exact: true }).click();
    await expect(page.getByRole("navigation", { name: "Settings sections" })).toBeVisible();
    await expect.poll(async () =>
      page.evaluate(() => {
        const el = document.querySelector(".settings-grid");
        if (!el || !el.isConnected) return null;
        const cs = getComputedStyle(el);
        if (!cs.display) return null;
        return { display: cs.display, cols: cs.gridTemplateColumns.trim().split(/\s+/).length };
      }),
    ).toEqual({ display: "grid", cols: 2 });

    await page.getByRole("button", { name: "Full width", exact: true }).click();
    await expect(page.locator("html")).toHaveAttribute("data-layout-width", "full");
    expect(calls.some((c) => c.cmd === "set_ui_prefs" && c.args.layoutWidth === "full")).toBe(true);

    await page.getByRole("button", { name: "Terminal", exact: true }).click();
    calls.length = 0;
    await page.getByRole("button", { name: "Split view", exact: true }).click();
    await expect.poll(() => {
      const resized = new Set(calls.filter((c) => c.cmd === "terminal_resize").map((c) => c.args.sessionId));
      return resized.has("term-1") && resized.has("term-2");
    }).toBe(true);

    await page.getByRole("button", { name: "Overview", exact: true }).click();
    calls.length = 0;
    await page.getByRole("button", { name: "Terminal", exact: true }).click();
    await expect.poll(() => {
      const resized = new Set(calls.filter((c) => c.cmd === "terminal_resize").map((c) => c.args.sessionId));
      return resized.has("term-1") && resized.has("term-2");
    }).toBe(true);
  });

  test("WP-06 collapsible/pinnable sidebar rail, WCAG 1.4.13 hoverable tooltip, narrow modal drawer & Dark/Light axe", async ({ page }) => {
    const snap = makeServerSnapshot();
    let uiPrefs = { timezone: "local", locale: "en", theme: "dark", themeExplicit: true, layoutWidth: "wide", sidebarMode: "pinned" };

    await installDesktopShim(page);
    await mountMockApp(page, (cmd, args) => {
      if (cmd === "list_fleet") return [snap];
      if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
      if (cmd === "get_ui_prefs") return uiPrefs;
      if (cmd === "set_ui_prefs") { uiPrefs = { ...uiPrefs, ...args }; return uiPrefs; }
      if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.4", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
      if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47323, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
      if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.4", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
      if (cmd === "list_server_tags" || cmd === "get_server_auth_modes" || cmd === "get_server_transfer_protocols") return {};
      if (cmd === "get_transfer_settings") return { maxConcurrent: 2, bandwidthCapKbps: 0, preserveTimestamps: true };
      return [];
    });

    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(origin);
    await page.getByRole("button", { name: "Open", exact: true }).click();
    await expect(page.locator("html")).toHaveAttribute("data-sidebar-effective", "pinned");

    await page.getByRole("button", { name: "Collapse sidebar to icon rail" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-sidebar-effective", "rail");
    await expect.poll(() =>
      page.locator("aside.sidebar").evaluate((el) => Math.round(el.getBoundingClientRect().width)),
    ).toBe(60);
    await expect(page.getByRole("button", { name: "Files", exact: true })).toBeVisible();

    const filesBtn = page.getByRole("button", { name: "Files", exact: true });
    await filesBtn.hover();
    const tip = page.locator("#sshbay-rail-tooltip");
    await expect(tip).toBeVisible();
    await expect(tip).toHaveText("Files");
    await tip.hover();
    await expect(tip).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(tip).toBeHidden();

    expect((await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()).violations).toEqual([]);
    await setTheme(page, "light");
    expect((await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()).violations).toEqual([]);
    await setTheme(page, "dark");

    await page.getByRole("button", { name: "Pin expanded sidebar" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-sidebar-effective", "pinned");

    await page.setViewportSize({ width: 760, height: 600 });
    await expect(page.locator("html")).toHaveAttribute("data-sidebar-effective", "rail");

    const openDrawerBtn = page.getByRole("button", { name: "Open navigation menu" });
    await openDrawerBtn.click();
    await expect(page.locator("html")).toHaveAttribute("data-sidebar-drawer", "open");
    await expect(page.locator("aside.sidebar")).toHaveAttribute("role", "dialog");
    await expect(page.locator("aside.sidebar")).toHaveAttribute("aria-modal", "true");
    const drawerChecks = await page.evaluate(() => ({
      workspaceInert: Boolean(document.querySelector(".workspace")?.inert),
      skipLinkInert: Boolean(document.querySelector(".skip-link")?.inert),
      workspaceWidth: Math.round(document.querySelector(".workspace")?.getBoundingClientRect().width ?? 0),
    }));
    expect(drawerChecks.workspaceInert).toBe(true);
    expect(drawerChecks.skipLinkInert).toBe(true);
    expect(drawerChecks.workspaceWidth).toBeGreaterThan(200);
    await page.keyboard.press("Shift+Tab");
    expect(await page.evaluate(() => document.querySelector("aside.sidebar")?.contains(document.activeElement))).toBe(true);
    await page.evaluate(() => {
      const d = document.createElement("dialog");
      d.id = "tmp-nested-dlg";
      document.body.appendChild(d);
      d.showModal();
    });
    await page.keyboard.press("Escape");
    await expect(page.locator("html")).toHaveAttribute("data-sidebar-drawer", "open");
    await page.evaluate(() => { document.getElementById("tmp-nested-dlg")?.remove(); });
    expect((await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()).violations).toEqual([]);

    await page.keyboard.press("Escape");
    await expect(page.locator("html")).toHaveAttribute("data-sidebar-drawer", "closed");
    await expect(page.locator("aside.sidebar")).not.toHaveAttribute("role", "dialog");
    await expect(openDrawerBtn).toBeFocused();

    await page.evaluate(() => { document.documentElement.setAttribute("dir", "rtl"); });
    await page.getByRole("button", { name: "Files", exact: true }).hover();
    await expect(tip).toBeVisible();
    const rtlPos = await tip.evaluate((el) => ({ left: el.style.left, right: el.style.right }));
    expect(rtlPos.left).toBe("auto");
    expect(rtlPos.right).toMatch(/^\d+px$/);
    await page.keyboard.press("Escape");
    await page.evaluate(() => { document.documentElement.setAttribute("dir", "ltr"); });

    await page.setViewportSize({ width: 1280, height: 800 });
    await expect(page.locator("html")).toHaveAttribute("data-sidebar-effective", "pinned");
  });

  test("WP-07 Guided RDP CredSSP wizard, Decision 4A dedicated loopback IP, read-only CredMan diagnostics, Web isolation & DE parity", async ({ page }) => {
    const snap = makeServerSnapshot();
    let rdpProfiles = [];
    let credScenario = "warnings";

    await installDesktopShim(page);
    await mountMockApp(page, (cmd, args) => {
      if (cmd === "list_fleet") return [snap];
      if (cmd === "list_rdp_profiles") return rdpProfiles;
      if (cmd === "save_rdp_profile") {
        const saved = {
          id: args.id ?? "rdp-1",
          ...args,
          useDedicatedLoopback: Boolean(args.bastionServerId && args.useDedicatedLoopback),
          dedicatedLoopbackIp: args.bastionServerId && args.useDedicatedLoopback ? "127.0.42.19" : null,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        };
        rdpProfiles = [saved];
        return saved;
      }
      if (cmd === "check_windows_credman_target") {
        if (credScenario === "warnings") {
          return {
            target: `TERMSRV/${args.host}`,
            exists: false,
            username: null,
            wrongCredentialTypeGeneric: true,
            mistargetedWithPort: true,
            portTargetChecked: `TERMSRV/${args.host}:${args.localPort ?? 13389}`,
            conflictingProfiles: ["Other-Win-VPS"],
            platformSupported: true,
          };
        }
        return {
          target: `TERMSRV/${args.host}`,
          exists: true,
          username: ".\\Administrator",
          wrongCredentialTypeGeneric: false,
          mistargetedWithPort: false,
          portTargetChecked: null,
          conflictingProfiles: [],
          platformSupported: true,
        };
      }
      if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en", theme: "dark", themeExplicit: true };
      if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.4", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
      if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47323, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
      if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.4", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
      if (cmd === "list_server_tags" || cmd === "get_server_auth_modes" || cmd === "get_server_transfer_protocols") return {};
      if (cmd === "get_transfer_settings") return { maxConcurrent: 2, bandwidthCapKbps: 0, preserveTimestamps: true };
      return [];
    });

    await page.setViewportSize({ width: 1280, height: 860 });
    await page.goto(origin);
    await page.getByRole("button", { name: "New RDP profile" }).click();

    const dlg = page.locator("dialog[open]");
    await expect(dlg).toContainText("Zero-password RDP auto-logon (Windows Credential Manager)");
    await expect(dlg).toContainText("SSH private-key authentication secures only the SSH -L tunnel.");

    await dlg.locator("select").first().selectOption(serverId);
    await dlg.getByPlaceholder("e.g. Win-AD-01 or Ubuntu xrdp").fill("Win-VPS-01");
    await dlg.getByPlaceholder("0 (Auto)").fill("13389");
    await dlg.getByPlaceholder("e.g. Administrator").fill("opsadmin");

    await expect(dlg).toContainText("TERMSRV/127.0.0.1");
    await expect(dlg).not.toContainText("TERMSRV/127.0.0.1:13389");
    await expect(dlg).toContainText(".\\opsadmin");

    await dlg.getByRole("button", { name: "Check saved credential" }).click();
    await expect(dlg).toContainText("Generic Credential exists");
    await expect(dlg).toContainText("saved with a port suffix (TERMSRV/127.0.0.1:13389)");
    await expect(dlg).toContainText("Local port conflict on 127.0.0.1:13389: already configured on Other-Win-VPS.");

    await dlg.getByPlaceholder("e.g. Administrator").fill("CORP\\opsadmin");
    await expect(dlg).toContainText("Using your full account identifier as entered: CORP\\opsadmin.");
    await dlg.getByPlaceholder("e.g. Administrator").fill("opsadmin");

    await page.setViewportSize({ width: 640, height: 700 });
    await expect.poll(async () =>
      dlg.locator(".form-grid").first().evaluate((el) =>
        el.isConnected ? getComputedStyle(el).gridTemplateColumns.trim().split(/\s+/).length : 0,
      ),
    ).toBe(1);
    await page.setViewportSize({ width: 1280, height: 860 });

    await dlg.getByLabel("Isolate saved credential with dedicated loopback IP (127.0.x.y)").check();
    await expect(dlg).toContainText("TERMSRV/127.0.x.y");
    await expect(dlg).not.toContainText("Generic Credential exists");
    await dlg.getByRole("button", { name: "Save RDP profile" }).click();
    await expect(page.getByText("127.0.42.19:13389")).toBeVisible();

    credScenario = "found";
    await page.getByRole("button", { name: "Edit RDP profile Win-VPS-01" }).click();
    await expect(dlg).toContainText("Assigned local IP: 127.0.42.19");
    await expect(dlg).toContainText("TERMSRV/127.0.42.19");
    await dlg.getByRole("button", { name: "Check saved credential" }).click();
    await expect(dlg).toContainText("Saved Windows credential found for TERMSRV/127.0.42.19");

    expect((await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()).violations).toEqual([]);
    await dlg.getByRole("button", { name: "Cancel" }).click();

    const enSrc = fs.readFileSync(fileURLToPath(new URL("../../src/ui/src/i18n-en-b567.ts", import.meta.url)), "utf8");
    const deSrc = fs.readFileSync(fileURLToPath(new URL("../../src/ui/src/i18n-locale-de-b567.ts", import.meta.url)), "utf8");
    const parseKeys = (txt) => [...txt.matchAll(/^\s*"([^"]+)"\s*:/gm)].map((m) => m[1]).sort();
    expect(parseKeys(enSrc)).toEqual(parseKeys(deSrc));
    expect(parseKeys(enSrc).length).toBeGreaterThanOrEqual(45);
  });

  test("WP-07 Browser Web Access hides desktop-only Credential Manager check and launch actions", async ({ page }) => {
    const snap = makeServerSnapshot();
    await mountMockApp(page, (cmd) => {
      if (cmd === "list_fleet") return [snap];
      if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en", theme: "dark", themeExplicit: true };
      if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.4", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
      if (cmd === "get_web_access") return { enabled: true, running: true, configuredPort: 47355, activePort: 47355, bindAddress: "127.0.0.1", url: `${origin}/#token=${webToken}`, token: webToken, connectedClients: 1, lastError: null };
      if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.4", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
      if (cmd === "list_server_tags" || cmd === "get_server_auth_modes" || cmd === "get_server_transfer_protocols") return {};
      if (cmd === "get_transfer_settings") return { maxConcurrent: 2, bandwidthCapKbps: 0, preserveTimestamps: true };
      return [];
    });

    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(`${origin}/#token=${webToken}`);
    await page.getByRole("button", { name: "New RDP profile" }).click();
    const dlg = page.locator("dialog[open]");
    await expect(dlg).toContainText("desktop-only for security");
    await expect(dlg.getByRole("button", { name: "Check saved credential" })).toHaveCount(0);
    await expect(dlg.getByRole("button", { name: "Open Windows Credential Manager" })).toHaveCount(0);
  });
});
