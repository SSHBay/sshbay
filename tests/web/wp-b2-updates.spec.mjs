import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const origin = "http://127.0.0.1:47342";
const distDir = fileURLToPath(new URL("../../src/ui/dist", import.meta.url));
const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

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
    window.__TAURI_INTERNALS__ = {
      transformCallback: () => 1,
      invoke: async (tauriCmd, payload) => {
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

async function expectAccessible(page, label) {
  for (const theme of ["dark", "light"]) {
    await setTheme(page, theme);
    const res = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
    expect(res.violations, `${label} (${theme})`).toEqual([]);
  }
  await setTheme(page, "dark");
}

function makeServerSnapshot(serverId, items) {
  const now = new Date().toISOString();
  return {
    profile: {
      id: serverId,
      displayName: "Ubuntu Edge",
      alias: "ubuntu-edge",
      generation: 3,
      policyRevision: 2,
      access: { view: true, guidedActions: true, interactiveShell: true },
      target: { hostKey: "SHA256:testkey", machineId: "a".repeat(32), account: "ops", endpoint: "203.0.113.10:22" },
      direct: null,
      notes: "",
    },
    connection: {
      state: "connected",
      revision: "rev-1",
      hostKey: "SHA256:testkey",
      account: "ops",
      endpoint: "203.0.113.10:22",
      diagnostic: null,
      diagnosticDetail: null,
      cloneCollision: false,
    },
    metrics: null,
    workloads: {
      identity: { machineId: "a".repeat(32), bootId: "b1", account: "ops", hostname: "edge", observedAt: now, receivedAt: now, hostKey: "SHA256:testkey" },
      systemdState: "fresh",
      dockerState: "unavailable",
      pm2State: "unsupported",
      items: [],
    },
    updates: {
      identity: { machineId: "a".repeat(32), bootId: "b1", account: "ops", hostname: "edge", observedAt: now, receivedAt: now, hostKey: "SHA256:testkey" },
      state: "fresh",
      indexUpdatedAt: now,
      automaticUpdates: "Timer active / enabled",
      constraints: "Evaluated via read-only APT DepCache (some root-only pin files were unreadable; helper preview verifies exact root policy).",
      items,
    },
    cpuHistory: [],
    memoryHistory: [],
    diskHistory: [],
    errors: {},
  };
}

test("WP-B2: Updates renders DepCache badges, constraints, accessible empty-selection tab, Review blocker guidance, and German locale", async ({ page }) => {
  const serverId = "srv-wpb2-1";
  const calls = [];
  let previewAttempt = 0;

  const pkgItems = [
    {
      name: "curl",
      installed: "8.5.0-2ubuntu10.1",
      candidate: "8.5.0-2ubuntu10.2",
      category: "security",
      origin: "Ubuntu:noble-security",
      eligible: true,
      eligibilityState: "installable",
      reason: "Preview verifies exact version-pinned upgrade, holds and dpkg state.",
    },
    {
      name: "systemd",
      installed: "255.4-1ubuntu8.1",
      candidate: "255.4-1ubuntu8.2",
      category: "security",
      origin: "Ubuntu:noble-security",
      eligible: false,
      eligibilityState: "phased",
      reason: "Deferred by Ubuntu phased rollout policy until APT releases it for this machine.",
    },
    {
      name: "linux-oem-24.04",
      installed: "6.8.0-1",
      candidate: "6.8.0-2",
      category: "security",
      origin: "Ubuntu:noble-security",
      eligible: false,
      eligibilityState: "requiresRemoval",
      reason: "Upgrade requires removing conflicting or obsolete packages; guided updates enforce --no-remove.",
    },
    {
      name: "libfoo1",
      installed: "1.0-1",
      candidate: "1.0-2",
      category: "ubuntu",
      origin: "Ubuntu:noble-updates",
      eligible: false,
      eligibilityState: "dependencyConflict",
      reason: "Kept back by held or conflicting dependencies in APT DepCache.",
    },
    {
      name: "pin-pkg",
      installed: "2.0-1",
      candidate: "2.1-1",
      category: "ubuntu",
      origin: "Ubuntu:noble-updates",
      eligible: false,
      eligibilityState: "pinnedBlocked",
      reason: "Candidate is blocked by APT pin priority or release policy.",
    },
    {
      name: "over-budget-pkg",
      installed: "3.0-1",
      candidate: "3.1-1",
      category: "ubuntu",
      origin: "Ubuntu:noble-updates",
      eligible: false,
      eligibilityState: "unverified",
      reason: "Exceeded read-only DepCache check budget.",
    },
  ];

  const caps = {
    allowedServices: [],
    aptRefresh: true,
    packageUpdate: true,
    maxPackagesPerOperation: 20,
    policyHash: "c".repeat(64),
    capabilityVersion: 2,
    features: ["aptRefresh", "packageUpdate"],
    allowedLocalProbes: [],
    sshdPqKexDropIn: false,
  };

  await installDesktopShim(page);
  await mountMockApp(page, async (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "get_ui_prefs") return { theme: "dark", timezone: "UTC", locale: "en", preferProgramFilesOpenSsh: false };
    if (cmd === "get_edition_info") return { edition: "openSource", version: "0.1.4", proUrl: "https://sshbay.com/pro" };
    if (cmd === "get_extensions" || cmd === "list_rdp_profiles" || cmd === "list_rdp_sessions" || cmd === "list_identity_profiles" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "list_terminals" || cmd === "list_detached_panes" || cmd === "list_log_streams" || cmd === "discover_ssh_hosts" || cmd === "commander_list_transfers" || cmd === "list_snippets") return [];
    if (cmd === "list_assets") return { assets: [], duplicates: [] };
    if (cmd === "list_asset_suggestions") return [];
    if (cmd === "list_server_tags" || cmd === "get_server_auth_modes" || cmd === "get_server_transfer_protocols") return {};
    if (cmd === "get_alert_thresholds") return { cpuPercent: 85, memoryPercent: 85, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, url: null, token: null };
    if (cmd === "get_retention") return { minuteAggregateDays: 7, activityDays: 90, databaseBytes: 4096 };
    if (cmd === "list_fleet") return [makeServerSnapshot(serverId, pkgItems)];
    if (cmd === "get_server_detail") return { snapshot: makeServerSnapshot(serverId, pkgItems), capabilities: caps, operations: [] };
    if (cmd === "refresh_server") return { queued: true };
    if (cmd === "preview_action") {
      previewAttempt += 1;
      const blockers = previewAttempt === 1
        ? ["The action profile is unavailable: noEligibleUpdate."]
        : [
            "The action profile is unavailable: packageRequiresRemoval.",
            "Upgrade requires removing package(s) (linux-old); guided policy enforces --no-remove.",
          ];
      return {
        id: `plan-${previewAttempt}`,
        operationId: `op-${previewAttempt}`,
        serverId,
        generation: 3,
        policyRevision: 2,
        displayName: "Ubuntu Edge",
        alias: "ubuntu-edge",
        endpoint: "203.0.113.10:22",
        account: "ops",
        hostKey: "SHA256:testkey",
        machineId: "a".repeat(32),
        kind: "packageUpdate",
        targets: args.targets,
        manifestHash: "d".repeat(64),
        expiresAt: new Date(Date.now() + 180_000).toISOString(),
        executable: false,
        status: "previewReady",
        blockers,
        impact: ["Upgrade 1 version-pinned Ubuntu package(s) without removals or downgrades."],
        preconditions: ["Baseline must match."],
        verification: ["Verify dpkg state."],
        recovery: "No verified rollback",
        packages: [],
        workload: null,
        executionDescription: "Upgrade 1 version-pinned Ubuntu package(s).",
        adapterVersion: "ubuntu-production-v1",
      };
    }
    return {};
  });

  await page.goto(origin);
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await page.getByRole("navigation").getByRole("button", { name: /^Updates/ }).click();

  await expect(page.getByText(/root-only pin files were unreadable/i)).toBeVisible();
  await expect(page.getByText("Ready", { exact: true })).toBeVisible();
  await expect(page.getByText("Phased (deferred)", { exact: true })).toBeVisible();
  await expect(page.getByText("Needs full-upgrade", { exact: true })).toBeVisible();
  await expect(page.getByRole("checkbox", { name: "Select curl" })).toBeVisible();
  await expect(page.getByRole("checkbox", { name: "Select systemd" })).toHaveCount(0);
  await expect(page.getByRole("checkbox", { name: "Select linux-oem-24.04" })).toHaveCount(0);
  await expectAccessible(page, "WP-B2 Updates security tab");

  // All-ineligible tab ("Ubuntu") must keep accessible column header (0 axe violations).
  await page.getByRole("button", { name: "Ubuntu", exact: true }).click();
  await expect(page.getByText("Dependency conflict", { exact: true })).toBeVisible();
  await expect(page.getByText("Pinned / blocked", { exact: true })).toBeVisible();
  await expect(page.getByText("Unverified", { exact: true })).toBeVisible();
  await expectAccessible(page, "WP-B2 Updates all-ineligible Ubuntu tab");

  // Switch back to security tab and trigger Review blocker for legacy noEligibleUpdate.
  await page.getByRole("button", { name: /^Ubuntu security/ }).click();
  await page.getByRole("checkbox", { name: "Select curl" }).check();
  await page.getByRole("button", { name: "Review package change (1)" }).click();

  const alertBox = page.locator('.banner.err[data-blocker-code="noEligibleUpdate"]');
  await expect(alertBox).toBeVisible();
  await expect(alertBox).toContainText("Why?");
  await expect(alertBox).toContainText("What to do:");
  const refreshBtn = alertBox.getByRole("button", { name: "Refresh available updates" });
  await expect(refreshBtn).toHaveClass(/primary/);
  await expectAccessible(page, "WP-B2 Review noEligibleUpdate blocker");

  await refreshBtn.click();
  await expect(page.getByRole("heading", { name: "Package candidates" })).toBeVisible();
  await expect(page.locator('.banner.ok[role="status"]')).toContainText("Re-reading live APT cache");
  expect(
    calls.some((c) => c.cmd === "refresh_server" && c.args.serverId === serverId && c.args.updates === true && c.args.metrics === false),
  ).toBe(true);

  // Trigger Review blocker for packageRequiresRemoval: Open SSH terminal must be primary.
  await page.getByRole("checkbox", { name: "Select curl" }).check();
  await page.getByRole("button", { name: "Review package change (1)" }).click();
  const removalBox = page.locator('.banner.err[data-blocker-code="packageRequiresRemoval"]');
  await expect(removalBox).toBeVisible();
  await expect(removalBox).toContainText("linux-old");
  await expect(removalBox).toContainText("--no-remove");
  await expect(removalBox.getByRole("button", { name: "Open SSH terminal" })).toHaveClass(/primary/);
  await expectAccessible(page, "WP-B2 Review packageRequiresRemoval blocker");
});

test("WP-B2: German locale renders localized DepCache pills and reasons without mixed EN/DE text", async ({ page }) => {
  const serverId = "srv-wpb2-de";
  const pkgItems = [
    {
      name: "linux-oem-24.04",
      installed: "6.8.0-1",
      candidate: "6.8.0-2",
      category: "security",
      origin: "Ubuntu:noble-security",
      eligible: false,
      eligibilityState: "requiresRemoval",
      reason: "Upgrade requires removing conflicting or obsolete packages; guided updates enforce --no-remove.",
    },
  ];
  await installDesktopShim(page);
  await mountMockApp(page, async (cmd) => {
    if (cmd === "get_ui_prefs") return { theme: "dark", timezone: "UTC", locale: "de", preferProgramFilesOpenSsh: false };
    if (cmd === "get_edition_info") return { edition: "openSource", version: "0.1.4", proUrl: "https://sshbay.com/pro" };
    if (cmd === "get_extensions" || cmd === "list_rdp_profiles" || cmd === "list_rdp_sessions" || cmd === "list_identity_profiles" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "list_terminals" || cmd === "list_detached_panes" || cmd === "list_log_streams" || cmd === "discover_ssh_hosts" || cmd === "commander_list_transfers" || cmd === "list_snippets") return [];
    if (cmd === "list_assets") return { assets: [], duplicates: [] };
    if (cmd === "list_asset_suggestions") return [];
    if (cmd === "list_server_tags" || cmd === "get_server_auth_modes" || cmd === "get_server_transfer_protocols") return {};
    if (cmd === "get_alert_thresholds") return { cpuPercent: 85, memoryPercent: 85, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, url: null, token: null };
    if (cmd === "get_retention") return { minuteAggregateDays: 7, activityDays: 90, databaseBytes: 4096 };
    if (cmd === "list_fleet") return [makeServerSnapshot(serverId, pkgItems)];
    if (cmd === "get_server_detail") return { snapshot: makeServerSnapshot(serverId, pkgItems), capabilities: null, operations: [] };
    return {};
  });

  await page.goto(origin);
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await page.getByRole("navigation").getByRole("button", { name: /^Updates/ }).click();
  await expect(page.getByText("Erfordert full-upgrade", { exact: true })).toBeVisible();
  await expect(page.getByText(/erfordert das Entfernen anderer Pakete/)).toBeVisible();
  await expectAccessible(page, "WP-B2 Updates German locale");
});
