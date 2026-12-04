import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const token = "f".repeat(64);
const origin = "http://127.0.0.1:47339";
const distDir = fileURLToPath(new URL("../../src/ui/dist", import.meta.url));

async function mountMockApp(page, handleInvoke) {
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

test("WP-1b Unified Assets, CRUD/Clear, Conflict Merge, Split/Delete, Schema Backups & WCAG 2.2 AA", async ({ page }) => {
  const now = "2026-12-02T22:00:00Z";
  const srvId = "50000000-0000-4000-8000-000000000001";
  const rdpId = "60000000-0000-4000-8000-000000000001";
  let theme = "dark";
  let lastUpdateArgs = null;
  let forceConflictOnce = true;
  const guardedCalls = [];

  // Uses exact Rust camelCase JSON contract (sharedHost, capabilities object, profileLabel/profileEndpoint).
  let assets = [
    {
      id: "asset-ssh-1",
      displayName: "Win Bastion Target",
      osFamily: "windows",
      osDistro: "windows",
      osVersion: "10.0",
      osBuild: "20348",
      arch: "x86_64",
      osSource: "probe_verified",
      osVerifiedAt: now,
      identityEpoch: 2,
      notes: "Dual-transport Windows server",
      managementState: "unsupportedPlatform",
      managementStateLabel: "Unsupported Platform",
      transports: [
        {
          id: "tr-ssh-1",
          assetId: "asset-ssh-1",
          transportKind: "ssh",
          sshServerId: srvId,
          rdpProfileId: null,
          profileLabel: "win-ssh",
          profileEndpoint: "10.0.10.5:22",
          isPrimary: true,
          boundGeneration: 1,
          boundTargetHash: "a".repeat(64),
          capabilities: {},
          capabilitiesCheckedAt: null,
          createdAt: now,
          updatedAt: now,
        },
      ],
      createdAt: now,
      updatedAt: now,
    },
    {
      id: "asset-rdp-1",
      displayName: "Win RDP Profile",
      osFamily: "unknown",
      osDistro: null,
      osVersion: null,
      osBuild: null,
      arch: null,
      osSource: "unverified",
      osVerifiedAt: null,
      identityEpoch: 5,
      notes: null,
      managementState: "connectionOnly",
      managementStateLabel: "Connection Only (Inventory Unavailable)",
      transports: [
        {
          id: "tr-rdp-1",
          assetId: "asset-rdp-1",
          transportKind: "rdp",
          sshServerId: null,
          rdpProfileId: rdpId,
          profileLabel: "Win RDP",
          profileEndpoint: "10.0.10.5:3389",
          isPrimary: true,
          boundGeneration: null,
          boundTargetHash: "b".repeat(64),
          capabilities: {},
          capabilitiesCheckedAt: null,
          createdAt: now,
          updatedAt: now,
        },
      ],
      createdAt: now,
      updatedAt: now,
    },
  ];
  let suggestions = [
    {
      sharedHost: "10.0.10.5",
      assetIds: ["asset-ssh-1", "asset-rdp-1"],
      displayNames: ["Win Bastion Target", "Win RDP Profile"],
    },
  ];
  const backups = [
    {
      filename: "control.sqlite3.pre-v4-20261202T220000Z.bak",
      kind: "preV4",
      sizeBytes: 131072,
      modifiedAt: now,
      schemaVersion: 3,
    },
  ];

  await mountMockApp(page, async (cmd, args) => {
    if (cmd === "list_fleet") {
      return [
        {
          profile: {
            id: srvId,
            displayName: "Win Bastion Target",
            alias: "win-ssh",
            generation: 1,
            policyRevision: 1,
            access: { view: true, guidedActions: false, interactiveShell: true },
            target: null,
          },
          connection: { state: "disconnected", revision: "r0", hostKey: null, account: null, endpoint: null, diagnostic: null, diagnosticDetail: null, cloneCollision: false },
          metrics: null, workloads: null, updates: null, cpuHistory: [], memoryHistory: [], diskHistory: [], errors: {},
        },
      ];
    }
    if (cmd === "list_assets") return assets;
    if (cmd === "list_asset_suggestions") return suggestions;
    if (cmd === "list_schema_backups") return backups;
    if (cmd === "create_asset") {
      const created = {
        id: "asset-new-1",
        displayName: args.displayName,
        osFamily: args.osFamily ?? "unknown",
        osDistro: args.osDistro ?? null,
        osVersion: args.osVersion ?? null,
        osBuild: args.osBuild ?? null,
        arch: args.arch ?? null,
        osSource: (args.osFamily ?? "unknown") === "unknown" ? "unverified" : "user_declared",
        osVerifiedAt: null,
        identityEpoch: 1,
        notes: args.notes ?? null,
        managementState: "unknownSecurityStatus",
        transports: [],
        createdAt: now,
        updatedAt: now,
      };
      assets = [...assets, created];
      return created;
    }
    if (cmd === "update_asset_metadata") {
      lastUpdateArgs = args;
      const target = assets.find((a) => a.id === args.assetId);
      if (target) {
        if (args.displayName !== undefined) target.displayName = args.displayName;
        if (args.osDistro !== undefined) target.osDistro = args.osDistro || null;
        if (args.osVersion !== undefined) target.osVersion = args.osVersion || null;
        if (args.osBuild !== undefined) target.osBuild = args.osBuild || null;
        if (args.arch !== undefined) target.arch = args.arch || null;
        if (args.notes !== undefined) target.notes = args.notes || null;
      }
      return target;
    }
    // Like the backend, refuse a guarded asset mutation that does not carry the loaded epoch.
    if (["merge_assets", "split_asset_transport", "delete_asset"].includes(cmd)) {
      guardedCalls.push({ cmd, args });
      const sourceMissing = cmd === "merge_assets" && typeof args.expectedSourceIdentityEpoch !== "number";
      if (typeof args.expectedIdentityEpoch !== "number" || sourceMissing) {
        return { __error: true, status: 400, code: "invalidArguments", message: "Invalid command arguments." };
      }
    }
    if (cmd === "merge_assets") {
      if (forceConflictOnce && !args.forceOnConflict) {
        forceConflictOnce = false;
        return { __error: true, status: 409, code: "assetIdentityConflict", message: "Conflicting host identities detected." };
      }
      const target = assets.find((a) => a.id === args.targetAssetId);
      const source = assets.find((a) => a.id === args.sourceAssetId);
      target.osSource = args.forceOnConflict ? "conflicting" : "user_declared";
      target.transports = [...target.transports, ...source.transports.map((t) => ({ ...t, assetId: target.id }))];
      assets = assets.filter((a) => a.id !== source.id);
      suggestions = [];
      return target;
    }
    if (cmd === "split_asset_transport") {
      const orig = assets.find((a) => a.transports.some((t) => t.id === args.transportId));
      const moved = orig.transports.find((t) => t.id === args.transportId);
      orig.transports = orig.transports.filter((t) => t.id !== args.transportId);
      const created = {
        id: "asset-split-2",
        displayName: moved.profileLabel,
        osFamily: "unknown",
        osDistro: null, osVersion: null, osBuild: null, arch: null,
        osSource: "unverified", osVerifiedAt: null, identityEpoch: 1, notes: null,
        managementState: "connectionOnly",
        transports: [{ ...moved, assetId: "asset-split-2", isPrimary: true }],
        createdAt: now, updatedAt: now,
      };
      assets = [...assets, created];
      return { originalAsset: orig, newAsset: created };
    }
    if (cmd === "delete_asset") {
      assets = assets.filter((a) => a.id !== args.assetId);
      return { deleted: true, deletedServers: 0, affectedRdpProfiles: 0 };
    }
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en", theme };
    if (cmd === "set_ui_prefs") {
      if (args.theme) theme = args.theme;
      return { timezone: "local", locale: "en", theme };
    }
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47323, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: now, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
    if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.3", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.3", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "list_server_tags") return {};
    if (cmd === "get_ssh_client_kex_info") return { clientPath: "C:\\Windows\\System32\\OpenSSH\\ssh.exe", clientVersion: "OpenSSH_for_Windows_9.5p1", supportedKex: [], pqAlgorithms: [], supportsPqHybrid: false };
    return [];
  });

  await page.goto(`${origin}/#token=${token}`, { waitUntil: "networkidle" });

  // Unified Assets panel renders duplicate host suggestion using real `sharedHost` + styled `data-table`.
  const panel = page.locator('[data-panel="unified-assets"]');
  await expect(panel).toBeVisible();
  await expect(panel.locator("table.data-table")).toBeVisible();
  await expect(panel).toContainText("Potential duplicate host: 10.0.10.5");
  await expect(panel).toContainText("Unsupported Platform");
  await expect(panel).toContainText("Connection Only");
  await expect(panel).toContainText("Probe verified");

  // Create standalone asset via "+ New asset" modal.
  await panel.getByRole("button", { name: "New asset" }).click();
  const createDlg = page.locator("dialog[open]");
  await expect(createDlg).toBeVisible();
  await createDlg.getByLabel("Asset name").fill("Standalone Mac");
  await createDlg.getByLabel("OS family").selectOption("macos");
  await createDlg.getByLabel("OS build").fill("24C101");
  await createDlg.getByRole("button", { name: "Create asset" }).click();
  await expect(panel).toContainText("Standalone Mac");
  await expect(panel).toContainText("24C101");

  // Edit asset and clear optional fields -> verifies empty string "" sent to Rust & unchanged osFamily omitted.
  const winRow = panel.locator('tr[data-asset-id="asset-ssh-1"]');
  await winRow.getByRole("button", { name: "Edit" }).click();
  const editDlg = page.locator("dialog[open]");
  await editDlg.getByLabel("OS version").fill("");
  await editDlg.getByLabel("OS build").fill("");
  await editDlg.getByLabel("Notes (non-secret)").fill("");
  await editDlg.getByRole("button", { name: "Save asset" }).click();
  expect(lastUpdateArgs).not.toBeNull();
  expect(lastUpdateArgs.osVersion).toBe("");
  expect(lastUpdateArgs.osBuild).toBe("");
  expect(lastUpdateArgs.notes).toBe("");
  expect(lastUpdateArgs.osFamily).toBeUndefined();

  // Delete standalone asset via Delete modal.
  const macRow = panel.locator('tr[data-asset-id="asset-new-1"]');
  await macRow.getByRole("button", { name: "Delete" }).click();
  const delDlg = page.locator("dialog[open]");
  await delDlg.getByRole("button", { name: "Detach profiles" }).click();
  await expect(panel).not.toContainText("Standalone Mac");

  // Merge suggested duplicates hitting conflict dialog -> confirm force-merge -> grouped asset with Split.
  await panel.getByRole("button", { name: "Merge assets" }).click();
  const conflictDlg = page.locator("dialog[open]");
  await expect(conflictDlg).toContainText("System identity conflict detected");
  await conflictDlg.getByRole("button", { name: "Merge anyway (mark conflicting)" }).click();
  await expect(panel).not.toContainText("Potential duplicate host");
  await expect(panel).toContainText("Conflicting");
  await expect(panel.getByRole("button", { name: "Split" }).first()).toBeVisible();

  // WCAG 2.2 AA check on Fleet + Unified Assets (Dark theme).
  const axeDark = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag22aa"]).analyze();
  expect(axeDark.violations).toEqual([]);

  // Split transport back out cleanly.
  await panel.getByRole("button", { name: "Split" }).last().click();
  await expect(panel.locator("tbody tr")).toHaveCount(2);

  // Each guarded mutation sent the identity epoch of the asset the panel had loaded.
  const sent = (cmd) => guardedCalls.filter((c) => c.cmd === cmd).map((c) => c.args);
  expect(sent("delete_asset").map((a) => [a.assetId, a.expectedIdentityEpoch])).toEqual([["asset-new-1", 1]]);
  expect(sent("merge_assets").map((a) => [a.expectedIdentityEpoch, a.expectedSourceIdentityEpoch])).toEqual([[2, 5], [2, 5]]);
  expect(sent("split_asset_transport").map((a) => a.expectedIdentityEpoch)).toEqual([2]);

  // Navigate to Settings -> verify Schema Backups section & Backup v2 Assets checkbox.
  await page.getByRole("button", { name: "Settings" }).click();
  const bakPanel = page.locator('[data-panel="schema-backups"]');
  await expect(bakPanel).toBeVisible();
  await expect(bakPanel).toContainText("control.sqlite3.pre-v4-20261202T220000Z.bak");
  await expect(bakPanel.getByRole("button", { name: "Restore pre-v4" })).toBeDisabled();
  await expect(page.locator("main")).toContainText("Unified assets (groupings, OS metadata & notes)");

  // Switch to Light theme and verify 0 WCAG 2.2 AA violations on Settings + Schema Backups.
  await page.getByRole("button", { name: "Light", exact: true }).click();
  const axeLight = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag22aa"]).analyze();
  expect(axeLight.violations).toEqual([]);
});
