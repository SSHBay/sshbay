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
const uiSrcDir = fileURLToPath(new URL("../../src/ui/src", import.meta.url));
const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const now = "2026-12-02T22:00:00Z";
const srvId = "50000000-0000-4000-8000-000000000001";
const rdpId = "60000000-0000-4000-8000-000000000001";
const preV4 = "control.sqlite3.pre-v4-20261202T220000Z.bak";
const preDowngrade = "control.sqlite3.pre-downgrade-v4-20261203T080000Z.bak";
const rpcError = (status, code, message) => ({ __error: true, status, code, message });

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

/** Desktop runtime shim: `isDesktopRuntime()` turns true and `invoke_cmd` goes through the same mock API. */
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

/** Switches the theme and waits until every CSS transition has finished, so axe reads final colors. */
async function setTheme(page, theme) {
  await page.evaluate(async (th) => {
    document.documentElement.setAttribute("data-theme", th);
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    await Promise.all(
      document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished.catch(() => null)),
    );
  }, theme);
}

/** Runs axe (WCAG 2.0/2.1/2.2 A + AA) in the dark and the light theme and ends in the dark theme. */
async function expectAccessible(page, label) {
  for (const theme of ["dark", "light"]) {
    await setTheme(page, theme);
    const res = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
    const found = res.violations.map((v) => `${label} [${theme}] ${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`);
    expect(found).toEqual([]);
  }
  await setTheme(page, "dark");
}

function transport(id, assetId, kind, label, endpoint, isPrimary) {
  return {
    id,
    assetId,
    transportKind: kind,
    sshServerId: kind === "ssh" ? srvId : null,
    rdpProfileId: kind === "rdp" ? rdpId : null,
    profileLabel: label,
    profileEndpoint: endpoint,
    isPrimary,
    boundGeneration: kind === "ssh" ? 1 : null,
    boundTargetHash: (kind === "ssh" ? "a" : "b").repeat(64),
    capabilities: {},
    capabilitiesCheckedAt: null,
    createdAt: now,
    updatedAt: now,
  };
}

function fleetSnapshot(connection) {
  return {
    profile: {
      id: srvId,
      displayName: "Win Bastion Target",
      alias: "win-ssh",
      generation: 1,
      policyRevision: 1,
      access: { view: true, guidedActions: false, interactiveShell: true },
      target: null,
    },
    connection: {
      state: "disconnected", revision: "r0", hostKey: null, account: null, endpoint: null,
      diagnostic: null, diagnosticDetail: null, cloneCollision: false, ...connection,
    },
    metrics: null, workloads: null, updates: null, cpuHistory: [], memoryHistory: [], diskHistory: [], errors: {},
  };
}

/** Mock backend state plus a handler that, like the Rust side, refuses guarded calls without identity epochs. */
function createBackend(options = {}) {
  const s = {
    locale: options.locale ?? "en",
    connection: options.connection ?? {},
    calls: [],
    failAssets: false,
    failBackups: false,
    failUpdateOnce: false,
    failSplitOnce: false,
    conflictMergeOnce: true,
    conflictLinkOnce: true,
    bastionDeleteOnce: true,
    failBackupDeleteOnce: false,
    failExitOnce: false,
    exitNotActiveOnce: false,
    staleOnce: new Set(),
    restoreSteps: [],
    releaseRestore: null,
    assets: [
      {
        id: "asset-ssh-1", displayName: "Win Bastion Target", osFamily: "windows", osDistro: "windows",
        osVersion: "10.0", osBuild: "20348", arch: "x86_64", osSource: "probe_verified", osVerifiedAt: now,
        identityEpoch: 2, notes: "Dual-transport Windows server", managementState: "unsupportedPlatform",
        transports: [
          transport("tr-ssh-1", "asset-ssh-1", "ssh", "win-ssh", "10.0.10.5:22", true),
          transport("tr-ssh-2", "asset-ssh-1", "ssh", "win-ssh-alt", "10.0.10.5:2222", false),
        ],
        createdAt: now, updatedAt: now,
      },
      {
        id: "asset-rdp-1", displayName: "Win RDP Profile", osFamily: "unknown", osDistro: null, osVersion: null,
        osBuild: null, arch: null, osSource: "unverified", osVerifiedAt: null, identityEpoch: 5, notes: null,
        managementState: "connectionOnly",
        transports: [transport("tr-rdp-1", "asset-rdp-1", "rdp", "Win RDP", "10.0.10.5:3389", true)],
        createdAt: now, updatedAt: now,
      },
    ],
    suggestions: [
      { sharedHost: "10.0.10.5", assetIds: ["asset-ssh-1", "asset-rdp-1"], displayNames: ["Win Bastion Target", "Win RDP Profile"] },
    ],
    backups: [
      { filename: preV4, kind: "preV4", sizeBytes: 131072, modifiedAt: now, schemaVersion: 3 },
      { filename: preDowngrade, kind: "preDowngradeV4", sizeBytes: 3 * 1024 * 1024, modifiedAt: now, schemaVersion: 4 },
    ],
  };
  s.sent = (cmd) => s.calls.filter((c) => c.cmd === cmd).map((c) => c.args);
  const find = (id) => s.assets.find((a) => a.id === id);
  const epochGuard = (cmd, args) => {
    const needsSource = cmd === "merge_assets" || cmd === "link_asset_transport";
    if (typeof args.expectedIdentityEpoch !== "number") return true;
    return needsSource && typeof args.expectedSourceIdentityEpoch !== "number";
  };
  const guarded = ["update_asset_metadata", "set_primary_asset_transport", "link_asset_transport", "merge_assets", "split_asset_transport", "delete_asset"];

  s.handle = async (cmd, args) => {
    s.calls.push({ cmd, args });
    if (guarded.includes(cmd) && epochGuard(cmd, args)) return rpcError(400, "invalidArguments", "Invalid command arguments.");
    if (s.staleOnce.delete(cmd)) {
      // Another window changed the asset first: its epoch moves on and this call is refused.
      const changed = find(args.targetAssetId ?? args.assetId);
      if (changed) changed.identityEpoch += 1;
      return rpcError(409, "staleGeneration", "The asset changed since it was loaded. Reload the asset list.");
    }
    switch (cmd) {
      case "list_fleet": return [fleetSnapshot(s.connection)];
      case "get_server_detail": return { snapshot: fleetSnapshot(s.connection), capabilities: null, operations: [] };
      case "list_assets": return s.failAssets ? rpcError(503, "databaseBusy", "Database is busy (mock).") : s.assets;
      case "list_asset_suggestions": return s.failAssets ? [] : s.suggestions;
      case "list_schema_backups": return s.failBackups ? rpcError(500, "aclError", "Backup folder ACL check failed (mock).") : s.backups;
      case "create_asset": {
        const created = {
          id: "asset-new-1", displayName: args.displayName, osFamily: args.osFamily ?? "unknown", osDistro: args.osDistro ?? null,
          osVersion: args.osVersion ?? null, osBuild: args.osBuild ?? null, arch: args.arch ?? null,
          osSource: "user_declared", osVerifiedAt: null, identityEpoch: 1, notes: args.notes ?? null,
          managementState: "unknownSecurityStatus", transports: [], createdAt: now, updatedAt: now,
        };
        s.assets = [...s.assets, created];
        return created;
      }
      case "update_asset_metadata": {
        if (s.failUpdateOnce) {
          s.failUpdateOnce = false;
          return rpcError(400, "invalidAssetName", "Asset name must be 1 to 80 printable characters.");
        }
        const a = find(args.assetId);
        for (const k of ["displayName", "osDistro", "osVersion", "osBuild", "arch", "notes"]) {
          if (args[k] !== undefined) a[k] = args[k] || null;
        }
        // Like the Rust side: a sent OS family on a changed or conflicting asset becomes user declared and advances the epoch.
        if (args.osFamily !== undefined && (args.osFamily !== a.osFamily || a.osSource === "conflicting")) {
          a.osFamily = args.osFamily;
          a.osSource = "user_declared";
          a.osVerifiedAt = null;
          a.identityEpoch += 1;
        }
        return a;
      }
      case "set_primary_asset_transport": {
        const a = find(args.assetId);
        const kind = a.transports.find((tr) => tr.id === args.transportId).transportKind;
        a.transports = a.transports.map((tr) => (tr.transportKind === kind ? { ...tr, isPrimary: tr.id === args.transportId } : tr));
        return a;
      }
      case "link_asset_transport": {
        if (s.conflictLinkOnce && !args.forceOnConflict) {
          s.conflictLinkOnce = false;
          return rpcError(409, "assetIdentityConflict", "Linked transport reports a different host identity.");
        }
        const target = find(args.assetId);
        const source = s.assets.find((a) => a.transports.some((tr) => tr.id === args.transportId));
        const moved = source.transports.find((tr) => tr.id === args.transportId);
        source.transports = source.transports.filter((tr) => tr.id !== args.transportId);
        const hasPrimary = target.transports.some((tr) => tr.transportKind === moved.transportKind && tr.isPrimary);
        target.transports = [...target.transports, { ...moved, assetId: target.id, isPrimary: !hasPrimary }];
        if (args.forceOnConflict) target.osSource = "conflicting";
        s.suggestions = [];
        return target;
      }
      case "merge_assets": {
        if (s.conflictMergeOnce && !args.forceOnConflict) {
          s.conflictMergeOnce = false;
          return rpcError(409, "assetIdentityConflict", "Conflicting host identities detected.");
        }
        const target = find(args.targetAssetId);
        const source = find(args.sourceAssetId);
        target.osSource = args.forceOnConflict ? "conflicting" : "user_declared";
        target.transports = [...target.transports, ...source.transports.map((tr) => ({ ...tr, assetId: target.id }))];
        s.assets = s.assets.filter((a) => a.id !== source.id);
        s.suggestions = [];
        return target;
      }
      case "split_asset_transport": {
        if (s.failSplitOnce) {
          s.failSplitOnce = false;
          return rpcError(409, "staleGeneration", "The server profile has changed.");
        }
        const orig = s.assets.find((a) => a.transports.some((tr) => tr.id === args.transportId));
        const moved = orig.transports.find((tr) => tr.id === args.transportId);
        orig.transports = orig.transports.filter((tr) => tr.id !== args.transportId);
        const created = {
          id: `asset-split-${s.assets.length}`, displayName: moved.profileLabel, osFamily: "unknown", osDistro: null,
          osVersion: null, osBuild: null, arch: null, osSource: "unverified", osVerifiedAt: null, identityEpoch: 1, notes: null,
          managementState: "connectionOnly", transports: [{ ...moved, isPrimary: true }], createdAt: now, updatedAt: now,
        };
        created.transports[0].assetId = created.id;
        s.assets = [...s.assets, created];
        return { originalAsset: orig, newAsset: created };
      }
      case "delete_asset": {
        const a = find(args.assetId);
        if (args.mode === "delete" && !args.dependentRdpAction && s.bastionDeleteOnce && a.transports.some((tr) => tr.transportKind === "ssh")) {
          s.bastionDeleteOnce = false;
          return rpcError(409, "bastionHasDependentRdp", "win-ssh is the SSH bastion for 1 RDP profile.");
        }
        s.assets = s.assets.filter((x) => x.id !== args.assetId);
        return { deleted: true, deletedServers: 0, affectedRdpProfiles: 0 };
      }
      case "delete_schema_backup":
        if (s.failBackupDeleteOnce) {
          s.failBackupDeleteOnce = false;
          return rpcError(404, "backupNotFound", "Schema backup not found (mock).");
        }
        s.backups = s.backups.filter((b) => b.filename !== args.filename);
        return { deleted: true };
      case "restore_schema_backup": {
        const step = s.restoreSteps.shift();
        if (step === "disk") return rpcError(507, "insufficientDiskSpace", "Not enough free disk space for the safety snapshot (mock).");
        if (step === "aborted") return rpcError(500, "restoreAbortedRestartRequired", "Restore stopped after shutdown (mock).");
        await new Promise((resolve) => { s.releaseRestore = resolve; });
        return {
          restoredFrom: args.filename,
          safetyBackup: "control.sqlite3.pre-downgrade-v4-20261204T090000Z.bak",
          restoredSchemaVersion: 3,
          warning: "Exit SSHBay now.",
          exitRequired: true,
          postRestoreWarnings: ["Residual control.sqlite3-shm sidecar was removed (mock)."],
        };
      }
      case "confirm_recovery_exit":
        if (s.exitNotActiveOnce) {
          s.exitNotActiveOnce = false;
          return rpcError(409, "recoveryNotActive", "No completed database recovery requires an application exit.");
        }
        if (s.failExitOnce) {
          s.failExitOnce = false;
          return rpcError(503, "databaseBusy", "Shutdown is still draining connections (mock).");
        }
        return { exiting: true };
      case "list_containers":
        return s.connection.diagnostic === "unsupportedPlatform"
          ? rpcError(403, "unsupportedPlatform", "This action needs a Linux asset (mock).")
          : [];
      case "get_ui_prefs": return { timezone: "local", locale: s.locale, theme: "dark" };
      case "set_ui_prefs": return { timezone: "local", locale: s.locale, theme: "dark" };
      case "get_alert_thresholds": return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      case "get_web_access": return { enabled: false, running: false, configuredPort: 47323, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
      case "get_retention": return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: now, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
      case "get_edition_info": return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.3", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      case "get_update_settings": return { autoCheckUpdates: false, currentVersion: "0.1.3", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
      case "list_server_tags": return {};
      case "get_ssh_client_kex_info": return { clientPath: "C:\\Windows\\System32\\OpenSSH\\ssh.exe", clientVersion: "OpenSSH_for_Windows_9.5p1", supportedKex: [], pqAlgorithms: [], supportsPqHybrid: false };
      default: return [];
    }
  };
  return s;
}

async function openWebAccess(page, backend) {
  await mountMockApp(page, backend.handle);
  await page.goto(`${origin}/#token=${token}`, { waitUntil: "networkidle" });
}

async function openDesktop(page, backend) {
  await mountMockApp(page, backend.handle);
  await installDesktopShim(page);
  await page.goto(`${origin}/`, { waitUntil: "networkidle" });
}

const dialog = (page) => page.locator("dialog[open]");

test("WP-1b assets: editor, link and delete dialogs send identity epochs, keep errors inline and pass axe", async ({ page }) => {
  test.setTimeout(120_000);
  const be = createBackend();
  await openWebAccess(page, be);

  const panel = page.locator('[data-panel="unified-assets"]');
  await expect(panel.locator("table.data-table")).toBeVisible();
  await expect(panel.locator('tbody th[scope="row"]')).toHaveCount(2);
  const region = page.getByRole("region", { name: "Possible duplicate host 10.0.10.5" });
  await expect(region).toContainText("Potential duplicate host: 10.0.10.5");
  await expect(panel).toContainText("Unsupported Platform");
  await expect(panel).toContainText("Probe verified");
  // Repeated row buttons carry the asset name for screen readers.
  await expect(panel.getByRole("button", { name: "Edit Win Bastion Target" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Set primary win-ssh-alt (SSH)" })).toBeVisible();
  await expectAccessible(page, "fleet + unified assets");

  // Create dialog: labelled + described, axe-clean, create payload.
  await panel.getByRole("button", { name: "New asset" }).click();
  await expect(dialog(page)).toHaveAttribute("aria-describedby", "asset-edit-desc");
  await expect(dialog(page)).toHaveAttribute("aria-labelledby", "asset-edit-title");
  await expectAccessible(page, "create asset dialog");
  await dialog(page).getByLabel("Asset name").fill("Standalone Mac");
  await dialog(page).getByLabel("OS family").selectOption("macos");
  await dialog(page).getByLabel("OS build").fill("24C101");
  await dialog(page).getByRole("button", { name: "Create asset" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(panel).toContainText("Standalone Mac");
  await expect(panel.locator('[data-action="new-asset"]')).toBeFocused();

  // Edit dialog: a backend error stays inside the open dialog; the retry sends the loaded epoch.
  const winRow = panel.locator('tr[data-asset-id="asset-ssh-1"]');
  await winRow.getByRole("button", { name: "Edit" }).click();
  await expectAccessible(page, "edit asset dialog");
  be.failUpdateOnce = true;
  await dialog(page).getByLabel("OS version").fill("");
  await dialog(page).getByLabel("OS build").fill("");
  await dialog(page).getByLabel("Notes (non-secret)").fill("");
  await dialog(page).getByRole("button", { name: "Save asset" }).click();
  await expect(dialog(page).getByRole("alert").locator("div")).toHaveText([
    "Asset name must be 1 to 80 printable characters.",
    "Use 1 to 80 printable characters for the name, pick the OS family and CPU architecture from the lists, and keep notes free of passwords and keys.",
  ]);
  await dialog(page).getByRole("button", { name: "Save asset" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(winRow.locator('[data-action="edit"]')).toBeFocused();
  const update = be.sent("update_asset_metadata").at(-1);
  expect(update).toMatchObject({ assetId: "asset-ssh-1", expectedIdentityEpoch: 2, osVersion: "", osBuild: "", notes: "" });
  expect(update.osFamily).toBeUndefined();

  // Set primary sends the epoch.
  await winRow.getByRole("button", { name: "Set primary" }).click();
  await expect(winRow.getByRole("button", { name: "Set primary win-ssh (SSH)" })).toBeVisible();
  expect(be.sent("set_primary_asset_transport")).toEqual([{ assetId: "asset-ssh-1", transportId: "tr-ssh-2", expectedIdentityEpoch: 2 }]);

  // Link transport dialog: conflict switches to an explicit force step inside the same dialog.
  await winRow.getByRole("button", { name: "Link transport" }).click();
  await expect(dialog(page)).toHaveAttribute("aria-describedby", "asset-link-desc");
  await expectAccessible(page, "link transport dialog");
  await dialog(page).getByLabel("Transport to move").selectOption("tr-rdp-1");
  await dialog(page).getByRole("button", { name: "Link transport" }).click();
  await expect(dialog(page).getByRole("alert").first()).toContainText("Linked transport reports a different host identity.");
  await expect(dialog(page).getByRole("button", { name: "Link anyway (mark conflicting)" })).toBeVisible();
  await expectAccessible(page, "link transport conflict");
  await dialog(page).getByRole("button", { name: "Link anyway (mark conflicting)" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByText("Linked Win RDP to Win Bastion Target and marked the asset as conflicting.")).toBeVisible();
  expect(be.sent("link_asset_transport").map((a) => [a.assetId, a.transportId, a.forceOnConflict, a.expectedIdentityEpoch, a.expectedSourceIdentityEpoch]))
    .toEqual([["asset-ssh-1", "tr-rdp-1", false, 2, 5], ["asset-ssh-1", "tr-rdp-1", true, 2, 5]]);

  // Delete dialog: the bastion follow-up replaces the first step inside the same dialog.
  await winRow.getByRole("button", { name: "Delete" }).click();
  await expect(dialog(page)).toHaveAttribute("aria-describedby", "asset-del-desc");
  await expectAccessible(page, "delete asset dialog");
  await dialog(page).getByRole("button", { name: "Delete linked profiles" }).click();
  await expect(dialog(page).getByRole("alert").filter({ hasText: "Dependent RDP profiles found" })).toContainText("win-ssh is the SSH bastion for 1 RDP profile.");
  await expect(dialog(page).getByRole("button", { name: "Detach profiles" })).toBeHidden();
  await expectAccessible(page, "delete asset bastion step");
  await dialog(page).getByRole("button", { name: "Detach bastion & remove SSH" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(panel.locator('tr[data-asset-id="asset-ssh-1"]')).toHaveCount(0);
  await expect(panel.locator('[data-action="new-asset"]')).toBeFocused();
  expect(be.sent("delete_asset")).toEqual([
    { assetId: "asset-ssh-1", mode: "delete", expectedIdentityEpoch: 2 },
    { assetId: "asset-ssh-1", mode: "delete", expectedIdentityEpoch: 2, dependentRdpAction: "detach" },
  ]);
});

test("WP-1b assets: saving a conflicting asset sends its unchanged OS family so the conflict resolves", async ({ page }) => {
  test.setTimeout(60_000);
  const be = createBackend();
  be.assets[0].osSource = "conflicting";
  await openWebAccess(page, be);
  const panel = page.locator('[data-panel="unified-assets"]');
  const winRow = panel.locator('tr[data-asset-id="asset-ssh-1"]');
  await expect(winRow).toContainText("Conflicting");
  await winRow.getByRole("button", { name: "Edit" }).click();
  await expect(dialog(page).getByLabel("OS family")).toHaveValue("windows");
  await dialog(page).getByRole("button", { name: "Save asset" }).click();
  await expect(dialog(page)).toHaveCount(0);
  const update = be.sent("update_asset_metadata").at(-1);
  expect(update).toMatchObject({ assetId: "asset-ssh-1", expectedIdentityEpoch: 2, osFamily: "windows" });
  await expect(winRow).toContainText("User declared");
  await expect(winRow).not.toContainText("Conflicting");
});

test("WP-1b assets: a failed list reload after a change warns instead of reporting plain success", async ({ page }) => {
  test.setTimeout(60_000);
  const be = createBackend();
  await openWebAccess(page, be);
  const panel = page.locator('[data-panel="unified-assets"]');
  const winRow = panel.locator('tr[data-asset-id="asset-ssh-1"]');
  const reloadWarn = page.locator(".banner.warn", { hasText: "Saved, but the asset list could not be reloaded: Database is busy (mock)." });

  // Dialog save: the change is stored, but the list reload fails.
  await winRow.getByRole("button", { name: "Edit" }).click();
  be.failAssets = true;
  await dialog(page).getByRole("button", { name: "Save asset" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(reloadWarn).toBeVisible();
  await expect(page.getByText("Updated asset Win Bastion Target.")).toHaveCount(0);
  await expect(panel.locator('[data-asset-load-error="true"]')).toContainText("Database is busy (mock).");

  // Inline row action: same warning, no success message. Wait for its own list reload, so the
  // banner reload below is counted on its own.
  const loadsBeforeRowAction = be.sent("list_assets").length;
  await winRow.getByRole("button", { name: "Set primary win-ssh-alt (SSH)" }).click();
  await expect.poll(() => be.sent("set_primary_asset_transport").length).toBe(1);
  await expect.poll(() => be.sent("list_assets").length).toBe(loadsBeforeRowAction + 1);
  await expect(reloadWarn).toBeVisible();
  await expect(page.getByText("Set win-ssh-alt as primary SSH transport.")).toHaveCount(0);

  // Reload from the banner: the banner itself reports the error, so no second error notice appears.
  const loadsBefore = be.sent("list_assets").length;
  await panel.locator('[data-asset-load-error="true"]').getByRole("button", { name: "Reload" }).click();
  await expect.poll(() => be.sent("list_assets").length).toBe(loadsBefore + 1);
  await expect(page.locator(".banner.err", { hasText: "Database is busy (mock)." })).toHaveCount(1);
  await expectAccessible(page, "asset reload warning");
});

test("WP-1b assets: merge needs a confirmation that names the survivor, conflict merge, split guidance, list errors", async ({ page }) => {
  test.setTimeout(120_000);
  const be = createBackend();
  await openWebAccess(page, be);
  const panel = page.locator('[data-panel="unified-assets"]');
  const region = page.getByRole("region", { name: "Possible duplicate host 10.0.10.5" });

  // The suggestion button only opens a confirmation; nothing is merged yet.
  await region.getByRole("button", { name: "Merge assets" }).click();
  expect(be.sent("merge_assets")).toEqual([]);
  const merge = dialog(page);
  await expect(merge).toHaveAttribute("aria-describedby", "asset-merge-desc");
  await expect(merge.locator("#asset-merge-desc")).toHaveText(
    "SSHBay keeps Win Bastion Target and moves the 1 transport(s) of Win RDP Profile onto it. Win RDP Profile is then removed.",
  );
  await expectAccessible(page, "merge confirmation dialog");
  await merge.getByLabel("Asset to keep").selectOption("asset-rdp-1");
  await expect(merge.getByRole("button", { name: "Merge into Win RDP Profile" })).toBeVisible();
  await expect(merge.locator("#asset-merge-desc")).toContainText("SSHBay keeps Win RDP Profile and moves the 2 transport(s) of Win Bastion Target");
  await merge.getByLabel("Asset to keep").selectOption("asset-ssh-1");
  await merge.getByRole("button", { name: "Merge into Win Bastion Target" }).click();

  // Identity conflict: same dialog turns into the explicit force-merge step.
  await expect(merge.getByRole("heading", { name: "System identity conflict detected" })).toBeVisible();
  await expect(merge.getByRole("alert").first()).toContainText("Conflicting host identities detected.");
  await expectAccessible(page, "conflict merge dialog");
  await merge.getByRole("button", { name: "Merge anyway (mark conflicting)" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(region).toHaveCount(0);
  await expect(panel).toContainText("Conflicting");
  expect(be.sent("merge_assets").map((a) => [a.targetAssetId, a.sourceAssetId, a.forceOnConflict, a.expectedIdentityEpoch, a.expectedSourceIdentityEpoch]))
    .toEqual([["asset-ssh-1", "asset-rdp-1", false, 2, 5], ["asset-ssh-1", "asset-rdp-1", true, 2, 5]]);

  // Split: a stale profile shows guidance with a jump to All servers; the retry sends the epoch.
  const winRow = panel.locator('tr[data-asset-id="asset-ssh-1"]');
  be.failSplitOnce = true;
  await winRow.getByRole("button", { name: "Split Win RDP (RDP)" }).click();
  const notice = page.locator('.banner-guided[data-error-code="staleGeneration"]');
  await expect(notice).toContainText("The asset's identity epoch or the server profile's generation advanced after this view loaded it");
  await expect(notice.getByRole("button", { name: "Go to All servers" })).toBeVisible();
  await winRow.getByRole("button", { name: "Split Win RDP (RDP)" }).click();
  await expect(panel.locator("tbody tr")).toHaveCount(2);
  expect(be.sent("split_asset_transport").map((a) => [a.transportId, a.expectedIdentityEpoch])).toEqual([["tr-rdp-1", 2], ["tr-rdp-1", 2]]);

  // A failed list load shows an error banner instead of an empty list; Reload recovers.
  be.failAssets = true;
  await page.reload({ waitUntil: "networkidle" });
  const banner = panel.locator('[data-asset-load-error="true"]');
  await expect(banner).toHaveAttribute("role", "alert");
  await expect(banner).toContainText("Could not load Unified Assets.");
  await expect(banner).toContainText("Database is busy (mock).");
  await expect(panel).not.toContainText("No unified assets yet");
  await expectAccessible(page, "asset list error");
  be.failAssets = false;
  await banner.getByRole("button", { name: "Reload" }).click();
  await expect(banner).toHaveCount(0);
  await expect(panel.locator("table.data-table")).toBeVisible();
});

test("WP-1b assets: a stale identity epoch keeps merge, link and delete dialogs open with reload guidance", async ({ page }) => {
  test.setTimeout(90_000);
  const be = createBackend();
  be.conflictMergeOnce = false;
  be.conflictLinkOnce = false;
  be.staleOnce = new Set(["link_asset_transport", "merge_assets", "delete_asset"]);
  await openWebAccess(page, be);
  const panel = page.locator('[data-panel="unified-assets"]');
  const winRow = panel.locator('tr[data-asset-id="asset-ssh-1"]');
  const rdpRow = panel.locator('tr[data-asset-id="asset-rdp-1"]');
  const staleLines = [
    "The asset changed since it was loaded. Reload the asset list.",
    "Reload All servers, check the profile or asset, and try again.",
  ];

  // Link: the error and the reload guidance stay inside the open dialog.
  await winRow.getByRole("button", { name: "Link transport" }).click();
  await dialog(page).getByLabel("Transport to move").selectOption("tr-rdp-1");
  await dialog(page).getByRole("button", { name: "Link transport" }).click();
  await expect(dialog(page).getByRole("alert").locator("div")).toHaveText(staleLines);
  await expect(dialog(page).getByRole("button", { name: "Link transport" })).toBeEnabled();
  await expectAccessible(page, "link transport stale");
  await dialog(page).getByRole("button", { name: "Cancel" }).click();

  // Merge: same inline guidance, nothing merged.
  await page.getByRole("region", { name: "Possible duplicate host 10.0.10.5" }).getByRole("button", { name: "Merge assets" }).click();
  await dialog(page).getByRole("button", { name: "Merge into Win Bastion Target" }).click();
  await expect(dialog(page).getByRole("alert").locator("div")).toHaveText(staleLines);
  await expect(dialog(page).getByRole("heading", { name: "Merge assets" })).toBeVisible();
  await expectAccessible(page, "merge stale");
  await dialog(page).getByRole("button", { name: "Cancel" }).click();
  await expect(panel.locator("tbody tr")).toHaveCount(2);

  // Delete: same inline guidance, the asset stays.
  await rdpRow.getByRole("button", { name: "Delete" }).click();
  await dialog(page).getByRole("button", { name: "Detach profiles" }).click();
  await expect(dialog(page).getByRole("alert").locator("div")).toHaveText(staleLines);
  await expectAccessible(page, "delete asset stale");
  await dialog(page).getByRole("button", { name: "Cancel" }).click();
  await expect(rdpRow).toHaveCount(1);

  // After a reload the retry carries the current epochs and succeeds.
  await page.reload({ waitUntil: "networkidle" });
  await winRow.getByRole("button", { name: "Link transport" }).click();
  await dialog(page).getByLabel("Transport to move").selectOption("tr-rdp-1");
  await dialog(page).getByRole("button", { name: "Link transport" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByText("Linked Win RDP to Win Bastion Target.")).toBeVisible();
  expect(be.sent("link_asset_transport").map((a) => [a.expectedIdentityEpoch, a.expectedSourceIdentityEpoch])).toEqual([[2, 5], [4, 6]]);
  expect(be.sent("merge_assets").map((a) => [a.targetAssetId, a.expectedIdentityEpoch, a.expectedSourceIdentityEpoch])).toEqual([["asset-ssh-1", 2, 5]]);
  expect(be.sent("delete_asset")).toEqual([{ assetId: "asset-rdp-1", mode: "detach", expectedIdentityEpoch: 5 }]);
});

test("WP-1b schema backups in Web Access: desktop-only reasons, list error banner", async ({ page }) => {
  test.setTimeout(60_000);
  const be = createBackend();
  await openWebAccess(page, be);
  await page.getByRole("button", { name: "Settings" }).click();
  const bak = page.locator('[data-panel="schema-backups"]');
  await expect(bak).toContainText(preV4);
  await expect(bak).toContainText("128.0 KiB");
  await expect(bak).toContainText("3.00 MiB");
  const hint = bak.locator("#schema-backups-desktop-hint");
  await expect(hint).toBeVisible();
  for (const btn of [bak.getByRole("button", { name: `Restore pre-v4 ${preV4}` }), bak.getByRole("button", { name: `Delete ${preDowngrade}` })]) {
    await expect(btn).toBeDisabled();
    await expect(btn).toHaveAttribute("aria-describedby", "schema-backups-desktop-hint");
  }
  await expect(page.locator("main")).toContainText("Unified assets (groupings, OS metadata & notes)");
  await expectAccessible(page, "settings + schema backups (web)");

  be.failBackups = true;
  await page.reload({ waitUntil: "networkidle" });
  await page.getByRole("button", { name: "Settings" }).click();
  const banner = bak.locator('[data-backup-load-error="true"]');
  await expect(banner).toHaveAttribute("role", "alert");
  await expect(banner).toContainText("Backup folder ACL check failed (mock).");
  await expect(bak).not.toContainText("No pre-migration schema backups found");
  await expectAccessible(page, "schema backup list error");
  be.failBackups = false;
  await banner.getByRole("button", { name: "Reload" }).click();
  await expect(banner).toHaveCount(0);
  await expect(bak).toContainText(preV4);
});

test("WP-1b schema backups on the desktop: delete warning, locked restore and blocking exit acknowledgement", async ({ page }) => {
  test.setTimeout(120_000);
  const be = createBackend();
  await openDesktop(page, be);
  await page.getByRole("button", { name: "Settings" }).click();
  const bak = page.locator('[data-panel="schema-backups"]');
  await expect(bak).toContainText(preV4);
  await expect(bak.locator("#schema-backups-desktop-hint")).toHaveCount(0);

  // Deleting the pre-downgrade snapshot warns that post-upgrade changes live only there; errors stay inline.
  await bak.getByRole("button", { name: `Delete ${preDowngrade}` }).click();
  const del = dialog(page);
  await expect(del).toHaveAttribute("aria-describedby", "schema-bak-del-desc");
  await expect(del.locator("#schema-bak-del-desc")).toContainText("including every change made after the v4 upgrade");
  await expectAccessible(page, "backup delete dialog");
  be.failBackupDeleteOnce = true;
  await del.getByRole("button", { name: "Delete snapshot" }).click();
  await expect(del.getByRole("alert").locator("div")).toHaveText([
    "Schema backup not found (mock).",
    "Reload the backup list under Settings and pick a snapshot from the list.",
  ]);
  await del.getByRole("button", { name: "Delete snapshot" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(bak).not.toContainText(preDowngrade);
  expect(be.sent("delete_schema_backup")).toEqual([{ filename: preDowngrade }, { filename: preDowngrade }]);

  // A preflight failure unlocks the dialog and shows the reason inline.
  be.restoreSteps = ["disk", "ok"];
  await bak.getByRole("button", { name: `Restore pre-v4 ${preV4}` }).click();
  const restore = dialog(page);
  await expect(restore).toHaveAttribute("aria-describedby", "schema-bak-restore-desc");
  await expectAccessible(page, "backup restore dialog");
  await restore.getByRole("button", { name: "Restore snapshot" }).click();
  await expect(restore.getByRole("alert").locator("div")).toHaveText([
    "Not enough free disk space for the safety snapshot (mock).",
    "Free up space on that drive or delete old schema backups under Settings, then try again. SSHBay has not changed the database.",
  ]);
  await expect(restore).not.toHaveAttribute("aria-busy", "true");
  await expect(restore.getByRole("button", { name: "Cancel" })).toBeEnabled();
  await expectAccessible(page, "backup restore dialog with preflight error");

  // While the restore runs the dialog is busy, its controls are disabled and Escape cannot close it.
  await restore.getByRole("button", { name: "Restore snapshot" }).click();
  await expect(restore).toHaveAttribute("aria-busy", "true");
  await expect(restore.getByRole("status")).toContainText("Restoring the snapshot.");
  for (const name of ["Cancel", "Restore snapshot", "Close"]) {
    await expect(restore.getByRole("button", { name, exact: true })).toBeDisabled();
  }
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toHaveCount(1);
  await expect.poll(() => typeof be.releaseRestore).toBe("function");
  be.releaseRestore();

  // The result is a blocking acknowledgement whose only way on is Exit SSHBay.
  await expect(restore.getByRole("heading", { name: "Database restored" })).toBeVisible();
  await expect(restore).not.toHaveAttribute("aria-busy", "true");
  await expect(restore.locator("#schema-bak-restore-desc")).toContainText(`SSHBay restored ${preV4} (schema v3).`);
  await expect(restore.locator("#schema-bak-restore-desc")).toContainText("control.sqlite3.pre-downgrade-v4-20261204T090000Z.bak");
  await expect(restore.locator("li")).toHaveText(["Residual control.sqlite3-shm sidecar was removed (mock)."]);
  await expect(restore.getByRole("button")).toHaveCount(1);
  const exitBtn = restore.getByRole("button", { name: "Exit SSHBay" });
  await expect(exitBtn).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toHaveCount(1);
  await expectAccessible(page, "restore exit acknowledgement");
  be.failExitOnce = true;
  await exitBtn.click();
  await expect(restore.getByRole("alert").locator("div")).toHaveText([
    "Shutdown is still draining connections (mock).",
    "Wait a moment and try again.",
  ]);
  await exitBtn.click();
  await expect.poll(() => be.sent("confirm_recovery_exit").length).toBe(2);
  expect(be.sent("restore_schema_backup")).toEqual([{ filename: preV4 }, { filename: preV4 }]);
});

test("WP-1b schema backups: a delete whose list reload fails shows one warning", async ({ page }) => {
  test.setTimeout(60_000);
  const be = createBackend();
  await openDesktop(page, be);
  await page.getByRole("button", { name: "Settings" }).click();
  const bak = page.locator('[data-panel="schema-backups"]');
  await bak.getByRole("button", { name: `Delete ${preDowngrade}` }).click();
  be.failBackups = true;
  await dialog(page).getByRole("button", { name: "Delete snapshot" }).click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.locator(".banner.warn", {
    hasText: `Deleted ${preDowngrade}, but the backup list could not be reloaded: Backup folder ACL check failed (mock).`,
  })).toBeVisible();
  await expect(page.getByText(`Deleted ${preDowngrade}.`, { exact: true })).toHaveCount(0);
  await expect(page.locator(".banner.err", { hasText: "Backup folder ACL check failed (mock)." })).toHaveCount(1);
  await expectAccessible(page, "schema backup delete reload warning");
});

test("WP-1b restore aborted after shutdown still requires Exit SSHBay", async ({ page }) => {
  const be = createBackend();
  be.restoreSteps = ["aborted"];
  await openDesktop(page, be);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.locator('[data-panel="schema-backups"]').getByRole("button", { name: `Restore pre-v4 ${preV4}` }).click();
  await dialog(page).getByRole("button", { name: "Restore snapshot" }).click();
  await expect(dialog(page).getByRole("heading", { name: "Restore stopped" })).toBeVisible();
  await expect(dialog(page)).toContainText("Restore stopped after shutdown (mock).");
  await expect(dialog(page)).toContainText("The database file was not replaced.");
  await expect(dialog(page).getByRole("button")).toHaveText(["Exit SSHBay"]);
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toHaveCount(1);
  await dialog(page).getByRole("button", { name: "Exit SSHBay" }).click();
  await expect.poll(() => be.sent("confirm_recovery_exit").length).toBe(1);
});

test("WP-1b exit dialog: recoveryNotActive gives exit guidance instead of closing the dialog", async ({ page }) => {
  const be = createBackend();
  be.restoreSteps = ["aborted"];
  be.exitNotActiveOnce = true;
  await openDesktop(page, be);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.locator('[data-panel="schema-backups"]').getByRole("button", { name: `Restore pre-v4 ${preV4}` }).click();
  await dialog(page).getByRole("button", { name: "Restore snapshot" }).click();
  const exitBtn = dialog(page).getByRole("button", { name: "Exit SSHBay" });
  await exitBtn.click();
  await expect(dialog(page).getByRole("alert").locator("div")).toHaveText([
    "No completed database recovery requires an application exit.",
    "SSHBay could not exit on its own. Close the SSHBay window, then start SSHBay again.",
  ]);
  await expect(dialog(page)).not.toContainText("Close this dialog");
  await expect(exitBtn).toBeEnabled();
  await expectAccessible(page, "exit dialog recoveryNotActive");
});

test("WP-1b overview explains missing metrics for a connected non-Linux asset", async ({ page }) => {
  test.setTimeout(60_000);
  const detail = "Windows host: Linux collectors are skipped. Terminal and SSH tunnels still work.";
  const be = createBackend({ connection: { state: "connected", revision: "r1", diagnostic: "unsupportedPlatform", diagnosticDetail: detail } });
  await openWebAccess(page, be);
  await page.locator("main").getByRole("button", { name: "Open", exact: true }).first().click();
  const state = page.locator('[data-overview-state="no-collectors"]');
  await expect(state).toContainText("Connected, live metrics unavailable");
  await expect(state).toContainText(detail);
  await state.getByRole("button", { name: "Open Unified Assets" }).click();
  await expect(page.locator("#unified-assets-card")).toBeFocused();
  await expect(page.locator("#unified-assets-card")).toBeInViewport();

  // A Linux-only call on this asset explains the platform limit and jumps to Unified Assets.
  await page.locator("main").getByRole("button", { name: "Open", exact: true }).first().click();
  await page.getByRole("button", { name: "Workloads", exact: true }).click();
  await page.getByRole("tab", { name: "Containers & Stacks" }).click();
  const notice = page.locator('.banner-guided[data-error-code="unsupportedPlatform"]');
  await expect(notice).toContainText("This action needs a Linux asset (mock).");
  await expectAccessible(page, "unsupportedPlatform notice");
  await notice.getByRole("button", { name: "Open Unified Assets" }).click();
  await expect(page.locator("#unified-assets-card")).toBeFocused();
});

test("WP-1b overview explains missing metrics even when the backend sends no detail text", async ({ page }) => {
  test.setTimeout(60_000);
  const be = createBackend({ connection: { state: "connected", revision: "r1", diagnostic: "assetIdentityConflict", diagnosticDetail: null } });
  await openWebAccess(page, be);
  await page.locator("main").getByRole("button", { name: "Open", exact: true }).first().click();
  const state = page.locator('[data-overview-state="no-collectors"]');
  await expect(state).toContainText("Connected, live metrics unavailable");
  await expect(state).toContainText("SSHBay does not run its Linux metric collectors on this asset");
  await expect(page.getByText("Collecting first metrics...")).toHaveCount(0);
  await expectAccessible(page, "overview no-collectors fallback");
  await state.getByRole("button", { name: "Open Unified Assets" }).click();
  await expect(page.locator("#unified-assets-card")).toBeFocused();
});

test("WP-1b de locale: assets, merge dialog and schema backups render German text", async ({ page }) => {
  test.setTimeout(90_000);
  const be = createBackend({ locale: "de" });
  await openWebAccess(page, be);
  const panel = page.locator('[data-panel="unified-assets"]');
  await expect(panel.getByRole("heading", { name: "Einheitliche Assets" })).toBeVisible();
  const region = page.getByRole("region", { name: "Möglicher doppelter Host 10.0.10.5" });
  await region.getByRole("button", { name: "Assets zusammenführen" }).click();
  await expect(dialog(page).getByRole("button", { name: "In Win Bastion Target zusammenführen" })).toBeVisible();
  await expect(dialog(page).locator("#asset-merge-desc")).toContainText("SSHBay behält Win Bastion Target");
  await expectAccessible(page, "merge dialog (de)");
  await dialog(page).getByRole("button", { name: "Abbrechen" }).click();
  await page.locator("aside").getByRole("button", { name: /^Einstellungen/ }).click();
  const bak = page.locator('[data-panel="schema-backups"]');
  await expect(bak).toContainText("SQLite-Schema-Backups");
  await expect(bak).toContainText("128,0 KiB");
  await expect(bak.getByRole("button", { name: `Pre-v4 wiederherstellen ${preV4}` })).toBeDisabled();
  await expectAccessible(page, "settings (de)");
});

test("WP-1b de locale: Fleet KPI row, Settings edition group and permissions render German text", async ({ page }) => {
  test.setTimeout(90_000);
  const be = createBackend({ locale: "de" });
  await openWebAccess(page, be);
  const kpis = page.locator(".kpi-card");
  await expect(kpis.filter({ hasText: "Registrierte Server" })).toContainText("Native OpenSSH-Profile");
  await expect(kpis.filter({ hasText: "Architektur" })).toContainText("Lokal gespeichert");
  await expect(kpis.filter({ hasText: "Architektur" })).toContainText("keine Analysedaten, keine Absturzberichte");
  await page.locator("aside").getByRole("button", { name: /^Einstellungen/ }).click();
  const edition = page.locator(".settings-group").filter({ hasText: "Edition & Lizenz" });
  await expect(edition).toContainText("keine Analysedaten, keine Absturzberichte");
  await expect(edition).toContainText("Geplante kommerzielle Edition");
  await expect(edition.getByRole("button", { name: "SSHBay Pro ansehen" })).toBeVisible();
  await expect(edition.getByRole("button", { name: "Mehr erfahren" })).toBeVisible();
  await page.locator("aside").getByRole("button", { name: /^Alle Server/ }).click();
  await page.locator("main").getByRole("button", { name: "Open", exact: true }).first().click();
  await page.getByRole("button", { name: "Zugriff & Checks", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Berechtigungen" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Rechte speichern" })).toBeDisabled();
  await expect(page.getByRole("checkbox", { name: /^Geführte Aktionen/ })).toBeVisible();
  await expect(page.getByText("Zweistufige, per SHA-256-Vorschau geprüfte systemd-Neustarts", { exact: false })).toBeVisible();
  await expectAccessible(page, "access permissions (de)");
});

test("WP-1b EN and DE string catalogs have the same keys", () => {
  const read = (files) => {
    const keys = new Set();
    for (const f of files) {
      const src = fs.readFileSync(path.join(uiSrcDir, f), "utf8");
      for (const m of src.matchAll(/^\s*"([A-Za-z0-9_.-]+)"\s*:/gm)) keys.add(m[1]);
    }
    return keys;
  };
  const en = read(["i18n-en.ts", "i18n-en-wave2.ts", "i18n-en-wave3.ts", "i18n-en-wp1b.ts", "i18n-en-b2.ts", "i18n-en-b3a.ts", "i18n-en-b3b.ts", "i18n-en-b567.ts", "i18n-en-b8910.ts"]);
  const de = read(["i18n-locale-de.ts", "i18n-locale-de-wave3.ts", "i18n-locale-de-wp1b.ts", "i18n-locale-de-b2.ts", "i18n-locale-de-b3a.ts", "i18n-locale-de-b3b.ts", "i18n-locale-de-b567.ts", "i18n-locale-de-b8910.ts"]);
  expect([...en].filter((k) => !de.has(k))).toEqual([]);
  expect([...de].filter((k) => !en.has(k))).toEqual([]);
  expect(en.size).toBeGreaterThan(600);
});
