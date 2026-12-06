import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const origin = "http://127.0.0.1:47344";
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

async function installDesktopAndClipboardShim(page) {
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

function makeServer(id, displayName, alias) {
  return {
    profile: {
      id,
      displayName,
      alias,
      direct: null,
      generation: 1,
      access: { view: true, interactiveShell: true, guidedActions: false },
      sshOptions: { closeOnExit: "cleanOnly", keepaliveInterval: 30, defaultRemoteDir: "/srv/app" },
      notes: "",
    },
    connection: {
      state: "connected",
      account: "ops",
      endpoint: `${alias}.example.net:22`,
      hostKey: "SHA256:TestKey1234567890",
      osFamily: "linux",
      osName: "Ubuntu 24.04",
      diagnostic: null,
      lastError: null,
      lastCheckedAt: new Date().toISOString(),
    },
    metrics: null,
    workloads: [],
    updates: null,
  };
}

function baseHandlers(fleet, calls, extra) {
  return (cmd, args) => {
    calls.push({ cmd, args });
    if (extra) {
      const hit = extra(cmd, args);
      if (hit !== undefined) return hit;
    }
    if (cmd === "list_fleet") return fleet;
    if (cmd === "get_server_detail") {
      const snap = fleet.find((s) => s.profile.id === args.serverId) ?? fleet[0];
      return { snapshot: snap, capabilities: null, operations: [] };
    }
    if (cmd === "list_server_tags") return { "srv-a": "Staging", "srv-b": "Production", "srv-legacy": "Staging" };
    if (cmd === "get_server_transfer_protocols") return { "srv-a": "autoSftp", "srv-b": "autoSftp", "srv-legacy": "legacyScp" };
    if (cmd === "get_server_auth_modes") return { "srv-a": "auto", "srv-b": "auto", "srv-legacy": "auto" };
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47325, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return { dbPath: "control.sqlite3", dbSizeBytes: 4096, rawMetricHours: 48, minuteAggregateDays: 7, operationDays: 90 };
    if (cmd === "get_edition_info") return { edition: "openSource", displayName: "SSHBay Open Source", version: "0.1.4", proUrl: "https://sshbay.com/pro", licenseActive: false };
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en", theme: "dark", commanderClassicTab: false };
    if (cmd === "set_ui_prefs") return { timezone: "local", locale: args.locale ?? "en", theme: "dark", commanderClassicTab: Boolean(args.commanderClassicTab) };
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.4", lastCheckedAt: null, endpoint: "" };
    if (cmd === "get_transfer_settings") return { maxConcurrent: 4, maxPerHost: 2, bandwidthLimitKbps: 0, preserveTimestamps: true };
    if (cmd === "commander_list_transfers") return [];
    if (cmd === "discover_ssh_hosts" || cmd === "list_terminals" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "list_snippets" || cmd === "get_extensions" || cmd === "list_detached_panes" || cmd === "list_log_streams" || cmd === "list_assets" || cmd === "list_asset_suggestions" || cmd === "list_identity_profiles" || cmd === "list_rdp_profiles" || cmd === "list_rdp_sessions" || cmd === "list_schema_backups") {
      return [];
    }
    return {};
  };
}

test.describe("WP-03B & WP-04 Multi-Endpoint Commander, Bridge, CLI Gen & Keyboard Model", () => {
  test("Multi-endpoint Server A -> Server B bridge, conflict Apply-to-All, CLI generator, and Transfer-Only mode", async ({ page }) => {
    const fleet = [
      makeServer("srv-a", "Staging A", "staging-a"),
      makeServer("srv-b", "Prod B", "prod-b"),
      makeServer("srv-legacy", "Legacy Appliance", "legacy-box"),
    ];
    const calls = [];
    let bridgeAttempts = 0;

    await installDesktopAndClipboardShim(page);
    await mountMockApp(
      page,
      baseHandlers(fleet, calls, (cmd, args) => {
        if (cmd === "commander_list_local") {
          return {
            path: "C:\\Users\\ops\\Downloads",
            parent: "C:\\Users\\ops",
            roots: [
              { label: "Home", path: "C:\\Users\\ops", kind: "home" },
              { label: "WSL: Ubuntu-24.04", path: "\\\\wsl.localhost\\Ubuntu-24.04", kind: "wsl" },
            ],
            truncated: false,
            entries: [{ name: "local.txt", path: "C:\\Users\\ops\\Downloads\\local.txt", kind: "file", size: 128, mode: "-rw-r--r--", modifiedAt: null }],
          };
        }
        if (cmd === "commander_list_remote") {
          if (args.serverId === "srv-legacy") {
            return { __error: true, status: 503, code: "sftpSubsystemUnavailable", message: "SFTP subsystem disabled." };
          }
          if (args.serverId === "srv-a") {
            return {
              path: "/srv/app",
              parent: "/srv",
              homeDir: "/home/ops",
              truncated: false,
              entries: [
                { name: "alpha.conf", path: "/srv/app/alpha.conf", kind: "file", size: 512, mode: "-rw-r--r--", modifiedAt: null },
                { name: "beta.conf", path: "/srv/app/beta.conf", kind: "file", size: 768, mode: "-rw-r--r--", modifiedAt: null },
                { name: "report\u2019; calc; \u2018.txt", path: "/srv/app/report\u2019; calc; \u2018.txt", kind: "file", size: 64, mode: "-rw-r--r--", modifiedAt: null },
              ],
            };
          }
          return {
            path: "/srv/deploy",
            parent: "/srv",
            homeDir: "/home/ops",
            truncated: false,
            entries: [{ name: "existing.txt", path: "/srv/deploy/existing.txt", kind: "file", size: 64, mode: "-rw-r--r--", modifiedAt: null }],
          };
        }
        if (cmd === "commander_bridge_transfer") {
          bridgeAttempts += 1;
          if (!args.overwrite && args.conflictPolicy !== "skip" && args.conflictPolicy !== "rename") {
            return { __error: true, status: 409, code: "fileExists", message: "Destination file already exists." };
          }
          return {
            transferId: `tr-br-${bridgeAttempts}`,
            serverId: args.destServerId,
            direction: "bridge",
            sourcePath: `${args.sourceServerId}:${args.sourcePath}`,
            destPath: `${args.destServerId}:${args.destDir}`,
            bytesTransferred: 512,
            totalBytes: 512,
            status: "completed",
            sha256: "b".repeat(64),
          };
        }
        if (cmd === "commander_download") {
          return { transferId: "tr-leg-1", serverId: args.serverId, direction: "download", sourcePath: args.remotePath, destPath: args.localDir, bytesTransferred: 32, totalBytes: 32, status: "completed" };
        }
        return undefined;
      }),
    );

    await page.goto(origin);
    // Open Prod B -> Files
    await page.getByRole("button", { name: "Open", exact: true }).nth(1).click();
    await page.getByRole("button", { name: "Files", exact: true }).click();
    await expect(page.getByRole("heading", { name: "SSHBay Commander" })).toBeVisible();

    // Left pane endpoint select has WSL: Ubuntu-24.04 + Staging A + Prod B
    const leftEp = page.getByLabel("left pane endpoint");
    await expect(leftEp.locator("option", { hasText: "WSL: Ubuntu-24.04" })).toHaveCount(1);
    await leftEp.selectOption("server:srv-a");
    await expect(page.locator('[data-pane-side="left"]')).toContainText("alpha.conf");
    await expect(page.locator('[data-pane-side="right"]')).toContainText("existing.txt");

    // Select both alpha.conf and beta.conf on Left (Staging A) and trigger F5 Copy -> Cross-Host Bridge modal
    await page.locator('[data-pane-side="left"]').getByLabel("Select alpha.conf").check();
    await page.locator('[data-pane-side="left"]').getByLabel("Select beta.conf").check();
    await page.getByRole("button", { name: "F5 Copy" }).click();

    const bridgeDlg = page.locator("dialog[open]");
    await expect(bridgeDlg).toContainText("Confirm cross-host transfer (Server A -> Server B)");
    await expect(bridgeDlg).toContainText("Staging A -> This PC (RAM stream) -> Prod B");
    await expect(bridgeDlg).toContainText("ForwardAgent=no");
    await expect(bridgeDlg.locator('[role="alert"]')).toContainText("Staging");
    await expect(bridgeDlg.locator('[role="alert"]')).toContainText("Production");
    await bridgeDlg.getByRole("button", { name: "Start transfer to Production" }).click();

    // Conflict modal appears for alpha.conf with Apply-to-all checkbox; check Apply-to-all + Skip -> beta.conf skips with 0 second modal
    const conflictDlg = page.locator("dialog[open]");
    await expect(conflictDlg).toContainText("Destination already exists");
    await conflictDlg.getByLabel("Apply this choice to all remaining conflicts in this batch").check();
    await conflictDlg.getByRole("button", { name: "Skip", exact: true }).click();
    await expect(page.locator("dialog[open]")).toHaveCount(0);
    expect(calls.some((c) => c.cmd === "commander_bridge_transfer" && c.args.sourceServerId === "srv-a" && c.args.destServerId === "srv-b")).toBe(true);
    expect(calls.some((c) => c.cmd === "commander_bridge_transfer" && c.args.sourcePath === "/srv/app/beta.conf" && c.args.conflictPolicy === "skip")).toBe(true);

    // Actions menu -> Copy SCP Command (PowerShell) emits cross-host scp -3 command with quoted '--'
    await page.getByRole("button", { name: "Actions", exact: true }).click();
    await page.locator("dialog[open]").getByRole("button", { name: "Copy SCP command (PowerShell)" }).click();
    const copiedScp = await page.evaluate(() => window.__LAST_CLIPBOARD__);
    expect(copiedScp).toContain("scp -3");
    expect(copiedScp).toContain("'--'");
    expect(copiedScp).toContain("staging-a:/srv/app/alpha.conf");
    expect(copiedScp).toContain("prod-b:/srv/deploy");

    // C1 regression: Unicode smart quotes in filename are doubled in PowerShell quoting
    await page.locator('[data-pane-side="left"]').getByLabel("Select alpha.conf").uncheck();
    await page.locator('[data-pane-side="left"]').getByLabel("Select beta.conf").uncheck();
    await page.locator('[data-pane-side="left"]').getByLabel("Select report\u2019; calc; \u2018.txt").check();
    await page.getByRole("button", { name: "Actions", exact: true }).click();
    await page.locator("dialog[open]").getByRole("button", { name: "Copy SCP command (PowerShell)" }).click();
    const escapedUni = await page.evaluate(() => window.__LAST_CLIPBOARD__);
    expect(escapedUni).toContain("report\u2019\u2019; calc; \u2018\u2018.txt");

    // Switch Left pane to Legacy Appliance -> triggers Transfer-Only Mode (zero shell fallback)
    await leftEp.selectOption("server:srv-legacy");
    await expect(page.locator('[data-pane-side="left"]')).toContainText("Transfer-Only Mode (SFTP & Python unavailable)");
    // C3.2 regression: Tab inside Transfer-Only Mode advances from Upload button to Download input (not hijacked)
    const upBtn = page.getByRole("button", { name: "Upload selected via Legacy SCP (-O)" });
    await upBtn.focus();
    await page.keyboard.press("Tab");
    await expect(page.getByLabel("Exact remote file path to download (left)")).toBeFocused();
    // Switch Right pane to Local PC so quarantined Legacy SCP download works
    await page.getByLabel("right pane endpoint").selectOption("local");
    await page.getByLabel("Exact remote file path to download (left)").fill("/etc/version");
    await page.getByRole("button", { name: "Download via quarantined Legacy SCP (-O)" }).click();
    expect(calls.some((c) => c.cmd === "commander_download" && c.args.serverId === "srv-legacy" && c.args.protocolOverride === "legacyScp")).toBe(true);

    // WCAG 2.2 AA check in Dark and Light themes
    const axeDark = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
    expect(axeDark.violations).toEqual([]);
    await setTheme(page, "light");
    const axeLight = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
    expect(axeLight.violations).toEqual([]);
  });

  test("Decision 3A single-tab-stop, Classic Tab Mode + Esc/Ctrl+F6 exit, F6 Move preserved, Insert/Home/End, repeated F3 & DE parity", async ({ page }) => {
    const fleet = [makeServer("srv-a", "Staging A", "staging-a")];
    const calls = [];
    const entries = Array.from({ length: 18 }, (_, i) => ({
      name: `file-${String(i + 1).padStart(2, "0")}.log`,
      path: `/srv/app/file-${String(i + 1).padStart(2, "0")}.log`,
      kind: "file",
      size: 1024 + i,
      mode: "-rw-r--r--",
      modifiedAt: null,
    }));

    await installDesktopAndClipboardShim(page);
    await mountMockApp(
      page,
      baseHandlers(fleet, calls, (cmd) => {
        if (cmd === "commander_list_local") {
          return {
            path: "C:\\Users\\ops",
            parent: "C:\\Users",
            roots: [{ label: "Home", path: "C:\\Users\\ops", kind: "home" }],
            truncated: false,
            entries: [{ name: "notes.txt", path: "C:\\Users\\ops\\notes.txt", kind: "file", size: 42, mode: "-rw-r--r--", modifiedAt: null }],
          };
        }
        if (cmd === "commander_list_remote") {
          return { path: "/srv/app", parent: "/srv", homeDir: "/home/ops", truncated: false, entries };
        }
        if (cmd === "commander_preview_remote") {
          return { path: "/srv/app/file-01.log", size: 20, truncated: false, binary: false, content: "line1\nmatch-here\nline3", hexPreview: "6c 69 6e 65" };
        }
        return undefined;
      }),
    );

    await page.goto(origin);
    await page.getByRole("button", { name: "Open", exact: true }).click();
    await page.getByRole("button", { name: "Files", exact: true }).click();
    await expect(page.getByText("file-01.log")).toBeVisible();

    // 1. Decision 3A default single-tab-stop + C3.1 Right-pane header reachability:
    // Left filter -> Tab -> Right header (Local button) ... Right filter -> Tab -> Left list -> Tab -> Right list -> Tab -> Function Bar
    const leftFilter = page.getByLabel("Filter left pane");
    await leftFilter.focus();
    await page.keyboard.press("Tab");
    await expect(page.locator('[data-pane-side="right"] .tab-btn').first()).toBeFocused();
    const rightFilter = page.getByLabel("Filter right pane");
    await rightFilter.focus();
    await page.keyboard.press("Tab");

    const leftList = page.locator('[data-cmd-list="left"]');
    const rightList = page.locator('[data-cmd-list="right"]');
    await expect(leftList).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(rightList).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(page.getByRole("button", { name: "F3 View" })).toBeFocused();
    await page.keyboard.press("Shift+Tab");
    await expect(rightList).toBeFocused();
    await page.keyboard.press("Shift+Tab");
    await expect(leftList).toBeFocused();

    // C2 regression: Silent pane switch via F9 followed by clicking F7 Mkdir targets the newly active pane (right = remote)
    await page.keyboard.press("F9");
    await expect(rightList).toBeFocused();
    await page.getByRole("button", { name: "F7 Mkdir" }).click();
    await expect(page.locator("dialog[open]")).toContainText("F7 New folder (remote)");
    await page.keyboard.press("Escape");
    await expect(page.locator("dialog[open]")).toHaveCount(0);

    // 2. Toggle Classic Commander Tab Mode: Tab cycles Left <-> Right; F6 STILL opens Move modal; Esc -> toolbar & Ctrl+F6 -> function bar
    const kbToggle = page.locator('[data-focus-key="cmd-kb-mode"]');
    await kbToggle.click();
    expect(calls.some((c) => c.cmd === "set_ui_prefs" && c.args.commanderClassicTab === true)).toBe(true);
    await leftList.focus();
    await page.keyboard.press("Tab");
    await expect(rightList).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(leftList).toBeFocused();
    await page.keyboard.press("F6");
    await expect(page.locator("dialog[open]")).toContainText("Confirm F6 Move");
    await page.keyboard.press("Escape");
    await expect(page.locator("dialog[open]")).toHaveCount(0);

    // Accessible Esc exit -> toolbar, and Ctrl+F6 exit -> Function Bar below `.cmd-grid` (WCAG 2.1.2)
    await leftList.focus();
    await page.keyboard.press("Escape");
    await expect(kbToggle).toBeFocused();
    await leftList.focus();
    await page.keyboard.press("Control+F6");
    await expect(page.getByRole("button", { name: "F3 View" })).toBeFocused();

    // 3. Insert selects + advances cursor, Home/End work, ArrowDown preserves focus on rightList
    await rightList.focus();
    await page.keyboard.press("Insert");
    await expect(page.locator('[data-pane-side="right"]')).toContainText("1 selected");
    await expect(page.locator('[data-pane-side="right"] .cmd-row-cursor')).toContainText("file-02.log");
    await expect(rightList).toBeFocused();
    await page.keyboard.press("End");
    await expect(page.locator('[data-pane-side="right"] .cmd-row-cursor')).toContainText("file-18.log");
    await page.keyboard.press("Home");
    await expect(page.locator('[data-pane-side="right"] .cmd-row-cursor')).toContainText("file-01.log");

    // 4. Repeated F3 opens Viewer modal and second F3 closes it cleanly (never leaks to browser Find)
    await page.keyboard.press("F3");
    await expect(page.locator("dialog[open]")).toContainText("F3 Viewer");
    await page.keyboard.press("F3");
    await expect(page.locator("dialog[open]")).toHaveCount(0);
    await expect(rightList).toBeFocused();

    // 5. Shortcut Cheat Sheet modal via ? and 0 axe violations
    await page.keyboard.press("?");
    await expect(page.locator("dialog[open]")).toContainText("Commander Keyboard Shortcuts");
    const axeHelp = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
    expect(axeHelp.violations).toEqual([]);
    await page.keyboard.press("Escape");

    // 6. Verify EN/DE WP-03B key 1:1 parity directly against source files
    const enSrc = fs.readFileSync(fileURLToPath(new URL("../../src/ui/src/i18n-en-b3b.ts", import.meta.url)), "utf8");
    const deSrc = fs.readFileSync(fileURLToPath(new URL("../../src/ui/src/i18n-locale-de-b3b.ts", import.meta.url)), "utf8");
    const keys = (s) => [...s.matchAll(/"([^"]+)"\s*:/g)].map((m) => m[1]).sort();
    expect(keys(enSrc)).toEqual(keys(deSrc));
    expect(keys(enSrc).length).toBeGreaterThanOrEqual(45);
  });
});
