import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const origin = "http://127.0.0.1:47343";
const distDir = fileURLToPath(new URL("../../src/ui/dist", import.meta.url));
const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

async function stableBoundingBox(locator) {
  let box = null;
  await expect.poll(async () => {
    box = await locator.boundingBox().catch(() => null);
    return Boolean(box && box.width > 0 && box.height > 0);
  }).toBe(true);
  return box;
}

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
    window.__TAURI_INTERNALS__ = {
      transformCallback: (cb) => {
        const id = nextId++;
        callbacks.set(id, cb);
        return id;
      },
      unregisterCallback: (id) => {
        callbacks.delete(id);
      },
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
    window.__EMIT_EVENT__ = (event, payload) => {
      for (const id of listeners.get(event) ?? []) {
        const fn = callbacks.get(id);
        if (fn) fn({ event, id, payload });
      }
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

function makeSnapshot(serverId, opts = {}) {
  const connected = opts.connected ?? true;
  return {
    profile: {
      id: serverId,
      displayName: opts.displayName ?? "Transfer Host",
      alias: opts.alias ?? "tr-host",
      generation: 1,
      policyRevision: 1,
      access: { view: true, guidedActions: true, interactiveShell: true },
      target: { hostKey: "SHA256:testkey", machineId: "a".repeat(32), account: "ops", endpoint: "203.0.113.55:22" },
      direct: null,
      notes: "",
    },
    connection: {
      state: connected ? "connected" : "disconnected",
      revision: "rev-1",
      hostKey: "SHA256:testkey",
      account: "ops",
      endpoint: "203.0.113.55:22",
      diagnostic: null,
      diagnosticDetail: null,
      cloneCollision: false,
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

function defaultInvokeResponse(cmd, snap, extra = {}) {
  if (cmd in extra) return extra[cmd];
  switch (cmd) {
    case "list_fleet": return [snap];
    case "get_server_detail": return { snapshot: snap, operations: [] };
    case "discover_ssh_hosts":
    case "get_extensions":
    case "list_asset_suggestions":
    case "list_rdp_profiles":
    case "list_rdp_sessions":
    case "list_tunnels":
    case "list_tunnel_presets":
    case "list_snippets":
    case "list_identity_profiles":
    case "list_schema_backups":
    case "list_detached_panes":
    case "list_terminals":
    case "list_log_streams":
    case "commander_list_transfers": return [];
    case "list_assets": return { assets: [], duplicates: [] };
    case "list_server_tags":
    case "get_server_auth_modes":
    case "get_server_transfer_protocols": return {};
    case "get_alert_thresholds": return { cpuPercent: 85, memoryPercent: 85, diskPercent: 85 };
    case "get_web_access": return { enabled: false, running: false, url: null, token: null };
    case "get_retention": return { minuteAggregateDays: 7, activityDays: 90, databaseBytes: 4096 };
    case "get_edition_info": return { edition: "openSource", version: "0.1.4", proUrl: "https://sshbay.com/pro" };
    case "get_ui_prefs": return { theme: "dark", themeExplicit: true, timezone: "UTC", locale: "en", terminalFontSize: 14 };
    case "get_update_settings": return { autoCheckUpdates: false, lastCheckedAt: null, latestVersion: null };
    case "get_ssh_client_kex_info": return { clientPath: "C:\\Windows\\System32\\OpenSSH\\ssh.exe", pqSupported: true };
    case "get_transfer_settings": return { maxConcurrent: 4, maxPerHost: 2, bandwidthLimitKbps: 0, preserveTimestamps: false };
    default: return {};
  }
}

test.describe("WP-03A Unified SFTP/SCP Transfer UI & Accessibility", () => {
  test.use({ deviceScaleFactor: 1.5 });

  test("DPI-scaled Terminal DnD uses OSC 7 dir, FT-3A non-downgrade retry, Transfer Dock resume, CloseRequested, and Commander recursive F5", async ({ page }) => {
    const serverId = "srv-b3a-1";
    const snap = makeSnapshot(serverId);
    const calls = [];
    let uploadAttempts = 0;

    const initialTransfers = [
      {
        transferId: "tr-interrupted-1",
        serverId,
        direction: "download",
        sourcePath: "/srv/releases/archive.tar.gz",
        destPath: "C:\\Users\\ops\\Downloads\\archive.tar.gz",
        bytesTransferred: 512 * 1024,
        totalBytes: 1024 * 1024,
        status: "interrupted",
        protocolUsed: "sftp",
        resumable: true,
        partialPath: "C:\\Users\\ops\\Downloads\\archive.tar.gz.sshbay-part.deadbeef",
        error: "Transfer interrupted because Windows locked.",
        errorCode: "sessionInterrupted",
      },
    ];

    await installDesktopShim(page);
    await mountMockApp(page, (cmd, args) => {
      calls.push({ cmd, args });
      if (cmd === "commander_list_transfers") return initialTransfers;
      if (cmd === "open_terminal") {
        return {
          sessionId: "sess-osc7",
          serverId,
          displayName: "Transfer Host",
          alias: "tr-host",
          account: "ops",
          endpoint: "203.0.113.55:22",
        };
      }
      if (cmd === "commander_upload") {
        uploadAttempts += 1;
        if (uploadAttempts === 1 && !args.protocolOverride) {
          return {
            __error: true,
            status: 503,
            code: "sftpSubsystemUnavailable",
            message: "SSH authentication succeeded, but the remote SFTP subsystem is disabled.",
          };
        }
        return {
          transferId: `tr-up-${uploadAttempts}`,
          serverId,
          direction: "upload",
          sourcePath: args.localPath,
          destPath: `${args.remoteDir}/bundle.tar.gz`,
          bytesTransferred: 4096,
          totalBytes: 4096,
          status: "completed",
          sha256: "abcdef0123456789abcdef0123456789",
          protocolUsed: args.protocolOverride === "legacyScp" ? "legacyScp" : "sftp",
        };
      }
      if (cmd === "set_transfer_settings") return args;
      if (cmd === "retry_transfer") {
        return { ...initialTransfers[0], status: "completed", bytesTransferred: 1024 * 1024, resumable: false, partialPath: null };
      }
      if (cmd === "abort_partial_transfer") return { aborted: true };
      if (cmd === "clear_finished_transfers") return { cleared: 1 };
      if (cmd === "confirm_close_with_active_transfers") return { closing: true };
      if (cmd === "commander_list_local") {
        return {
          path: "C:\\Users\\ops\\deploy",
          parent: "C:\\Users\\ops",
          roots: [{ label: "Home", path: "C:\\Users\\ops", kind: "home" }],
          truncated: false,
          entries: [
            { name: "configs", path: "C:\\Users\\ops\\deploy\\configs", kind: "dir", size: 0, mode: "drwxr-xr-x", modifiedAt: null },
          ],
        };
      }
      if (cmd === "commander_list_remote") {
        return {
          path: args.path || "/srv/releases",
          parent: "/srv",
          truncated: false,
          entries: [
            { name: "current", path: "/srv/releases/current", kind: "dir", size: 0, mode: "drwxr-xr-x", modifiedAt: null },
          ],
        };
      }
      return defaultInvokeResponse(cmd, snap);
    });

    await page.goto(origin);
    await expect(page.getByRole("region", { name: "File transfers" })).toBeVisible();
    await expectAccessible(page, "Transfer Dock hydrated");

    // 1. Transfer Dock: bandwidth cap + Resume + Abort partial + live progress event
    await page.getByLabel("Speed limit").selectOption("5120");
    await expect.poll(() => calls.some((c) => c.cmd === "set_transfer_settings" && c.args.bandwidthLimitKbps === 5120)).toBe(true);
    await page.getByRole("button", { name: "Resume" }).click();
    await expect.poll(() => calls.some((c) => c.cmd === "retry_transfer" && c.args.transferId === "tr-interrupted-1" && c.args.resume === true)).toBe(true);
    await page.getByRole("button", { name: "Abort & delete partial" }).click();
    await expect.poll(() => calls.some((c) => c.cmd === "abort_partial_transfer" && c.args.transferId === "tr-interrupted-1")).toBe(true);

    // Emit live running progress with speed & ETA, then trigger CloseRequested guard modal
    await page.evaluate(() => {
      window.__EMIT_EVENT__("transfer-progress", {
        transferId: "tr-live-1",
        serverId: "srv-b3a-1",
        direction: "upload",
        sourcePath: "C:\\Users\\ops\\big.iso",
        destPath: "/srv/big.iso",
        bytesTransferred: 2 * 1024 * 1024,
        totalBytes: 10 * 1024 * 1024,
        status: "running",
        protocolUsed: "sftp",
        speedBytesPerSec: 1024 * 1024,
        etaSeconds: 8,
      });
    });
    await expect(page.locator(".transfer-dock")).toContainText("SFTP");
    await expect(page.locator(".transfer-dock")).toContainText("1.00 MiB/s");
    await expect(page.locator(".transfer-dock")).toContainText("ETA 8s");

    await page.evaluate(() => {
      window.__EMIT_EVENT__("transfers-close-requested", { activeCount: 1 });
    });
    const closeDialog = page.locator("dialog[open]");
    await expect(closeDialog).toContainText("File transfers are still active");
    await expectAccessible(page, "CloseRequested active-transfers modal");
    await closeDialog.getByRole("button", { name: "Cancel transfers & exit" }).click();
    await expect.poll(() => calls.some((c) => c.cmd === "confirm_close_with_active_transfers")).toBe(true);

    // 2. Terminal: open session, emit OSC 7 working directory, dispatch DPI-scaled (1.5x) native drop
    await page.getByRole("button", { name: "Open", exact: true }).click();
    await page.getByRole("button", { name: "Terminal" }).click();
    await page.getByRole("button", { name: "Open SSH terminal" }).click();
    await expect(page.locator(".terminal-shell")).toBeVisible();

    await page.evaluate(() => {
      const osc7 = "\x1b]7;file://tr-host/srv/releases\x07";
      window.__EMIT_EVENT__("terminal-output", { sessionId: "sess-osc7", data: btoa(osc7), seq: 1 });
    });

    const termBox = await stableBoundingBox(page.locator(".terminal-shell"));
    expect(termBox).not.toBeNull();
    await page.evaluate(({ x, y }) => {
      const dpr = window.devicePixelRatio || 1;
      window.__SSHBAY_DND_DISPATCH__({
        type: "drop",
        paths: ["C:\\Users\\ops\\bundle.tar.gz"],
        position: { x: x * dpr, y: y * dpr },
      });
    }, { x: termBox.x + termBox.width / 2, y: termBox.y + termBox.height / 2 });

    const dropDialog = page.locator("dialog[open]");
    await expect(dropDialog).toContainText("Upload dropped file(s) to server (1)");
    await expect(dropDialog.getByLabel("Remote target directory")).toHaveValue("/srv/releases");
    await expect(dropDialog.getByLabel("Transfer protocol")).toHaveValue("autoSftp");
    await expectAccessible(page, "Terminal DnD modal with FT-3A protocol selector");

    // First attempt returns sftpSubsystemUnavailable -> MUST NOT silently retry -O!
    await dropDialog.getByRole("button", { name: "Upload to server" }).click();
    await expect(dropDialog).toContainText("SSHBay never downgrades to Legacy SCP automatically");
    expect(calls.filter((c) => c.cmd === "commander_upload").length).toBe(1);

    // Explicit click on "Retry once with Legacy SCP (-O)" sends protocolOverride: "legacyScp"
    await dropDialog.getByRole("button", { name: "Retry once with Legacy SCP (-O)" }).click();
    await expect.poll(() =>
      calls.some((c) => c.cmd === "commander_upload" && c.args.protocolOverride === "legacyScp" && c.args.remoteDir === "/srv/releases"),
    ).toBe(true);

    // 3. Commander: native drop onto right remote pane + recursive folder F5 Copy (not skipped!)
    await page.getByRole("button", { name: "Files" }).click();
    const rightPane = page.locator('[data-drop-zone="commander-right"]');
    await expect(rightPane).toBeVisible();
    await expect(page.locator('[data-drop-zone="commander-left"]').getByLabel("Select configs")).toBeVisible();
    const rightBox = await stableBoundingBox(rightPane);
    const uploadsBeforeDrop = calls.filter((c) => c.cmd === "commander_upload").length;
    await page.evaluate(({ x, y }) => {
      const dpr = window.devicePixelRatio || 1;
      window.__SSHBAY_DND_DISPATCH__({
        type: "drop",
        paths: ["C:\\Users\\ops\\drop-folder"],
        position: { x: x * dpr, y: y * dpr },
      });
    }, { x: rightBox.x + rightBox.width / 2, y: rightBox.y + rightBox.height / 2 });
    await expect.poll(() => calls.filter((c) => c.cmd === "commander_upload").length).toBeGreaterThan(uploadsBeforeDrop);

    // Select local folder `configs` on left pane (focusing left pane first) and click F5 Copy -> invokes commander_upload for dir!
    const leftPane = page.locator('[data-drop-zone="commander-left"]');
    await leftPane.click();
    await leftPane.getByLabel("Select configs").check();
    const uploadsBeforeF5 = calls.filter((c) => c.cmd === "commander_upload").length;
    await page.getByRole("button", { name: /F5\s*Copy/i }).click();
    await expect.poll(() =>
      calls.slice(uploadsBeforeF5).some((c) => c.cmd === "commander_upload" && c.args.localPath === "C:\\Users\\ops\\deploy\\configs"),
    ).toBe(true);
  });

  test("FT-2A password-only terminal drop: Desktop shows Console SCP (honest notice) while Browser Web Access hides it", async ({ page, browser }) => {
    const serverId = "srv-pw-1";
    const snap = makeSnapshot(serverId, { connected: false, displayName: "Password VPS", alias: "pw-vps" });
    const desktopCalls = [];

    await installDesktopShim(page);
    await mountMockApp(page, (cmd, args) => {
      desktopCalls.push({ cmd, args });
      if (cmd === "open_terminal") {
        return {
          sessionId: "sess-pw",
          serverId,
          displayName: "Password VPS",
          alias: "pw-vps",
          account: "ops",
          endpoint: "203.0.113.88:22",
          interactiveAuth: true,
        };
      }
      if (cmd === "launch_console_scp_transfer") {
        return {
          launched: true,
          externalConsole: true,
          pid: 4242,
          protocolUsed: "modernScp",
          notice: "Opened native Windows OpenSSH console (scp.exe) with pinned host-key verification.",
        };
      }
      return defaultInvokeResponse(cmd, snap);
    });

    await page.goto(origin);
    await page.getByRole("button", { name: "Open", exact: true }).click();
    await page.getByRole("button", { name: "Terminal" }).click();
    await page.getByRole("button", { name: "Open SSH terminal" }).click();
    await expect(page.locator(".terminal-shell")).toBeVisible();

    const termBox = await stableBoundingBox(page.locator(".terminal-shell"));
    await page.evaluate(({ x, y }) => {
      const dpr = window.devicePixelRatio || 1;
      window.__SSHBAY_DND_DISPATCH__({
        type: "drop",
        paths: ["C:\\Users\\ops\\secret.conf"],
        position: { x: x * dpr, y: y * dpr },
      });
    }, { x: termBox.x + termBox.width / 2, y: termBox.y + termBox.height / 2 });

    const dlg = page.locator("dialog[open]");
    await expect(dlg).toContainText("Password-only server detected");
    await expect(dlg.getByRole("button", { name: "Authorize SSH key" })).toBeVisible();
    const consoleBtn = dlg.getByRole("button", { name: "Run via local OpenSSH console (scp.exe)" });
    await expect(consoleBtn).toBeVisible();
    await expectAccessible(page, "FT-2A Desktop password-only drop modal");
    await consoleBtn.click();
    await expect(dlg).toContainText("External console (untracked)");
    expect(desktopCalls.some((c) => c.cmd === "launch_console_scp_transfer" && c.args.localPath === "C:\\Users\\ops\\secret.conf")).toBe(true);

    // Now test Browser Web Access mode (no __TAURI_INTERNALS__): Console button MUST be hidden!
    const webCtx = await browser.newContext();
    const webPage = await webCtx.newPage();
    await mountMockApp(webPage, (cmd) => {
      if (cmd === "open_terminal") {
        return {
          sessionId: "sess-pw-web",
          serverId,
          displayName: "Password VPS",
          alias: "pw-vps",
          account: "ops",
          endpoint: "203.0.113.88:22",
          interactiveAuth: true,
        };
      }
      return defaultInvokeResponse(cmd, snap);
    });
    const fakeToken = "a".repeat(64);
    await webPage.goto(`${origin}/#token=${fakeToken}`);
    await webPage.getByRole("button", { name: "Open", exact: true }).click();
    await webPage.getByRole("button", { name: "Terminal" }).click();
    await webPage.getByRole("button", { name: "Open SSH terminal" }).click();
    await expect(webPage.locator(".terminal-shell")).toBeVisible();
    await webPage.locator(".terminal-shell").evaluate((el) => {
      const dt = new DataTransfer();
      dt.items.add(new File(["hello"], "note.txt", { type: "text/plain" }));
      el.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
    });
    const webDlg = webPage.locator("dialog[open]");
    await expect(webDlg).toContainText("Password-only server detected");
    await expect(webDlg).toContainText("Local OpenSSH console launch is available only in SSHBay Desktop");
    await expect(webDlg.getByRole("button", { name: "Run via local OpenSSH console (scp.exe)" })).toHaveCount(0);
    await webCtx.close();
  });

  test("EN/DE i18n WP-03A keys maintain strict 1:1 parity and render cleanly in German", async ({ page }) => {
    const enSrc = fs.readFileSync(fileURLToPath(new URL("../../src/ui/src/i18n-en-b3a.ts", import.meta.url)), "utf8");
    const deSrc = fs.readFileSync(fileURLToPath(new URL("../../src/ui/src/i18n-locale-de-b3a.ts", import.meta.url)), "utf8");
    const keysOf = (src) => [...src.matchAll(/^\s*"([^"]+)":/gm)].map((m) => m[1]).sort();
    const enKeys = keysOf(enSrc);
    const deKeys = keysOf(deSrc);
    expect(enKeys.length).toBeGreaterThan(30);
    expect(deKeys).toEqual(enKeys);

    const serverId = "srv-de-b3a";
    const snap = makeSnapshot(serverId);
    await installDesktopShim(page);
    await mountMockApp(page, (cmd) => {
      if (cmd === "get_ui_prefs") return { theme: "dark", themeExplicit: true, timezone: "local", locale: "de", terminalFontSize: 14 };
      if (cmd === "commander_list_transfers") {
        return [{
          transferId: "tr-de-1",
          serverId,
          direction: "upload",
          sourcePath: "C:\\Users\\ops\\app.tar.gz",
          destPath: "/srv/app.tar.gz",
          bytesTransferred: 1024,
          totalBytes: 2048,
          status: "running",
          protocolUsed: "sftp",
        }];
      }
      return defaultInvokeResponse(cmd, snap);
    });
    await page.goto(origin);
    await expect(page.getByRole("region", { name: "Dateiübertragungen" })).toBeVisible();
    await expect(page.getByLabel("Tempolimit")).toBeVisible();
    await expectAccessible(page, "German Transfer Dock");
  });
});
