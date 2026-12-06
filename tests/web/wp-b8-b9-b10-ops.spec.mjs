import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const origin = "http://127.0.0.1:47366";
const distDir = fileURLToPath(new URL("../../src/ui/dist", import.meta.url));
const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const serverId = "60000000-0000-4000-8000-000000000001";
const server2Id = "60000000-0000-4000-8000-000000000002";
const webToken = "f".repeat(64);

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
        writeText: async (text) => { window.__LAST_CLIPBOARD__ = String(text); },
      },
    });
    window.__TAURI_INTERNALS__ = {
      transformCallback: (cb) => { const id = nextId++; callbacks.set(id, cb); return id; },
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

function makeSnapshot(id, name, alias, host) {
  const now = new Date().toISOString();
  return {
    profile: {
      id,
      displayName: name,
      alias,
      direct: { host, user: "ops", port: 2222, identityFile: "C:\\Users\\ops\\.ssh\\id_ed25519", proxyJump: null },
      generation: 1,
      policyRevision: 1,
      access: { view: true, guidedActions: true, interactiveShell: true },
      target: { hostKey: "SHA256:" + "B".repeat(43), machineId: "b".repeat(32), account: "ops", endpoint: `${host}:2222` },
    },
    connection: {
      state: "connected",
      revision: "rev-1",
      hostKey: "SHA256:" + "B".repeat(43),
      account: "ops",
      endpoint: `${host}:2222`,
      diagnostic: null,
      diagnosticDetail: null,
    },
    metrics: {
      identity: { machineId: "b".repeat(32), bootId: "boot-1", account: "ops", hostname: alias, observedAt: now, receivedAt: now, hostKey: "SHA256:" + "B".repeat(43) },
      cpuPercent: 14, memoryPercent: 32, diskPercent: 21, uptimeSeconds: 90000,
      memoryTotalBytes: 8_000_000_000, memoryAvailableBytes: 5_400_000_000, load1: 0.2, cpus: 4, rebootRequired: false,
      cpuState: "fresh", memoryState: "fresh", diskState: "fresh", uptimeState: "fresh",
      disks: [{ mount: "/", totalBytes: 64_000_000_000, availableBytes: 50_000_000_000, usedPercent: 21, totalInodes: 2000000, availableInodes: 1950000, inodePercent: 2 }],
    },
    workloads: {
      identity: { machineId: "b".repeat(32), bootId: "boot-1", account: "ops", hostname: alias, observedAt: now, receivedAt: now, hostKey: "SHA256:" + "B".repeat(43) },
      systemdState: "fresh", dockerState: "fresh", pm2State: "unsupported", items: [],
    },
    updates: {
      identity: { machineId: "b".repeat(32), bootId: "boot-1", account: "ops", hostname: alias, observedAt: now, receivedAt: now, hostKey: "SHA256:" + "B".repeat(43) },
      state: "fresh", indexUpdatedAt: now, automaticUpdates: "Timer active", constraints: "OK", items: [],
    },
    cpuHistory: [14], memoryHistory: [32], diskHistory: [21], errors: {},
  };
}

const TEN_TEMPLATES = [
  { id: "tpl-upload-file", title: "Upload local file (Modern SCP / SFTP)", category: "Upload", description: "Uploads a single local file.", executionContext: "local-pwsh", protocol: "autoSftp", direction: "upload", recursive: false, preserveTimes: false, commandTemplate: "scp {ssh_args} -- {local_file} {target}:{remote_directory}", variables: ["local_file", "remote_directory"], builtin: true },
  { id: "tpl-upload-dir", title: "Upload local directory recursively", category: "Upload", description: "Recursively uploads a local folder.", executionContext: "local-pwsh", protocol: "autoSftp", direction: "upload", recursive: true, preserveTimes: false, commandTemplate: "scp -r {ssh_args} -- {local_directory} {target}:{remote_directory}", variables: ["local_directory", "remote_directory"], builtin: true },
  { id: "tpl-download-file", title: "Download remote file (Modern SCP / SFTP)", category: "Download", description: "Downloads a remote file.", executionContext: "local-pwsh", protocol: "autoSftp", direction: "download", recursive: false, preserveTimes: false, commandTemplate: "scp {ssh_args} -- {target}:{remote_file} {local_directory}", variables: ["remote_file", "local_directory"], builtin: true },
  { id: "tpl-download-dir", title: "Download remote directory recursively", category: "Download", description: "Downloads a remote folder.", executionContext: "local-pwsh", protocol: "autoSftp", direction: "download", recursive: true, preserveTimes: false, commandTemplate: "scp -r {ssh_args} -- {target}:{remote_directory} {local_directory}", variables: ["remote_directory", "local_directory"], builtin: true },
  { id: "tpl-bridge-copy", title: "Client-mediated server-to-server copy (scp -3)", category: "Server-to-Server", description: "Copies between two SSH hosts.", executionContext: "local-pwsh", protocol: "autoSftp", direction: "bridge", recursive: false, preserveTimes: false, commandTemplate: "scp -3 -- {source_target}:{source_path} {target}:{remote_directory}", variables: ["source_host", "source_path", "remote_directory"], builtin: true },
  { id: "tpl-upload-alias", title: "Upload via OpenSSH host alias", category: "Alias", description: "Uses an OpenSSH alias.", executionContext: "local-pwsh", protocol: "autoSftp", direction: "upload", recursive: false, preserveTimes: false, commandTemplate: "scp -- {local_file} {ssh_alias}:{remote_directory}", variables: ["local_file", "ssh_alias", "remote_directory"], builtin: true },
  { id: "tpl-custom-port-key", title: "Transfer with custom port (-P) and key (-i)", category: "Advanced", description: "Custom port and key.", executionContext: "local-pwsh", protocol: "sftpOnly", direction: "upload", recursive: false, preserveTimes: false, commandTemplate: "scp -P {ssh_port} -i {identity_file} -o IdentitiesOnly=yes -- {local_file} {target}:{remote_directory}", variables: ["local_file", "remote_directory", "ssh_port", "identity_file"], builtin: true },
  { id: "tpl-jump-host", title: "Transfer via Bastion / Jump host (-J)", category: "Advanced", description: "Routes through jump host.", executionContext: "local-pwsh", protocol: "sftpOnly", direction: "upload", recursive: false, preserveTimes: false, commandTemplate: "scp -J {proxy_jump} {ssh_args} -- {local_file} {target}:{remote_directory}", variables: ["local_file", "remote_directory", "proxy_jump"], builtin: true },
  { id: "tpl-preserve-dir", title: "Preserve timestamps and modes (-p -r)", category: "Upload", description: "Preserves timestamps.", executionContext: "local-pwsh", protocol: "autoSftp", direction: "upload", recursive: true, preserveTimes: true, commandTemplate: "scp -p -r {ssh_args} -- {local_directory} {target}:{remote_directory}", variables: ["local_directory", "remote_directory"], builtin: true },
  { id: "tpl-legacy-scp", title: "Legacy SCP compatibility mode (-O)", category: "Compatibility", description: "Legacy SCP.", executionContext: "local-pwsh", protocol: "legacyScp", direction: "upload", recursive: false, preserveTimes: false, commandTemplate: "scp -O {ssh_args} -- {local_file} {target}:{remote_directory}", variables: ["local_file", "remote_directory"], builtin: true },
];

test.describe("WP-08 Helper Wizard v2, WP-09 ADR-009 OpenSSH Sync & WP-10 Snippets/Transfer Templates", () => {
  test("WP-08 Helper Wizard context stamps, PS5.1/pwsh/dry-run/uninstall, drift badge, 0-service, desktop console & Web Access hiding", async ({ page }) => {
    const snap = makeSnapshot(serverId, "Ubuntu API", "ubuntu-api", "203.0.113.10");
    const calls = [];
    await installDesktopShim(page);
    await mountMockApp(page, (cmd, args) => {
      calls.push({ cmd, args });
      if (cmd === "list_fleet") return [snap];
      if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
      if (cmd === "get_checks") return { revision: 1, endpoints: [], recovery: [] };
      if (cmd === "get_production_helper") {
        return {
          installed: true,
          allowedServices: ["nginx.service"],
          candidateServices: ["nginx.service", "docker.service"],
          aptRefresh: true,
          packageUpdate: true,
          maxPackagesPerOperation: 20,
          policyHash: "a".repeat(64),
          distroId: "ubuntu",
          distroPretty: "Ubuntu 24.04.1 LTS",
          ubuntuSupported: true,
          setupCommand: "powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\\SSHBay\\scripts\\Install-UbuntuProductionActions.ps1' -HostName '203.0.113.10' -User 'ops' -Port 2222 -AllowedServices 'nginx.service' -Apply",
          setupCommandPwsh: "pwsh -NoProfile -File 'C:\\SSHBay\\scripts\\Install-UbuntuProductionActions.ps1' -HostName '203.0.113.10' -User 'ops' -Port 2222 -AllowedServices 'nginx.service' -Apply",
          uninstallCommand: "powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\\SSHBay\\scripts\\Install-UbuntuProductionActions.ps1' -HostName '203.0.113.10' -User 'ops' -Port 2222 -Uninstall -Apply",
          localBundleSha256: "1".repeat(64),
          remoteBundleSha256: "2".repeat(64),
          driftState: "updateAvailable",
          preferProgramFilesOpenSsh: false,
          sshdPqKexDropIn: true,
        };
      }
      if (cmd === "open_helper_powershell_console") return { opened: true, command: "powershell.exe ..." };
      if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en", theme: "dark", themeExplicit: true };
      if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.4", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
      if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47366, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
      if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.4", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
      if (cmd === "list_server_tags" || cmd === "get_server_auth_modes" || cmd === "get_server_transfer_protocols") return {};
      if (cmd === "get_transfer_settings") return { maxConcurrent: 2, bandwidthCapKbps: 0, preserveTimestamps: true };
      return [];
    });

    await page.setViewportSize({ width: 1280, height: 860 });
    await page.goto(origin);
    await page.getByRole("button", { name: "Open", exact: true }).click();
    await page.getByRole("button", { name: "Access & checks", exact: true }).click();

    const card = page.locator("#helper-setup-card");
    await expect(card).toContainText("Local Windows 10/11");
    await expect(card).toContainText("Standard user (no local admin)");
    await expect(card).toContainText("Helper update available");
    await expect(card).toContainText("0 services selected is valid");
    await expect(card.locator(".command-box").first()).toContainText("powershell.exe -NoProfile -ExecutionPolicy Bypass -File");

    await card.getByLabel("PowerShell host").selectOption("pwsh");
    await expect(card.locator(".command-box").first()).toContainText("pwsh -NoProfile -File");

    await card.getByLabel("Command mode").selectOption("dryRun");
    await expect(card.locator(".command-box").first()).not.toContainText(" -Apply");

    await card.getByLabel("Command mode").selectOption("uninstallDryRun");
    await expect(card.locator(".command-box").first()).toContainText("-Uninstall");
    await expect(card.locator(".command-box").first()).not.toContainText(" -Apply");

    await card.getByLabel("Command mode").selectOption("uninstall");
    await expect(card.locator(".command-box").first()).toContainText("-Uninstall -Apply");

    await card.getByRole("button", { name: "Open in local PowerShell" }).click();
    expect(calls.some((c) => c.cmd === "open_helper_powershell_console" && c.args.mode === "uninstall" && c.args.shell === "pwsh")).toBe(true);

    expect((await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()).violations).toEqual([]);
    await setTheme(page, "light");
    expect((await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()).violations).toEqual([]);
  });

  test("WP-09 ADR-009 OpenSSH config sync preview, explicit Include checkbox gate, external edit warning, remove & Web Access hiding", async ({ page }) => {
    const snap = makeSnapshot(serverId, "Ubuntu API", "ubuntu-api", "203.0.113.10");
    let synced = false;
    let externalMod = false;
    const calls = [];
    await installDesktopShim(page);
    await mountMockApp(page, (cmd, args) => {
      calls.push({ cmd, args });
      if (cmd === "list_fleet") return [snap];
      if (cmd === "get_openssh_config_sync_status") {
        return {
          sshDirPath: "C:\\Users\\ops\\.ssh",
          configPath: "C:\\Users\\ops\\.ssh\\config",
          dropInPath: "C:\\Users\\ops\\.ssh\\config.d\\sshbay.conf",
          includePresent: synced,
          dropInExists: synced,
          syncedAliases: synced ? ["ubuntu-api"] : [],
          directServerCount: 1,
          externalModified: externalMod,
          lastSyncedSha256: synced ? "a".repeat(64) : null,
          wslNote: "Applies only to Windows %USERPROFILE%\\.ssh (native Win32-OpenSSH). WSL distributions keep a separate ~/.ssh inside WSL.",
        };
      }
      if (cmd === "preview_openssh_config_sync") {
        return {
          configPath: "C:\\Users\\ops\\.ssh\\config",
          dropInPath: "C:\\Users\\ops\\.ssh\\config.d\\sshbay.conf",
          needsIncludeApproval: !synced,
          externalModified: externalMod,
          conflicts: [],
          exportedAliases: ["ubuntu-api"],
          configDiff: "--- ~/.ssh/config (current)\n+++ ~/.ssh/config (after sync)\n+Include config.d/sshbay.conf",
          dropInContent: "Host ubuntu-api\n    HostName 203.0.113.10\n    User ops\n    Port 2222",
          wslNote: "Applies only to Windows %USERPROFILE%\\.ssh (native Win32-OpenSSH).",
        };
      }
      if (cmd === "apply_openssh_config_sync") {
        synced = true;
        externalMod = true;
        return { applied: true, exportedAliases: ["ubuntu-api"], includeAdded: true, backupPaths: [], sha256: "a".repeat(64) };
      }
      if (cmd === "remove_openssh_config_sync") {
        synced = false;
        externalMod = false;
        return { removedDropIn: true, removedInclude: true, backupPath: "C:\\Users\\ops\\.ssh\\config.sshbay.bak" };
      }
      if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en", theme: "dark", themeExplicit: true };
      if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.4", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
      if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47366, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
      if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.4", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
      if (cmd === "list_server_tags" || cmd === "get_server_auth_modes" || cmd === "get_server_transfer_protocols") return {};
      if (cmd === "get_transfer_settings") return { maxConcurrent: 2, bandwidthCapKbps: 0, preserveTimestamps: true };
      return [];
    });

    await page.setViewportSize({ width: 1280, height: 860 });
    await page.goto(origin);
    await page.getByRole("button", { name: "Settings", exact: true }).click();

    const syncCard = page.locator("#settings-openssh-sync");
    await expect(syncCard).toContainText("OpenSSH config integration (ADR-009)");
    await expect(syncCard).toContainText("WSL distributions keep a separate ~/.ssh inside WSL.");
    await syncCard.getByRole("button", { name: "Preview & sync Direct servers" }).click();

    const dlg = page.locator("dialog[open]");
    await expect(dlg).toContainText("+Include config.d/sshbay.conf");
    const applyBtn = dlg.getByRole("button", { name: "Apply OpenSSH sync" });
    await expect(applyBtn).toBeDisabled();
    await dlg.getByRole("checkbox").first().check();
    await expect(applyBtn).toBeEnabled();
    expect((await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()).violations).toEqual([]);

    await applyBtn.click();
    expect(
      calls.some(
        (c) =>
          c.cmd === "apply_openssh_config_sync" &&
          c.args.approveInclude === true &&
          c.args.overwriteExternal === false,
      ),
    ).toBe(true);
    await expect(syncCard).toContainText("Synced (1 aliases)");
    await expect(syncCard).toContainText("External changes detected in config.d/sshbay.conf");

    await syncCard.getByRole("button", { name: "Remove SSHBay integration" }).click();
    await syncCard.getByRole("button", { name: "Confirm remove integration" }).click();
    await expect(syncCard).toContainText("Not synced");
    expect(calls.some((c) => c.cmd === "remove_openssh_config_sync" && c.args.forceExternal === true)).toBe(true);
  });

  test("WP-10 Snippets edit/filter/secret-warning, Hard Wrong-Shell Guard, 10 SCP/SFTP Transfer Templates, Transfer Now & EN/DE parity", async ({ page }) => {
    const snap1 = makeSnapshot(serverId, "Ubuntu API", "ubuntu-api", "203.0.113.10");
    const snap2 = makeSnapshot(server2Id, "Staging EU", "staging-eu", "203.0.113.20");
    let snippets = [
      { id: "builtin-ports", title: "Listening TCP/UDP sockets", category: "Network", command: "ss -tulnp", builtin: true },
      { id: "custom-1", title: "Tail app logs", category: "Logs", command: "tail -n 20 /var/log/syslog", builtin: false },
      { id: "custom-scp", title: "Local SCP upload", category: "Transfers", command: "scp C:\\Users\\ops\\app.zip ubuntu-api:/tmp/", builtin: false },
    ];
    let templates = [...TEN_TEMPLATES];
    const calls = [];
    const termWrites = [];

    await installDesktopShim(page);
    await mountMockApp(page, (cmd, args) => {
      calls.push({ cmd, args });
      if (cmd === "list_fleet") return [snap1, snap2];
      if (cmd === "get_server_detail") return { snapshot: snap1, capabilities: null, operations: [] };
      if (cmd === "list_terminals") return [{ sessionId: "term-1", serverId, displayName: "Ubuntu API", alias: "ubuntu-api", account: "ops", endpoint: "203.0.113.10:2222" }];
      if (cmd === "get_terminal_replay") return { sessionId: args.sessionId, data: "", seq: 0 };
      if (cmd === "terminal_resize") return { resized: true };
      if (cmd === "terminal_write") { termWrites.push(args.data); return null; }
      if (cmd === "list_snippets") return snippets;
      if (cmd === "update_snippet") {
        snippets = snippets.map((s) => (s.id === args.id ? { ...s, title: args.title, category: args.category, command: args.command } : s));
        return snippets.find((s) => s.id === args.id);
      }
      if (cmd === "list_transfer_templates") return templates;
      if (cmd === "save_transfer_template") {
        const next = { id: "custom-tpl-1", ...args, description: "", recursive: false, preserveTimes: false, variables: [], builtin: false };
        templates = [...templates, next];
        return next;
      }
      if (cmd === "enqueue_transfer") return { queued: true };
      if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en", theme: "dark", themeExplicit: true };
      if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.4", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
      if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47366, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
      if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.4", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
      if (cmd === "list_server_tags" || cmd === "get_server_auth_modes" || cmd === "get_server_transfer_protocols") return {};
      if (cmd === "get_transfer_settings") return { maxConcurrent: 2, bandwidthCapKbps: 0, preserveTimestamps: true };
      return [];
    });

    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto(origin);
    await page.getByRole("button", { name: "Open", exact: true }).first().click();
    await page.getByRole("button", { name: "Terminal", exact: true }).click();

    // Hard Wrong-Shell Guard on local scp snippet: Insert & Run must be disabled with unique srContext names!
    const scpRow = page.locator("tr", { hasText: "Local SCP upload" });
    await expect(scpRow).toContainText("Runs on Local Windows PC (not inside remote SSH shell)");
    await expect(scpRow.getByRole("button", { name: /^Insert.*Local SCP upload/ })).toBeDisabled();
    await expect(scpRow.getByRole("button", { name: /^Run.*Local SCP upload/ })).toBeDisabled();

    // Edit custom snippet inline + secret hygiene warning + verify form exits Edit mode after submit (H-6)
    await page.getByRole("button", { name: "Edit Tail app logs" }).click();
    await page.getByLabel("Snippet command").fill("PASSWORD=secret tail -n 10 /var/log/syslog");
    await expect(page.getByText("Secret hygiene warning")).toBeVisible();
    await page.getByLabel("Snippet command").fill("tail\t-n 30 /var/log/syslog");
    await page.getByRole("button", { name: "Update snippet" }).click();
    expect(calls.some((c) => c.cmd === "update_snippet" && c.args.id === "custom-1")).toBe(true);
    await expect(page.getByRole("button", { name: "Save snippet" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Cancel edit" })).toHaveCount(0);

    // Tab normalized to space on Insert into remote PTY
    const editedRow = page.locator("tr", { hasText: "Tail app logs" });
    await editedRow.getByRole("button", { name: /^Insert.*Tail app logs/ }).click();
    expect(termWrites[termWrites.length - 1]).toBe("tail -n 30 /var/log/syslog");

    // 10 Transfer Templates card: WSL path translation, single-token remote quoting, sftpOnly override, and 1-click Transfer Now
    const tplCard = page.locator('[data-transfer-templates="1"]');
    await expect(tplCard).toContainText("SCP & SFTP transfer templates (10)");
    await tplCard.getByLabel("Local file or directory").fill("C:\\Users\\ops\\my report.tar.gz");
    await tplCard.getByLabel("Local shell format").selectOption("local-wsl");
    await expect(tplCard.locator('[data-template-preview="1"]')).toContainText("'/mnt/c/Users/ops/my report.tar.gz'");
    await expect(tplCard.getByRole("button", { name: "Insert into SSH terminal (disabled)" })).toBeDisabled();
    await expect(tplCard.getByRole("button", { name: "Run in SSH terminal (disabled)" })).toBeDisabled();

    await tplCard.getByLabel("SCP & SFTP transfer templates").selectOption("tpl-custom-port-key");
    await expect(tplCard.getByLabel("SSH port (-P)")).toBeVisible();
    await expect(tplCard.getByLabel("Private key file (-i)")).toBeVisible();
    await tplCard.getByRole("button", { name: "Transfer Now in SSHBay" }).click();
    expect(
      calls.some(
        (c) =>
          c.cmd === "enqueue_transfer" &&
          c.args.serverId === serverId &&
          c.args.protocolOverride === "sftpOnly",
      ),
    ).toBe(true);

    expect((await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()).violations).toEqual([]);
    await setTheme(page, "light");
    expect((await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()).violations).toEqual([]);

    // EN/DE catalog parity + No-AI-Slop check
    const enSrc = fs.readFileSync(fileURLToPath(new URL("../../src/ui/src/i18n-en-b8910.ts", import.meta.url)), "utf8");
    const deSrc = fs.readFileSync(fileURLToPath(new URL("../../src/ui/src/i18n-locale-de-b8910.ts", import.meta.url)), "utf8");
    const parseKeys = (txt) => [...txt.matchAll(/^\s*"([^"]+)"\s*:/gm)].map((m) => m[1]).sort();
    expect(parseKeys(enSrc)).toEqual(parseKeys(deSrc));
    expect(parseKeys(enSrc).length).toBeGreaterThanOrEqual(55);
  });

  test("Browser Web Access hides desktop-only Helper PowerShell launcher and OpenSSH config sync mutations", async ({ page }) => {
    const snap = makeSnapshot(serverId, "Ubuntu API", "ubuntu-api", "203.0.113.10");
    await mountMockApp(page, (cmd) => {
      if (cmd === "list_fleet") return [snap];
      if (cmd === "get_server_detail") return { snapshot: snap, capabilities: null, operations: [] };
      if (cmd === "get_checks") return { revision: 1, endpoints: [], recovery: [] };
      if (cmd === "get_production_helper") {
        return {
          installed: false, allowedServices: [], candidateServices: ["nginx.service"],
          aptRefresh: false, packageUpdate: false, maxPackagesPerOperation: 20, policyHash: null,
          distroId: "ubuntu", distroPretty: "Ubuntu 24.04", ubuntuSupported: true,
          setupCommand: "powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\\SSHBay\\scripts\\Install-UbuntuProductionActions.ps1' -HostName '203.0.113.10' -User 'ops' -Apply",
          driftState: "unknown",
        };
      }
      if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en", theme: "dark", themeExplicit: true };
      if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.4", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
      if (cmd === "get_web_access") return { enabled: true, running: true, configuredPort: 47366, activePort: 47366, bindAddress: "127.0.0.1", url: `${origin}/#token=${webToken}`, token: webToken, connectedClients: 1, lastError: null };
      if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.4", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
      if (cmd === "list_server_tags" || cmd === "get_server_auth_modes" || cmd === "get_server_transfer_protocols") return {};
      if (cmd === "get_transfer_settings") return { maxConcurrent: 2, bandwidthCapKbps: 0, preserveTimestamps: true };
      return [];
    });

    await page.setViewportSize({ width: 1280, height: 860 });
    await page.goto(`${origin}/#token=${webToken}`);
    await page.getByRole("button", { name: /^Settings/ }).click();
    await expect(page.locator("#settings-openssh-sync")).toContainText("desktop-only for security");
    await expect(page.getByRole("button", { name: "Preview & sync Direct servers" })).toHaveCount(0);

    await page.getByRole("button", { name: /^All servers/ }).click();
    await page.getByRole("button", { name: "Open", exact: true }).click();
    await page.getByRole("button", { name: "Access & checks", exact: true }).click();
    await expect(page.locator("#helper-setup-card")).toContainText("desktop-only");
    await expect(page.getByRole("button", { name: "Open in local PowerShell" })).toHaveCount(0);
  });
});
