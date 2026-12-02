import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../src/ui/package.json", import.meta.url));
const { chromium } = requireWeb("@playwright/test");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const distDir = path.join(repoRoot, "src/ui/dist");
const outDir = path.join(repoRoot, "docs/assets");

const TOKEN = "b".repeat(64);
const now = new Date().toISOString();
const S1 = "10000000-0000-4000-8000-000000000001";
const S2 = "10000000-0000-4000-8000-000000000002";
const S3 = "10000000-0000-4000-8000-000000000003";

function buildMockHandler() {
  const servers = [
    {
      profile: {
        id: S1, displayName: "Production EU", alias: "prod-web-01", generation: 1, policyRevision: 1,
        access: { view: true, guidedActions: true, interactiveShell: true },
        target: { hostKey: "SHA256:" + "A".repeat(43), machineId: "b".repeat(32), account: "ops", endpoint: "203.0.113.10:2222" },
      },
      connection: { state: "connected", revision: "rev-1", hostKey: "SHA256:" + "A".repeat(43), account: "ops", endpoint: "203.0.113.10:2222", diagnostic: null, diagnosticDetail: null },
      metrics: {
        identity: { machineId: "b".repeat(32), bootId: "boot-1", account: "ops", hostname: "prod-eu-01", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
        cpuPercent: 18, memoryPercent: 44, diskPercent: 39, uptimeSeconds: 185400,
        memoryTotalBytes: 8 * 1024 ** 3, memoryAvailableBytes: 4.5 * 1024 ** 3, load1: 0.42, cpus: 4, rebootRequired: false,
        cpuState: "fresh", memoryState: "fresh", diskState: "fresh", uptimeState: "fresh",
        disks: [{ mount: "/", totalBytes: 80 * 1024 ** 3, availableBytes: 48.8 * 1024 ** 3, usedPercent: 39, totalInodes: 5000000, availableInodes: 4800000, inodePercent: 4 }],
      },
      workloads: {
        identity: { machineId: "b".repeat(32), bootId: "boot-1", account: "ops", hostname: "prod-eu-01", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
        systemdState: "fresh", dockerState: "fresh", pm2State: "unsupported",
        items: [
          { id: "nginx.service", name: "nginx.service", kind: "systemd", owner: "Systemd", runtime: "running", health: "healthy", restarts: 0, guidedRestart: true, detail: "Allowlisted systemd service." },
          { id: "docker.service", name: "docker.service", kind: "systemd", owner: "Systemd", runtime: "running", health: "healthy", restarts: 0, guidedRestart: true, detail: "Allowlisted systemd service." },
        ],
      },
      updates: {
        identity: { machineId: "b".repeat(32), bootId: "boot-1", account: "ops", hostname: "prod-eu-01", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
        state: "fresh", indexUpdatedAt: now, automaticUpdates: "Timer active / enabled", constraints: "Pin policy verified.",
        items: [
          { name: "libsqlite3-0", installed: "3.45.1-1ubuntu2.9", candidate: "3.45.1-1ubuntu2.11", category: "security", origin: "Ubuntu:noble-security", eligible: true, reason: "Preview verifies exact upgrade." },
        ],
      },
      cpuHistory: [14, 16, 15, 22, 19, 18], memoryHistory: [41, 42, 43, 44, 43, 44], diskHistory: [39, 39, 39, 39, 39, 39], errors: {},
    },
    {
      profile: {
        id: S2, displayName: "Staging EU", alias: "staging-eu", generation: 1, policyRevision: 1,
        access: { view: true, guidedActions: false, interactiveShell: true },
        target: { hostKey: "SHA256:" + "B".repeat(43), machineId: "c".repeat(32), account: "deploy", endpoint: "203.0.113.20:22" },
        direct: { host: "203.0.113.20", user: "deploy", port: 22, identityFile: "~/.ssh/id_ed25519" },
      },
      connection: { state: "connected", revision: "rev-2", hostKey: "SHA256:" + "B".repeat(43), account: "deploy", endpoint: "203.0.113.20:22", diagnostic: null, diagnosticDetail: null },
      metrics: {
        identity: { machineId: "c".repeat(32), bootId: "boot-2", account: "deploy", hostname: "staging-eu-01", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "B".repeat(43) },
        cpuPercent: 11, memoryPercent: 34, diskPercent: 28, uptimeSeconds: 92000,
        memoryTotalBytes: 4 * 1024 ** 3, memoryAvailableBytes: 2.6 * 1024 ** 3, load1: 0.18, cpus: 2, rebootRequired: false,
        cpuState: "fresh", memoryState: "fresh", diskState: "fresh", uptimeState: "fresh",
        disks: [{ mount: "/", totalBytes: 40 * 1024 ** 3, availableBytes: 28.8 * 1024 ** 3, usedPercent: 28, totalInodes: 2500000, availableInodes: 2450000, inodePercent: 2 }],
      },
      workloads: null, updates: { identity: { machineId: "c".repeat(32), bootId: "boot-2", account: "deploy", hostname: "staging-eu-01", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "B".repeat(43) }, state: "fresh", indexUpdatedAt: now, automaticUpdates: "Enabled", constraints: "", items: [] },
      cpuHistory: [9, 10, 12, 11], memoryHistory: [33, 34, 34, 34], diskHistory: [28, 28, 28, 28], errors: {},
    },
    {
      profile: {
        id: S3, displayName: "Database Primary", alias: "db-primary", generation: 1, policyRevision: 1,
        access: { view: true, guidedActions: true, interactiveShell: false },
        target: { hostKey: "SHA256:" + "C".repeat(43), machineId: "d".repeat(32), account: "ops", endpoint: "203.0.113.30:2222" },
      },
      connection: { state: "connected", revision: "rev-3", hostKey: "SHA256:" + "C".repeat(43), account: "ops", endpoint: "203.0.113.30:2222", diagnostic: null, diagnosticDetail: null },
      metrics: {
        identity: { machineId: "d".repeat(32), bootId: "boot-3", account: "ops", hostname: "db-eu-01", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "C".repeat(43) },
        cpuPercent: 29, memoryPercent: 61, diskPercent: 52, uptimeSeconds: 412000,
        memoryTotalBytes: 16 * 1024 ** 3, memoryAvailableBytes: 6.2 * 1024 ** 3, load1: 0.78, cpus: 4, rebootRequired: false,
        cpuState: "fresh", memoryState: "fresh", diskState: "fresh", uptimeState: "fresh",
        disks: [{ mount: "/", totalBytes: 160 * 1024 ** 3, availableBytes: 76.8 * 1024 ** 3, usedPercent: 52, totalInodes: 8000000, availableInodes: 7600000, inodePercent: 5 }],
      },
      workloads: null, updates: null, cpuHistory: [24, 27, 26, 29], memoryHistory: [59, 60, 61, 61], diskHistory: [52, 52, 52, 52], errors: {},
    },
  ];
  const tags = { [S1]: "Production", [S2]: "Staging", [S3]: "Production" };

  return (cmd, args) => {
    if (cmd === "list_fleet") return servers;
    if (
      cmd === "list_terminals" ||
      cmd === "list_tunnels" ||
      cmd === "list_tunnel_presets" ||
      cmd === "get_extensions" ||
      cmd === "list_detached_panes" ||
      cmd === "list_rdp_profiles" ||
      cmd === "list_rdp_sessions" ||
      cmd === "list_log_streams"
    ) return [];
    if (cmd === "list_ssh_aliases") return ["prod-web-01", "db-primary", "analytics-eu"];
    if (cmd === "discover_ssh_hosts") {
      return [
        { alias: "analytics-eu", hostName: "203.0.113.40", user: "metrics", port: 22, identityFile: "~/.ssh/id_ed25519", sourceFile: "conf.d/analytics.conf", hostKeyStatus: "pinned", alreadyRegistered: false },
        { alias: "edge-proxy-01", hostName: "203.0.113.45", user: "ops", port: 2222, identityFile: "~/.ssh/id_ed25519", sourceFile: "config", hostKeyStatus: "missing", alreadyRegistered: false },
        { alias: "prod-web-01", hostName: "203.0.113.10", user: "ops", port: 2222, identityFile: "~/.ssh/id_ed25519", sourceFile: "config", hostKeyStatus: "pinned", alreadyRegistered: true },
      ];
    }
    if (cmd === "get_server_detail") {
      const snap = servers.find((s) => s.profile.id === args.serverId) ?? servers[0];
      return { snapshot: snap, capabilities: { allowedServices: ["nginx.service", "docker.service"], aptRefresh: true, packageUpdate: true, maxPackagesPerOperation: 20, policyHash: "f".repeat(64) }, operations: [] };
    }
    if (cmd === "get_metric_history") {
      const [bucketMinutes, count] = { "1h": [1, 18], "24h": [15, 18], "7d": [120, 18] }[args.range] ?? [15, 18];
      const end = Date.now();
      const points = Array.from({ length: count }, (_, i) => ({
        at: new Date(end - (count - 1 - i) * bucketMinutes * 60_000).toISOString(),
        cpu: 14 + Math.round(Math.sin(i * 0.7) * 6 + (i % 5)),
        memory: 41 + Math.round(Math.cos(i * 0.5) * 3),
        disk: 39,
        samples: bucketMinutes,
      }));
      const avg = (k) => Math.round((points.reduce((s, p) => s + p[k], 0) / points.length) * 10) / 10;
      const max = (k) => Math.max(...points.map((p) => p[k]));
      const summary = (k) => ({ latest: points.at(-1)[k], avg: avg(k), peak: max(k) });
      return { range: args.range, bucketMinutes, points, cpu: summary("cpu"), memory: summary("memory"), disk: summary("disk") };
    }
    if (cmd === "list_snippets") return [];
    if (cmd === "list_server_tags") return tags;
    if (cmd === "get_alert_thresholds") return { cpuPercent: 85, memoryPercent: 85, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47323, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: now, rawSamples: 0, minuteBuckets: 36, walReclaimed: true, permanentReplayMarkers: true };
    if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.3", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
    return { ok: true };
  };
}

async function run() {
  if (!fs.existsSync(path.join(distDir, "index.html"))) {
    throw new Error("Build UI first via: npm --prefix src/ui run build");
  }
  fs.mkdirSync(outDir, { recursive: true });
  const channelEnv = process.env.PLAYWRIGHT_CHANNEL;
  const channel = channelEnv === "none" ? undefined : channelEnv || (process.env.CI ? undefined : "chrome");
  const browser = await chromium.launch({ headless: true, ...(channel ? { channel } : {}) });
  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 1 });
    const page = await context.newPage();
    const handle = buildMockHandler();

    await page.route("http://127.0.0.1:47323/**", async (route) => {
      const url = new URL(route.request().url());
      if (url.pathname === "/api/invoke") {
        const body = route.request().postDataJSON();
        return route.fulfill({ json: handle(body.cmd, body.args ?? {}) });
      }
      const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
      const file = path.join(distDir, rel);
      if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
      const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
      return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
    });

    await page.goto(`http://127.0.0.1:47323/#token=${TOKEN}`);
    await page.getByRole("heading", { name: "Server overview" }).waitFor();
    await page.screenshot({ path: path.join(outDir, "fleet-dark.png") });

    await page.getByRole("button", { name: "Open", exact: true }).first().click();
    await page.getByRole("button", { name: "24h", exact: true }).click();
    await page.getByRole("img", { name: /^24h history\./ }).waitFor();
    await page.screenshot({ path: path.join(outDir, "overview-dark.png") });

    await page.getByRole("button", { name: /All servers/ }).click();
    await page.getByRole("button", { name: "Add server" }).first().click();
    await page.getByRole("dialog", { name: "Add server" }).waitFor();
    await page.screenshot({ path: path.join(outDir, "add-server-dark.png") });

    await page.getByRole("button", { name: "Cancel" }).click();
    await page.getByRole("button", { name: "Switch theme" }).click();
    await page.screenshot({ path: path.join(outDir, "fleet-light.png") });
    console.log("Captured 4 screenshots to docs/assets/");
  } finally {
    await browser.close();
  }
}

run().catch((err) => { console.error(err); process.exit(1); });
