import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const token = "a".repeat(64);
const serverId = "10000000-0000-4000-8000-000000000001";

function mockState(options = {}) {
  const proExtension = Boolean(options.proExtension);
  const proEdition = options.edition === "pro";
  const helperInstalled = options.helperInstalled !== false;
  const agentAvailable = options.agentAvailable !== false;
  const now = new Date().toISOString();
  let servers = [
    {
      profile: {
        id: serverId,
        displayName: "Primary VPS",
        alias: "prod-web-01",
        generation: 1,
        policyRevision: 1,
        access: { view: true, guidedActions: true, interactiveShell: true },
        target: { hostKey: "SHA256:" + "A".repeat(43), machineId: "b".repeat(32), account: "ops", endpoint: "203.0.113.10:2222" },
      },
      connection: {
        state: "connected",
        revision: "rev-1",
        hostKey: "SHA256:" + "A".repeat(43),
        account: "ops",
        endpoint: "203.0.113.10:2222",
        diagnostic: null,
        diagnosticDetail: null,
      },
      metrics: {
        identity: { machineId: "b".repeat(32), bootId: "boot-1", account: "ops", hostname: "prod-eu", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
        cpuPercent: 18,
        memoryPercent: 44,
        diskPercent: 39,
        uptimeSeconds: 185400,
        memoryTotalBytes: 8 * 1024 ** 3,
        memoryAvailableBytes: 4.5 * 1024 ** 3,
        load1: 0.42,
        cpus: 4,
        rebootRequired: false,
        cpuState: "fresh",
        memoryState: "fresh",
        diskState: "fresh",
        uptimeState: "fresh",
        disks: [{ mount: "/", totalBytes: 80 * 1024 ** 3, availableBytes: 48 * 1024 ** 3, usedPercent: 39, totalInodes: 5000000, availableInodes: 4800000, inodePercent: 4 }],
      },
      workloads: {
        identity: { machineId: "b".repeat(32), bootId: "boot-1", account: "ops", hostname: "prod-eu", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
        systemdState: "fresh",
        dockerState: "fresh",
        pm2State: "unsupported",
        items: [
          { id: "docker.service", name: "docker.service", kind: "systemd", owner: "Systemd", runtime: "running", health: "unconfigured", restarts: 0, guidedRestart: true, detail: "Allowlisted systemd service." },
          { id: "cron.service", name: "cron.service", kind: "systemd", owner: "Systemd", runtime: "failed", health: "unconfigured", restarts: 1, guidedRestart: false, detail: "Unit state only." },
        ],
      },
      updates: {
        identity: { machineId: "b".repeat(32), bootId: "boot-1", account: "ops", hostname: "prod-eu", observedAt: now, receivedAt: now, hostKey: "SHA256:" + "A".repeat(43) },
        state: "fresh",
        indexUpdatedAt: new Date(Date.now() - 48 * 3600_000).toISOString(),
        automaticUpdates: "Timer active / enabled",
        constraints: "Candidate pin policy read.",
        items: [
          { name: "libsqlite3-0", installed: "3.45.1-1ubuntu2.9", candidate: "3.45.1-1ubuntu2.11", category: "security", origin: "Ubuntu:noble-security", eligible: true, reason: "Preview verifies exact upgrade." },
          { name: "docker-ce", installed: "5:29.3.1", candidate: "5:29.4.0", category: "held", origin: "Docker", eligible: false, reason: "Package is on hold." },
        ],
      },
      cpuHistory: [12, 15, 18],
      memoryHistory: [42, 43, 44],
      diskHistory: [39, 39, 39],
      errors: {},
    },
  ];
  let webAccess = { enabled: false, running: false, configuredPort: 47323, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
  let tunnels = [];
  let tunnelSeq = 0;
  let presets = [];
  let checksDoc = { revision: 1, endpoints: [], recovery: [] };
  let proStatus = { licensed: false, tier: null, email: null, licenseId: null, expiresAt: null, retentionDays: 7, features: [] };
  let webhooks = [];
  let tags = { [serverId]: "Production" };
  let thresholds = { cpuPercent: 85, memoryPercent: 85, diskPercent: 85 };
  let snippets = [
    { id: "builtin-journal-err", title: "Recent system errors", category: "Logs", command: "journalctl -p err -n 40 --no-pager", builtin: true },
  ];
  let timezone = "local";
  let locale = "en";
  let diagProcesses = [
    { pid: 412, user: "root", cpuPercent: 4.2, memPercent: 2.1, command: "dockerd" },
    { pid: 2841, user: "ops", cpuPercent: 9.4, memPercent: 3.1, command: "node worker.js" },
  ];
  let containerState = "running";
  const containerList = () => ({
    observedAt: now,
    runtimes: ["docker", "podman"],
    containers: [
      { id: "c1001deadbeef", name: "web-api", runtime: "docker", image: "ghcr.io/sshbay/web:1.4", state: containerState, status: containerState === "running" ? "Up 3 hours (healthy)" : "Exited (0) 2s", ports: "127.0.0.1:8080->8080/tcp", createdAt: now, composeProject: "prod-stack" },
      { id: "c2002cafebabe", name: "redis-cache", runtime: "podman", image: "docker.io/library/redis:7-alpine", state: "exited", status: "Exited (0) 2 hours ago", ports: "", createdAt: now, composeProject: "" },
    ],
    stacks: [{ name: "prod-stack", runtime: "docker", services: 2, running: 2, status: "running" }],
    images: [{ id: "sha256:1234", repository: "ghcr.io/sshbay/web", tag: "1.4", size: "142 MB", createdSince: "2 days ago", runtime: "docker" }],
    volumes: [{ name: "pgdata", driver: "local", mountpoint: "/var/lib/docker/volumes/pgdata/_data", runtime: "docker" }],
    networks: [{ id: "net-1", name: "prod-net", driver: "bridge", scope: "local", runtime: "docker" }],
  });
  let updateSettings = { autoCheckUpdates: false, currentVersion: "0.1.0", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
  const calls = [];
  let seq = 1;
  const makeProfileSnapshot = (displayName, alias, direct = null, interactiveShell = false) => ({
    profile: {
      id: `10000000-0000-4000-8000-${String(++seq).padStart(12, "0")}`,
      displayName,
      alias,
      generation: 1,
      policyRevision: 1,
      access: { view: true, guidedActions: false, interactiveShell: Boolean(interactiveShell) },
      target: null,
      ...(direct ? { direct } : {}),
    },
    connection: { state: "disconnected", revision: null, hostKey: null, account: null, endpoint: null, diagnostic: null, diagnosticDetail: null },
    metrics: null, workloads: null, updates: null, cpuHistory: [], memoryHistory: [], diskHistory: [], errors: {},
  });

  return {
    calls,
    /** When true, the extension status call fails with a generic internal error. */
    failStatus: Boolean(options.failStatus),
    /** Error body for a call the test made fail, or null. */
    failure(cmd) {
      return this.failStatus && cmd === "pro_get_status" ? { code: "internal", message: "Status unavailable." } : null;
    },
    handle(cmd, args) {
      calls.push({ cmd, args });
      if (cmd === "list_fleet") return servers;
      if (cmd === "list_terminals") return [];
      if (cmd === "list_ssh_aliases") return ["prod-web-01", "staging-eu"];
      if (cmd === "discover_ssh_hosts") {
        const reg = new Set(servers.map((s) => s.profile.alias.toLowerCase()));
        return [
          { alias: "prod-web-01", hostName: "203.0.113.10", user: "ops", port: 2222, identityFile: "~/.ssh/id_ed25519", sourceFile: "config", hostKeyStatus: "pinned", alreadyRegistered: reg.has("prod-web-01") },
          { alias: "staging-eu", hostName: "203.0.113.20", user: "deploy", port: 22, identityFile: null, sourceFile: "conf.d/staging.conf", hostKeyStatus: "missing", alreadyRegistered: reg.has("staging-eu") },
        ];
      }
      if (cmd === "add_server") {
        const snap = makeProfileSnapshot(args.displayName, args.alias, args.direct ?? null, args.interactiveShell);
        servers = [...servers, snap];
        if (args.tag) tags[snap.profile.id] = args.tag;
        return snap.profile;
      }
      if (cmd === "import_servers") {
        const imported = [];
        for (const item of args.items ?? []) {
          const snap = makeProfileSnapshot(item.displayName, item.alias, item.direct ?? null, item.interactiveShell);
          servers = [...servers, snap];
          if (item.tag) tags[snap.profile.id] = item.tag;
          imported.push(snap.profile);
        }
        return { imported, skipped: [] };
      }
      if (cmd === "set_access") {
        servers = servers.map((s) =>
          s.profile.id === args.serverId
            ? { ...s, profile: { ...s.profile, policyRevision: s.profile.policyRevision + 1, access: args.access } }
            : s,
        );
        return servers.find((s) => s.profile.id === args.serverId)?.profile ?? null;
      }
      if (cmd === "get_server_detail") {
        const snap = servers.find((s) => s.profile.id === args.serverId);
        return {
          snapshot: snap,
          capabilities: {
            allowedServices: helperInstalled ? ["docker.service"] : [],
            aptRefresh: true,
            packageUpdate: true,
            maxPackagesPerOperation: 20,
            policyHash: "f".repeat(64),
            capabilityVersion: 2,
            features: ["serviceRestart", "aptRefresh", "packageUpdate", "localProbe"],
            allowedLocalProbes: ["http://127.0.0.1:8080/healthz"],
          },
          operations: [],
        };
      }
      if (cmd === "read_workload_logs") {
        return { targetId: args.targetId, kind: args.kind, source: `journalctl -u ${args.targetId} -n 60`, truncated: false, observedAt: now, lines: ["2026-11-25T19:00:00Z systemd[1]: Started Docker Application Container Engine."] };
      }
      if (cmd === "get_production_helper") {
        return {
          installed: helperInstalled,
          allowedServices: helperInstalled ? ["docker.service"] : [],
          candidateServices: ["cron.service", "docker.service"],
          aptRefresh: true,
          packageUpdate: true,
          maxPackagesPerOperation: 20,
          policyHash: helperInstalled ? "f".repeat(64) : null,
          distroId: "ubuntu",
          distroPretty: "Ubuntu 24.04.1 LTS",
          ubuntuSupported: true,
          setupCommand: "pwsh -NoProfile -File 'Install-UbuntuProductionActions.ps1' -Alias 'prod-web-01' -AllowedServices 'cron.service' -Apply",
        };
      }
      if (cmd === "run_local_probe") {
        return { url: args.url, status: 200, ok: true, latencyMs: 7, detail: "HTTP 200 OK", bodyPreview: "ok" };
      }
      if (cmd === "preview_action") {
        return {
          id: "plan-1",
          operationId: "op-1",
          serverId: args.serverId,
          generation: 1,
          policyRevision: 1,
          displayName: "Primary VPS",
          alias: "prod-web-01",
          endpoint: "203.0.113.10:2222",
          account: "ops",
          hostKey: "SHA256:" + "A".repeat(43),
          machineId: "b".repeat(32),
          kind: args.kind,
          targets: args.targets,
          manifestHash: "e".repeat(64),
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
          executable: true,
          status: "ready",
          blockers: [],
          impact: [`Restart ${args.targets.join(", ")}`],
          preconditions: ["Helper verified"],
          verification: ["ActiveState=active"],
          recovery: `systemctl status ${args.targets[0] ?? "docker.service"}`,
          packages: [],
          workload: null,
          executionDescription: "Restart allowlisted unit.",
          adapterVersion: "ubuntu-prod-v2",
          evidenceRevision: "rev-1",
        };
      }
      if (cmd === "test_ssh_connection") {
        return {
          reachable: true,
          latencyMs: 14,
          resolvedAccount: "ops",
          resolvedEndpoint: "203.0.113.55:2222",
          knownHostsStatus: "pinned",
          agentAvailable,
          agentKeyCount: agentAvailable ? 1 : 0,
          distroId: "ubuntu",
          distroPretty: "Ubuntu 24.04.1 LTS",
          ubuntuSupported: true,
          detail: "SSH handshake succeeded on 203.0.113.55:2222.",
          remediation: null,
        };
      }
      if (cmd === "set_server_notes") {
        servers = servers.map((s) => s.profile.id === args.serverId ? { ...s, profile: { ...s.profile, notes: args.notes || null } } : s);
        return servers.find((s) => s.profile.id === args.serverId).profile;
      }
      if (cmd === "get_ui_prefs") return { timezone, locale };
      if (cmd === "set_ui_prefs") {
        if (args.timezone !== undefined) timezone = args.timezone;
        if (args.locale !== undefined) locale = args.locale;
        return { timezone, locale };
      }
      if (cmd === "get_update_settings") return updateSettings;
      if (cmd === "set_update_settings") {
        updateSettings = { ...updateSettings, autoCheckUpdates: Boolean(args.autoCheckUpdates) };
        return updateSettings;
      }
      if (cmd === "check_app_update") {
        updateSettings = { ...updateSettings, lastCheckedAt: now };
        return { status: "up-to-date", available: false, currentVersion: "0.1.0", latestVersion: "0.1.0", publishedAt: null, notes: null, detail: "You are running the latest SSHBay release (v0.1.0)." };
      }
      if (cmd === "export_workspace_backup") return { format: "sshbay-workspace-backup", version: 1, servers: [], snippets: [] };
      if (cmd === "download_remote_file") return { remotePath: args.path, savedPath: "Downloads/SSHBay-Downloads/prod-web-01/hostname", size: 8, sha256: "b".repeat(64) };
      if (cmd === "get_checks") return checksDoc;
      if (cmd === "save_recovery") {
        checksDoc = {
          ...checksDoc,
          revision: checksDoc.revision + 1,
          recovery: args.recovery.map((r, i) => ({ ...r, id: r.id || `rec-${checksDoc.revision}-${i}` })),
        };
        return checksDoc;
      }
      if (cmd === "get_metric_history") {
        const [bucketMinutes, count] = { "1h": [1, 12], "24h": [15, 12], "7d": [120, 12], "30d": [360, 12], "90d": [720, 12] }[args.range];
        const end = Date.now();
        const points = Array.from({ length: count }, (_, i) => ({
          at: new Date(end - (count - 1 - i) * bucketMinutes * 60_000).toISOString(),
          cpu: 15 + ((i * 7) % 20),
          memory: 40 + (i % 6),
          disk: 39,
          samples: bucketMinutes,
        }));
        const summary = (key) => {
          const v = points.map((p) => p[key]);
          return { latest: v[v.length - 1], avg: Math.round((v.reduce((a, b) => a + b, 0) / v.length) * 10) / 10, peak: Math.max(...v) };
        };
        return { range: args.range, bucketMinutes, points, cpu: summary("cpu"), memory: summary("memory"), disk: summary("disk") };
      }
      if (cmd === "list_tunnel_presets") return presets;
      if (cmd === "save_tunnel_preset") {
        const pr = {
          id: `preset-${presets.length + 1}`,
          serverId: args.serverId,
          label: args.label || `127.0.0.1:${args.localPort} -> ${args.remoteHost}:${args.remotePort}`,
          localPort: args.localPort,
          remoteHost: args.remoteHost,
          remotePort: args.remotePort,
          mode: args.mode || "local",
        };
        presets = [...presets, pr];
        return pr;
      }
      if (cmd === "delete_tunnel_preset") {
        presets = presets.filter((p) => p.id !== args.id);
        return { deleted: true };
      }
      if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: proExtension && proStatus.licensed ? 90 : 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: now, rawSamples: 0, minuteBuckets: 12, walReclaimed: true, permanentReplayMarkers: true };
      if (cmd === "get_extensions") {
        return proExtension ? [{ id: "sshbay-pro", name: "SSHBay Pro", version: "0.1.0", capabilities: proStatus }] : [];
      }
      if (cmd === "pro_get_status") return proStatus;
      if (cmd === "pro_activate_license") {
        proStatus = { licensed: true, tier: "pro", email: "ops@sshbay.com", licenseId: "lic-demo", expiresAt: "2027-11-26T00:00:00Z", retentionDays: 90, features: ["webhooks", "retention_90d", "signed_audit_export"] };
        return proStatus;
      }
      if (cmd === "pro_deactivate_license") {
        proStatus = { licensed: false, tier: null, email: null, licenseId: null, expiresAt: null, retentionDays: 7, features: [] };
        webhooks = [];
        return proStatus;
      }
      if (cmd === "pro_list_webhooks") return webhooks;
      if (cmd === "pro_add_webhook") {
        const w = { id: `wh-${webhooks.length + 1}`, name: args.name, provider: args.provider, maskedUrl: "https://discord.com/api/••••", chatId: args.chatId || "", hasSecret: Boolean(args.secret), enabled: true, lastStatus: null, lastSentAt: null, lastDetail: null };
        webhooks = [...webhooks, w];
        return w;
      }
      if (cmd === "pro_test_webhook") {
        webhooks = webhooks.map((w) => w.id === args.id ? { ...w, lastStatus: "ok", lastSentAt: now, lastDetail: "HTTP 204" } : w);
        return webhooks.find((w) => w.id === args.id);
      }
      if (cmd === "pro_delete_webhook") {
        webhooks = webhooks.filter((w) => w.id !== args.id);
        return { deleted: true };
      }
      if (cmd === "pro_export_audit") {
        return { format: args.format, filename: `sshbay-audit.${args.format}`, content: "{\"schema\":\"sshbay.audit.v1\"}", sha256: "a".repeat(64), operationCount: 3, exportedAt: now };
      }
      if (cmd === "get_web_access") return webAccess;
      if (cmd === "set_web_access") {
        webAccess = { ...webAccess, enabled: args.enabled, running: args.enabled, configuredPort: args.port, activePort: args.enabled ? (args.port || 47323) : null, url: args.enabled ? `http://127.0.0.1:${args.port || 47323}/#token=${token}` : null, token: args.enabled ? token : null };
        return webAccess;
      }
      if (cmd === "list_tunnels") return tunnels;
      if (cmd === "start_tunnel") {
        const t = { id: `tun-${++tunnelSeq}`, serverId: args.serverId, displayName: "Primary VPS", alias: "prod-web-01", localPort: args.localPort, remoteHost: args.remoteHost, remotePort: args.remotePort, mode: args.mode || "local", label: args.label || "Tunnel", active: true };
        tunnels = [...tunnels, t];
        return t;
      }
      if (cmd === "stop_tunnel") {
        tunnels = tunnels.filter((t) => t.id !== args.tunnelId);
        return { stopped: true };
      }
      if (cmd === "get_host_diagnostics") {
        return {
          observedAt: now,
          firewall: "UFW: Status: active",
          sessions: ["ops pts/0 2026-11-25 18:10"],
          ports: [{ proto: "tcp", address: "0.0.0.0", port: "7819", state: "LISTEN" }],
          topProcesses: diagProcesses,
          containerStats: [{ name: "caddy", cpuPercent: "0.40%", memUsage: "32MiB / 8GiB", memPercent: "0.39%", netIo: "12MB / 8MB" }],
        };
      }
      if (cmd === "inspect_process") {
        const prot = args.pid === 412;
        return {
          pid: args.pid, ppid: 1, user: prot ? "root" : "ops", state: "S",
          cpuPercent: prot ? 4.2 : 9.4, memPercent: prot ? 2.1 : 3.1, rssKb: 65536, elapsed: "02:14:00",
          command: prot ? "dockerd" : "node worker.js",
          cmdline: prot ? "/usr/bin/dockerd -H fd://" : "node /srv/app/worker.js --port 9000",
          cgroup: prot ? "/system.slice/docker.service" : "/system.slice/app-worker.service",
          sockets: prot ? ["tcp LISTEN 0 128 0.0.0.0:7819"] : ["tcp LISTEN 0 128 127.0.0.1:9000"],
          protected: prot,
          protectedReason: prot ? "Core system daemon (dockerd) is protected from process signals." : null,
        };
      }
      if (cmd === "signal_process") {
        if (args.action === "term" || args.action === "kill") {
          diagProcesses = diagProcesses.filter((p) => p.pid !== args.pid);
        }
        return { pid: args.pid, action: args.action, signal: args.action.toUpperCase(), detail: `Sent ${args.action.toUpperCase()} to PID ${args.pid}.` };
      }
      if (cmd === "list_containers") return containerList();
      if (cmd === "inspect_container") {
        return {
          id: args.containerId,
          name: args.containerId === "c1001deadbeef" ? "web-api" : "redis-cache",
          runtime: args.runtime, image: "ghcr.io/sshbay/web:1.4", state: containerState,
          restartPolicy: "unless-stopped", createdAt: now,
          ports: ["127.0.0.1:8080->8080/tcp"], mounts: ["/srv/config -> /etc/app (ro)"], networks: ["prod-net"],
          env: ["NODE_ENV=production", "API_TOKEN=[REDACTED]"],
        };
      }
      if (cmd === "read_container_logs") {
        return { containerId: args.containerId, runtime: args.runtime, tail: args.tail || 120, timestamps: Boolean(args.timestamps), observedAt: now, lines: ["2026-11-29T11:00:00Z INFO listening on 127.0.0.1:8080", "2026-11-29T11:01:00Z GET /healthz 200"] };
      }
      if (cmd === "container_action") {
        if (args.action === "stop") containerState = "exited";
        if (args.action === "start" || args.action === "restart" || args.action === "unpause") containerState = "running";
        if (args.action === "pause") containerState = "paused";
        return { containerId: args.containerId, runtime: args.runtime, action: args.action, detail: `Executed ${args.action}` };
      }
      if (cmd === "open_container_exec") {
        return { sessionId: `exec-${args.containerId}`, serverId: args.serverId, displayName: `Primary VPS / ${args.containerId}`, alias: "prod-web-01", account: "ops", endpoint: "203.0.113.10:2222", cols: 110, rows: 32 };
      }
      if (cmd === "list_remote_dir") {
        return {
          path: args.path,
          parent: args.path === "/" ? null : "/",
          truncated: false,
          entries: [
            { name: "nginx", path: "/etc/nginx", kind: "dir", size: 4096, mode: "0755", modifiedAt: now },
            { name: "hostname", path: "/etc/hostname", kind: "file", size: 8, mode: "0644", modifiedAt: now },
          ],
        };
      }
      if (cmd === "preview_remote_file") {
        return { path: args.path, size: 8, truncated: false, binary: false, content: "prod-eu\n" };
      }
      if (cmd === "list_snippets") return snippets;
      if (cmd === "save_snippet") {
        const s = { id: "custom-1", title: args.title, category: args.category || "Custom", command: args.command, builtin: false };
        snippets = [...snippets, s];
        return s;
      }
      if (cmd === "delete_snippet") {
        snippets = snippets.filter((s) => s.id !== args.id);
        return { deleted: true };
      }
      if (cmd === "get_alert_thresholds") return thresholds;
      if (cmd === "set_alert_thresholds") {
        thresholds = { cpuPercent: args.cpuPercent, memoryPercent: args.memoryPercent, diskPercent: args.diskPercent };
        return thresholds;
      }
      if (cmd === "list_server_tags") return tags;
      if (cmd === "set_server_tag") {
        if (args.tag) tags[args.serverId] = args.tag;
        else delete tags[args.serverId];
        return tags;
      }
      if (cmd === "delete_server") {
        servers = servers.filter((s) => s.profile.id !== args.serverId);
        return { deleted: true };
      }
      if (cmd === "get_edition_info") {
        return {
          edition: proEdition ? "pro" : "open-source",
          editionName: proEdition ? "SSHBay Pro" : "SSHBay Open Source",
          license: proEdition ? "Commercial" : "Apache-2.0",
          version: "0.1.0",
          proUrl: "https://sshbay.com/pro",
          isPlaceholderUrl: false,
        };
      }
      if (cmd === "open_external_link") {
        if (args.key !== "pro") throw new Error("Unknown key");
        return { opened: true, url: "https://sshbay.com/pro" };
      }
      return { ok: true };
    },
  };
}

test("plain TypeScript desktop UI covers fleet, Wave 1 features (tunnels, files, palette, snippets, tags, alerts), web access, and passes axe", async ({ page }) => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  const mock = mockState();

  await page.route("http://127.0.0.1:47323/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      return route.fulfill({ json: mock.handle(body.cmd, body.args ?? {}) });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });

  await page.goto(`http://127.0.0.1:47323/#token=${token}`);
  await expect(page.getByText("SSHBay", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Server overview" })).toBeVisible();
  expect(page.url()).not.toContain("#token=");
  await expect(page.locator("tbody").getByText("Production", { exact: true })).toBeVisible();
  await expect(page.locator(".kpi-card", { hasText: "Architecture" })).toContainText("Stored locally");

  // Primary server is auto-selected in sidebar with collapsible sub-menu + quick switcher.
  await expect(page.getByLabel("Quick switch server")).toHaveValue(serverId);
  const collapseBtn = page.locator("aside").getByRole("button", { name: "Primary VPS" });
  await expect(collapseBtn).toHaveAttribute("aria-expanded", "true");
  await collapseBtn.click();
  await expect(collapseBtn).toHaveAttribute("aria-expanded", "false");
  await expect(page.getByRole("button", { name: "Workloads", exact: true })).toHaveCount(0);
  await collapseBtn.click();
  await expect(collapseBtn).toHaveAttribute("aria-expanded", "true");

  // Command palette (Ctrl+K) opens and jumps directly to Settings.
  await page.getByRole("button", { name: /Ctrl\+K/ }).click();
  const palette = page.getByRole("dialog", { name: "Command palette" });
  await expect(palette).toBeVisible();
  await palette.getByRole("combobox", { name: "Command palette search" }).fill("Settings");
  await palette.getByRole("option", { name: /Settings/ }).click();
  await expect(page.getByText("Serve in browser")).toBeVisible();

  // Settings: Web access toggle, local alert thresholds, Edition & licensing card, and axe check.
  const sw = page.getByRole("switch", { name: "Serve in browser" });
  await expect(sw).toHaveAttribute("aria-checked", "false");
  await sw.click();
  await expect(sw).toHaveAttribute("aria-checked", "true");
  await expect(page.getByRole("button", { name: "Open in browser" })).toBeVisible();
  await page.getByRole("spinbutton", { name: "CPU alert threshold percent" }).fill("75");
  await page.getByRole("button", { name: "Save thresholds" }).click();
  await expect(page.getByText(/Alert thresholds saved.*CPU 75%/)).toBeVisible();
  await expect(page.getByText("Edition & licensing")).toBeVisible();
  await expect(page.getByText("SSHBay Open Source")).toBeVisible();
  await expect(page.getByText("Apache-2.0 Open Source")).toBeVisible();
  await expect(page.getByText("External alert webhooks")).toHaveCount(0);
  await expect(page.getByText("Signed audit export")).toHaveCount(0);
  const autoUpd = page.getByRole("switch", { name: "Check for updates automatically on startup" });
  await expect(autoUpd).toHaveAttribute("aria-checked", "false");
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByText("SSHBay is up to date")).toBeVisible();
  await page.getByRole("button", { name: "UTC", exact: true }).click();
  await expect(page.getByRole("button", { name: "UTC", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByText("Workspace backup & restore")).toBeVisible();
  const axeSettings = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeSettings.violations).toEqual([]);

  // SSHBay Pro view: comparison table, strict Planned status pills, central URL trigger, and axe check.
  await page.getByRole("button", { name: "Explore SSHBay Pro" }).click();
  await expect(page.getByRole("heading", { name: "SSHBay Pro", level: 1 })).toBeVisible();
  await expect(page.locator("aside").getByRole("button", { name: /SSHBay Pro/ })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("heading", { name: "Open Source vs. SSHBay Pro" })).toBeVisible();
  const proTable = page.locator("table");
  await expect(proTable.getByText("Planned").first()).toBeVisible();
  await expect(proTable.locator(".pill-ok")).toHaveCount(0);
  await page.getByRole("button", { name: "Learn more about SSHBay Pro" }).click();
  expect(mock.calls.some((c) => c.cmd === "open_external_link" && c.args?.key === "pro")).toBe(true);
  const axePro = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axePro.violations).toEqual([]);

  // Back to fleet -> Add server dialog: ~/.ssh/config discovery, Quick connect ssh parser, Import CSV/JSON, and axe check.
  await page.getByRole("button", { name: /All servers/ }).click();
  await page.getByRole("button", { name: "Add server" }).first().click();
  const addDialog = page.getByRole("dialog", { name: "Add server" });
  await expect(addDialog).toContainText("staging-eu");
  await expect(addDialog).toContainText("deploy@203.0.113.20");
  await addDialog.getByRole("button", { name: "Quick connect" }).click();
  await addDialog.getByLabel("Paste ssh command").fill("ssh -p 2222 -i ~/.ssh/id_ed25519 ops@203.0.113.55");
  await addDialog.getByRole("button", { name: "Parse" }).click();
  await expect(addDialog.getByLabel("Host or IP")).toHaveValue("203.0.113.55");
  await expect(addDialog.getByLabel("SSH user")).toHaveValue("ops");
  await expect(addDialog.getByLabel("Port")).toHaveValue("2222");
  await expect(addDialog.getByLabel("Jump host -J (optional)")).toBeVisible();
  await addDialog.getByRole("button", { name: "Test SSH & agent" }).click();
  await expect(addDialog).toContainText("SSH handshake succeeded");
  await addDialog.getByRole("button", { name: "Import CSV / JSON" }).click();
  await addDialog.getByLabel(/Or paste CSV \/ JSON server list/).fill("name,host,user,port,password,tag\nEdge Node,203.0.113.60,ops,22,secret123,Staging");
  await expect(addDialog).toContainText("Password/secret columns were stripped");
  await expect(addDialog.getByRole("button", { name: "Import 1 servers" })).toBeEnabled();
  const axeAddDialog = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeAddDialog.violations).toEqual([]);
  await addDialog.getByRole("button", { name: "Cancel" }).click();

  await page.getByRole("button", { name: "Open", exact: true }).click();
  await expect(page.getByText("18 %")).toBeVisible();

  // Historical metrics chart: 1h -> 24h -> 7d with resolution notes.
  await expect(page.getByRole("heading", { name: "Historical metrics" })).toBeVisible();
  await expect(page.getByRole("img", { name: /^1h history\./ })).toBeVisible();
  await expect(page.getByText("1-minute rollups")).toBeVisible();
  const range24 = page.getByRole("button", { name: "24h", exact: true });
  await range24.click();
  await expect(page.getByRole("button", { name: "24h", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByText(/15-minute averages/)).toBeVisible();
  await expect(page.getByRole("img", { name: /^24h history\./ })).toBeVisible();
  await page.getByRole("button", { name: "7d", exact: true }).click();
  await expect(page.getByText(/2-hour averages/)).toBeVisible();
  await expect(page.getByRole("img", { name: /^7d history\./ })).toBeVisible();
  await page.getByLabel("Server operator notes").fill("Edge ingress node · certbot timer");
  await page.getByRole("button", { name: "Save notes" }).click();
  await expect(page.getByText("Operator notes saved.")).toBeVisible();
  const axeOverview = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeOverview.violations).toEqual([]);

  // Workloads -> Bounded logs.
  await page.getByRole("button", { name: "Workloads", exact: true }).click();
  await page.locator("summary").first().click();
  await page.getByRole("button", { name: /View bounded logs/ }).click();
  await expect(page.locator(".log-box")).toContainText("Started Docker Application Container Engine");

  // Updates -> Select all eligible + Held badge.
  await page.getByRole("button", { name: /^Updates/ }).first().click();
  await expect(page.getByText(/1 Ubuntu security.*1 Held \(hold\)/)).toBeVisible();
  await page.getByRole("button", { name: /Select all in Ubuntu security/ }).click();
  await expect(page.getByRole("button", { name: "Review package change (1)" })).toBeEnabled();

  // Network & tunnels -> diagnostics + start/stop local SSH tunnel.
  await page.getByRole("button", { name: /^Network & tunnels/ }).first().click();
  await expect(page.getByText("UFW: Status: active")).toBeVisible();
  await expect(page.getByText("dockerd")).toBeVisible();
  await expect(page.getByText("caddy")).toBeVisible();
  await page.getByPlaceholder("Local port (e.g. 15432)").fill("15432");
  await page.getByPlaceholder("Remote port (e.g. 5432)").fill("5432");
  await page.getByPlaceholder("Label (e.g. Postgres)").fill("Postgres");
  await page.getByRole("button", { name: /Start tunnel/ }).click();
  await expect(page.getByText("127.0.0.1:15432", { exact: true })).toBeVisible();

  // Saved tunnel presets: save, start from the preset row, stop, delete.
  await page.getByLabel("Local port").fill("16379");
  await page.getByLabel("Remote port").fill("6379");
  await page.getByLabel("Tunnel label").fill("Redis cache");
  await page.getByRole("button", { name: "Save preset" }).click();
  const presetRow = page.getByRole("row", { name: /Delete preset Redis cache/ });
  await expect(presetRow).toBeVisible();
  await expect(presetRow).toContainText("Stopped");
  await presetRow.getByRole("button", { name: "Start preset Redis cache" }).click();
  await expect(presetRow).toContainText("Active");
  await presetRow.getByRole("button", { name: "Stop preset Redis cache" }).click();
  await expect(presetRow).toContainText("Stopped");
  await expect(page.getByText("Saved tunnel presets (1)")).toBeVisible();
  await expect(page.getByRole("button", { name: "Export JSON" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Import JSON" })).toBeVisible();
  await page.getByLabel("Tunnel mode").selectOption("dynamic");
  await expect(page.getByLabel("Remote port")).toBeDisabled();
  await page.getByLabel("Tunnel mode").selectOption("local");

  const axeNetwork = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeNetwork.violations).toEqual([]);

  await presetRow.getByRole("button", { name: "Delete preset Redis cache" }).click();
  await expect(presetRow).toHaveCount(0);
  await expect(page.getByText("No saved tunnel presets for this server yet.")).toBeVisible();

  // Dual-pane SSHBay Commander + bounded text preview + verified download.
  await page.getByRole("button", { name: "Files", exact: true }).click();
  await expect(page.getByRole("heading", { name: "SSHBay Commander" })).toBeVisible();
  await page.getByRole("button", { name: "Download hostname" }).click();
  await expect(page.getByText(/Downloaded Downloads\/SSHBay-Downloads/)).toBeVisible();
  await page.getByRole("button", { name: "hostname", exact: true }).click();
  await expect(page.locator("dialog[open] .log-box")).toContainText("prod-eu");
  await page.locator("dialog[open]").getByRole("button", { name: "Close" }).first().click();

  // Terminal -> saved command snippets drawer + add custom snippet.
  await page.getByRole("button", { name: "Terminal", exact: true }).click();
  await expect(page.getByText("Saved command snippets")).toBeVisible();
  await expect(page.getByText("Recent system errors")).toBeVisible();
  await page.getByPlaceholder("Title (e.g. Tail nginx)").fill("Check disk");
  await page.getByPlaceholder(/Command \(e\.g\./).fill("df -h");
  await page.getByRole("button", { name: /Save snippet/ }).click();
  await expect(page.getByText("Check disk")).toBeVisible();

  // Access & checks -> tag selector + failed unit cron.service + two-click Remove server confirm.
  await page.getByRole("button", { name: "Access & checks", exact: true }).click();
  await expect(page.getByLabel("Server environment tag")).toHaveValue("Production");
  await expect(page.getByText("cron.service")).toBeVisible();
  await page.getByRole("button", { name: "Remove server" }).click();
  await expect(page.getByRole("button", { name: "Confirm remove Primary VPS" })).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("button", { name: "Remove server" })).toBeVisible();

  // Backup & recovery attestations: add one, check axe, then remove it.
  await page.getByLabel("Recovery workload").fill("docker.service");
  await page.getByLabel("Backup coverage").fill("Daily DB dump + /etc");
  await page.getByLabel("Backup artifact reference").fill("s3://prod/2026-11-26");
  await page.getByLabel("Restore drill result").selectOption("passed");
  await page.getByRole("button", { name: "Add attestation" }).click();
  const recoveryRow = page.getByRole("row", { name: /Daily DB dump/ });
  await expect(recoveryRow).toContainText("Passed");

  const axeAccess = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeAccess.violations).toEqual([]);

  await recoveryRow.getByRole("button", { name: /Remove attestation/ }).click();
  await expect(recoveryRow).toHaveCount(0);
  await expect(page.getByText("No backup attestations recorded for this server.")).toBeVisible();
});

test("empty fleet shows clean onboarding without seeded server and passes axe", async ({ page }) => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));

  await page.route("http://127.0.0.1:47323/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      const cmd = body.cmd;
      if (cmd === "list_fleet" || cmd === "list_terminals") return route.fulfill({ json: [] });
      if (cmd === "list_ssh_aliases") return route.fulfill({ json: ["prod-web-01", "staging-eu"] });
      if (cmd === "discover_ssh_hosts") {
        return route.fulfill({
          json: [
            { alias: "prod-web-01", hostName: "203.0.113.10", user: "ops", port: 2222, identityFile: "~/.ssh/id_ed25519", sourceFile: "config", hostKeyStatus: "pinned", alreadyRegistered: false },
            { alias: "staging-eu", hostName: "203.0.113.20", user: "deploy", port: 22, identityFile: null, sourceFile: "conf.d/staging.conf", hostKeyStatus: "missing", alreadyRegistered: false },
          ],
        });
      }
      if (cmd === "list_snippets") return route.fulfill({ json: [] });
      if (cmd === "list_server_tags") return route.fulfill({ json: {} });
      if (cmd === "get_alert_thresholds") return route.fulfill({ json: { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 } });
      if (cmd === "get_web_access") return route.fulfill({ json: { enabled: false, running: false, configuredPort: 47323, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null } });
      if (cmd === "get_retention") return route.fulfill({ json: { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true } });
      if (cmd === "get_edition_info") return route.fulfill({ json: { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.0", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false } });
      if (cmd === "get_extensions") return route.fulfill({ json: [] });
      if (cmd === "get_ui_prefs") return route.fulfill({ json: { timezone: "local" } });
      if (cmd === "get_update_settings") return route.fulfill({ json: { autoCheckUpdates: false, currentVersion: "0.1.0", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" } });
      return route.fulfill({ json: { ok: true } });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });

  await page.goto(`http://127.0.0.1:47323/#token=${token}`);
  await expect(page.getByText("No servers registered yet")).toBeVisible();
  await expect(page.getByText("Found 2 server(s) in your OpenSSH config")).toBeVisible();
  const firstBtn = page.getByRole("button", { name: "Add your first server" });
  await expect(firstBtn).toBeVisible();

  const axeEmpty = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeEmpty.violations).toEqual([]);

  await firstBtn.click();
  await expect(page.getByRole("dialog", { name: "Add server" })).toBeVisible();
});

test("SSHBay Pro extension adds license activation, webhooks, audit export, 90d charts, and passes axe", async ({ page }) => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  const mock = mockState({ proExtension: true });

  await page.route("http://127.0.0.1:47323/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      return route.fulfill({ json: mock.handle(body.cmd, body.args ?? {}) });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });

  await page.goto(`http://127.0.0.1:47323/#token=${token}`);
  await page.getByRole("button", { name: /^Settings/ }).click();
  await expect(page.getByText("SSHBay Pro License", { exact: true })).toBeVisible();
  await expect(page.getByText("External alert webhooks", { exact: true })).toBeVisible();
  await page.getByLabel("SSHBay Pro license key").fill("SBPRO1.demo.sig");
  await page.getByRole("button", { name: "Activate license" }).click();
  await expect(page.getByText("License active", { exact: true })).toBeVisible();
  await expect(page.getByText(/90-day minute rollups/)).toBeVisible();

  // Add, test, and delete an external Discord webhook (masked URL).
  await page.getByLabel("Webhook name").fill("Ops Discord");
  await page.getByLabel("Webhook HTTPS URL").fill("https://discord.com/api/webhooks/12345/secret");
  await page.getByRole("button", { name: "Add webhook" }).click();
  const hookRow = page.getByRole("row", { name: /Ops Discord/ });
  await expect(hookRow).toContainText("https://discord.com/api/••••");
  await hookRow.getByRole("button", { name: "Test webhook Ops Discord" }).click();
  await expect(hookRow).toContainText("HTTP 204");

  // Signed audit export computes SHA-256 summary.
  await page.getByRole("button", { name: "Export JSON" }).click();
  await expect(page.getByText(/sshbay-audit\.json.*3 operations/)).toBeVisible();

  const axeProSettings = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeProSettings.violations).toEqual([]);

  await hookRow.getByRole("button", { name: "Delete webhook Ops Discord" }).click();
  await expect(hookRow).toHaveCount(0);

  // Overview exposes 30d and 90d historical rollup ranges when retention is 90 days.
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.getByRole("button", { name: "30d", exact: true }).click();
  await expect(page.getByRole("img", { name: /^30d history\./ })).toBeVisible();
  await page.getByRole("button", { name: "90d", exact: true }).click();
  await expect(page.getByRole("img", { name: /^90d history\./ })).toBeVisible();
  await expect(page.getByText(/90-day local retention/)).toBeVisible();
});

for (const edition of ["open-source", "pro"]) {
  test(`Pro view hero follows the ${edition} edition from get_edition_info, keeps every catalogue entry Planned, and passes axe`, async ({ page }) => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
    const isPro = edition === "pro";
    const mock = mockState({ proExtension: isPro, edition });

    await page.route("http://127.0.0.1:47323/**", async (route) => {
      const url = new URL(route.request().url());
      if (url.pathname === "/api/invoke") {
        const body = route.request().postDataJSON();
        return route.fulfill({ json: mock.handle(body.cmd, body.args ?? {}) });
      }
      const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
      const file = path.join(distDir, rel);
      if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
      const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
      return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
    });

    await page.goto(`http://127.0.0.1:47323/#token=${token}`);
    await page.locator("aside").getByRole("button", { name: /SSHBay Pro/ }).click();
    const hero = page.locator("section.card").filter({ has: page.getByRole("heading", { name: "SSHBay Pro", exact: true, level: 2 }) });
    await expect(hero).toContainText(isPro ? "Commercial edition built on top of SSHBay Open Source" : "Planned commercial edition built on top of SSHBay Open Source");
    await expect(hero.locator(".pill")).toHaveText(isPro ? "Active Edition" : "Planned");
    await expect(hero).toContainText(isPro ? "This is the SSHBay Pro build. Capabilities not yet built stay marked Planned below." : "No Pro-exclusive feature is shipped yet; every Pro capability listed below is clearly marked Planned until built and verified.");
    await expect(hero).not.toContainText(isPro ? "No Pro-exclusive feature is shipped yet" : "This is the SSHBay Pro build");
    await expect(hero).not.toContainText(/available/i);
    await expect(page.getByRole("heading", { name: isPro ? "SSHBay Pro capabilities" : "Planned Pro capabilities", level: 2 })).toBeVisible();

    // Highlight cards and comparison rows keep their own catalogue label: all Planned, none Available.
    const statusPills = page.locator(".main-inner article .pill, .main-inner table .pill");
    await expect(statusPills.first()).toBeVisible();
    expect([...new Set(await statusPills.allTextContents())]).toEqual(["Planned"]);
    await expect(page.locator(".main-inner .pill", { hasText: /available/i })).toHaveCount(0);

    const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
    expect(axe.violations).toEqual([]);
  });
}

test("Pro view hero sentence follows the catalogue overrides: an Available override in the Pro edition switches to the implemented-modules sentence", async ({ page }) => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  const mock = mockState({ proExtension: true, edition: "pro" });

  await page.addInitScript(() => {
    window.__SSHBAY_UI_EXTENSIONS__ = [{ id: "pro-catalog-test", name: "Pro catalogue test", proCatalogOverrides: { "bulk-rollouts": "available" } }];
  });
  await page.route("http://127.0.0.1:47323/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      return route.fulfill({ json: mock.handle(body.cmd, body.args ?? {}) });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });

  await page.goto(`http://127.0.0.1:47323/#token=${token}`);
  await page.locator("aside").getByRole("button", { name: /SSHBay Pro/ }).click();
  const hero = page.locator("section.card").filter({ has: page.getByRole("heading", { name: "SSHBay Pro", exact: true, level: 2 }) });
  await expect(hero.locator(".pill")).toHaveText("Active Edition");
  await expect(hero).toContainText("Implemented Pro modules are marked Available below; upcoming roadmap capabilities remain marked Planned.");
  const overridden = page.locator(".main-inner article").filter({ has: page.getByRole("heading", { name: "Fleet bulk operations & staged rollouts", level: 3 }) });
  await expect(overridden.locator(".pill")).toHaveText("Available");
  await expect(page.locator(".main-inner .pill", { hasText: /available/i })).toHaveCount(1);
});

test("Settings edition group in the Pro edition, when the extension status call fails, shows the Commercial pill and the license status row, and passes axe", async ({ page }) => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  const mock = mockState({ proExtension: true, edition: "pro", failStatus: true });

  await page.route("http://127.0.0.1:47323/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      const failure = mock.failure(body.cmd);
      if (failure) return route.fulfill({ status: 500, json: failure });
      return route.fulfill({ json: mock.handle(body.cmd, body.args ?? {}) });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });

  await page.goto(`http://127.0.0.1:47323/#token=${token}`);
  await page.getByRole("button", { name: /^Settings/ }).click();
  const group = page.locator("section.settings-group").filter({ hasText: "Edition & licensing" });
  await expect(group).toBeVisible();
  await expect(page.getByText("External alert webhooks", { exact: true })).toHaveCount(0);
  await expect(group.locator(".pill")).toHaveText("Commercial");
  await expect(group).toContainText("SSHBay Pro license");
  await expect(group).toContainText("SSHBay could not load the license status. The SSHBay Pro view lists each Pro capability with its status.");
  await expect(group).not.toContainText("Open Source");
  await expect(group).not.toContainText("Planned commercial edition");
  await expect(group.getByRole("button", { name: "Explore SSHBay Pro" })).toBeVisible();

  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axe.violations).toEqual([]);
});

test("Settings drops the stale Pro license sections and shows the edition group when the extension status call fails after a successful load", async ({ page }) => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  const mock = mockState({ proExtension: true, edition: "pro" });

  await page.route("http://127.0.0.1:47323/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      const failure = mock.failure(body.cmd);
      if (failure) return route.fulfill({ status: 500, json: failure });
      return route.fulfill({ json: mock.handle(body.cmd, body.args ?? {}) });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });

  await page.goto(`http://127.0.0.1:47323/#token=${token}`);
  await page.getByRole("button", { name: /^Settings/ }).click();
  const licenseTitle = page.getByText("SSHBay Pro License", { exact: true });
  const editionGroup = page.locator("section.settings-group").filter({ hasText: "Edition & licensing" });
  await expect(licenseTitle).toBeVisible();
  await expect(editionGroup).toHaveCount(0);

  // A later status load fails: Settings must not keep showing the license status loaded before.
  mock.failStatus = true;
  await page.locator("aside").getByRole("button", { name: /SSHBay Pro/ }).click();
  await page.getByRole("button", { name: /^Settings/ }).click();
  await expect(editionGroup).toBeVisible();
  await expect(editionGroup.locator(".pill")).toHaveText("Commercial");
  await expect(editionGroup).toContainText("SSHBay could not load the license status.");
  await expect(licenseTitle).toHaveCount(0);
  await expect(page.getByText("External alert webhooks", { exact: true })).toHaveCount(0);
});

test("interactive shell onboarding supports Add Server opt-in checkbox and one-click enable in Terminal", async ({ page }) => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  const mock = mockState();

  await page.route("http://127.0.0.1:47323/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      return route.fulfill({ json: mock.handle(body.cmd, body.args ?? {}) });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });

  await page.goto(`http://127.0.0.1:47323/#token=${token}`);

  // 1. Add server modal exposes "Allow interactive SSH terminal" checked by default and persists choice.
  await page.getByRole("button", { name: "Add server" }).first().click();
  const addDialog = page.getByRole("dialog", { name: "Add server" });
  const shellCheckbox = addDialog.getByRole("checkbox", { name: /Allow interactive SSH terminal/ });
  await expect(shellCheckbox).toBeChecked();
  await shellCheckbox.uncheck();
  await addDialog.getByRole("button", { name: "Quick connect" }).click();
  await addDialog.getByLabel("Server name").fill("Wsl Dev");
  await addDialog.getByLabel("Profile handle").fill("wsl-dev");
  await addDialog.getByLabel("Host or IP").fill("127.0.0.1");
  await addDialog.getByLabel("SSH user").fill("ubuntu");
  await addDialog.getByLabel("Port").fill("2222");
  await addDialog.getByRole("button", { name: "Add server" }).click();
  await expect(addDialog).toBeHidden();

  // 2. Terminal view surfaces actionable one-click Enable + Access & checks shortcut when disabled.
  await page.getByRole("button", { name: "Terminal", exact: true }).click();
  await expect(page.getByRole("button", { name: "Access & checks" }).last()).toBeVisible();
  const enableBtn = page.getByRole("button", { name: "Enable interactive shell" });
  await expect(enableBtn).toBeVisible();
  const axeLocked = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeLocked.violations).toEqual([]);

  await enableBtn.click();
  await expect(page.getByText("Interactive shell enabled for Wsl Dev.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Open SSH terminal for Wsl Dev" })).toBeVisible();
  expect(mock.calls.some((c) => c.cmd === "set_access" && c.args?.access?.interactiveShell === true)).toBe(true);
});

test("contextual help, process manager, Docker/Podman containers, and multi-language i18n work accessibly", async ({ page }) => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  const mock = mockState();

  await page.route("http://127.0.0.1:47323/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      return route.fulfill({ json: mock.handle(body.cmd, body.args ?? {}) });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });

  await page.goto(`http://127.0.0.1:47323/#token=${token}`);

  // 1. Help modal via Topbar & inline guide on Network & tunnels
  await page.getByRole("button", { name: "Help & SSH guides" }).click();
  const helpDlg = page.getByRole("dialog", { name: "SSHBay Help & Guides" });
  await expect(helpDlg).toBeVisible();
  await helpDlg.getByLabel("Filter help topics").fill("SOCKS5");
  await expect(helpDlg.locator("pre.command-box").getByText(/socks5h:\/\/127\.0\.0\.1:1080/)).toBeVisible();
  await helpDlg.getByRole("button", { name: "Close" }).last().click();
  await expect(helpDlg).toBeHidden();

  await page.getByRole("button", { name: "Network & tunnels" }).click();
  const guideSummary = page.locator("main > div:not([hidden]) details.help-drawer summary").first();
  await guideSummary.click();
  await expect(page.getByText(/GatewayPorts yes/)).toBeVisible();
  const axeNet = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeNet.violations).toEqual([]);

  // 2. Process manager: inspect protected daemon & terminate worker process
  await page.getByRole("button", { name: "Inspect PID 412 dockerd" }).click();
  await expect(page.getByText(/Core system daemon \(dockerd\) is protected/)).toBeVisible();
  await page.getByLabel("Filter processes").fill("worker");
  await page.getByRole("button", { name: "Inspect PID 2841 node worker.js" }).click();
  await expect(page.getByText(/127\.0\.0\.1:9000/)).toBeVisible();
  await page.getByRole("button", { name: "Send SIGTERM" }).click();
  await expect(page.getByText("Sent TERM to PID 2841.")).toBeVisible();

  // 3. Workloads -> Containers & Stacks (Docker & Podman)
  await page.getByRole("button", { name: "Workloads", exact: true }).click();
  await page.getByRole("tab", { name: "Containers & Stacks" }).click();
  await expect(page.getByText("web-api")).toBeVisible();
  await expect(page.getByText("redis-cache")).toBeVisible();
  const axeContainers = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeContainers.violations).toEqual([]);

  await page.getByRole("button", { name: /^Compose stacks/ }).click();
  await expect(page.getByText("2/2 running")).toBeVisible();
  await page.getByRole("button", { name: /^Images/ }).click();
  await expect(page.getByText("142 MB")).toBeVisible();
  await page.getByRole("button", { name: /^Volumes/ }).click();
  await expect(page.getByText("pgdata", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /^Networks/ }).click();
  await expect(page.getByText("prod-net")).toBeVisible();

  await page.getByRole("button", { name: /^Containers \d+/ }).click();
  await page.getByRole("button", { name: "Inspect" }).first().click();
  await expect(page.getByText(/API_TOKEN=\[REDACTED\]/)).toBeVisible();
  await page.getByRole("button", { name: "Logs" }).first().click();
  await expect(page.getByText(/GET \/healthz 200/)).toBeVisible();
  await page.getByRole("button", { name: "Restart" }).first().click();
  await expect(page.getByText("Executed restart on container c1001deadbeef.")).toBeVisible();
  await page.getByRole("button", { name: "Exec shell" }).first().click();
  await expect(page.getByText("Primary VPS / c1001deadbeef (prod-web-01)")).toBeVisible();

  // 4. Settings -> Multi-language UI (de, ar RTL, custom JSON import, back to en)
  await page.getByRole("button", { name: "Settings" }).click();
  const langSelect = page.getByLabel("Interface language");
  await langSelect.selectOption("de");
  await expect(page.getByRole("heading", { name: "Einstellungen" })).toBeVisible();

  await langSelect.selectOption("ar");
  expect(await page.evaluate(() => document.documentElement.getAttribute("dir"))).toBe("rtl");

  await page.locator('input[type="file"]').first().setInputFiles({
    name: "sv.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify({ code: "sv", name: "Swedish", nativeName: "Svenska", dir: "ltr", strings: { "nav.settings": "Installningar" } })),
  });
  await expect(page.getByRole("button", { name: "Installningar" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.getAttribute("dir"))).toBe("ltr");

  await langSelect.selectOption("en");
  const axeSettings = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeSettings.violations).toEqual([]);
});

test("Production safety UX, Workloads tab/health fixes, Helper Wizard dynamic PS command, ssh-agent copy, and OS-05 local probes", async ({ page }) => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  const mock = mockState({ helperInstalled: false, agentAvailable: false });

  await page.route("http://127.0.0.1:47323/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      return route.fulfill({ json: mock.handle(body.cmd, body.args ?? {}) });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });

  await page.goto(`http://127.0.0.1:47323/#token=${token}`);
  await page.getByRole("button", { name: "Open", exact: true }).click();

  // 1. Production Safety UX in Topbar & Sidebar
  await expect(page.locator("header.topbar.env-prod")).toBeVisible();
  await expect(page.locator("header.topbar .pill-warn", { hasText: "Production" })).toBeVisible();
  await expect(page.locator("aside .prod-badge", { hasText: "PROD" })).toBeVisible();

  // 2. Workloads: styled .tab-btn, no raw "unconfigured", search input width + title tooltip
  await page.getByRole("button", { name: "Workloads", exact: true }).click();
  await expect(page.locator(".tabs .tab-btn[role='tab']")).toHaveCount(2);
  await expect(page.locator("#main").getByText("unconfigured")).toHaveCount(0);
  await expect(page.locator("#main").getByText("Allowlisted", { exact: true })).toBeVisible();
  await expect(page.locator("#main").getByText("Read-only", { exact: true })).toBeVisible();
  const searchBox = page.getByLabel("Search workloads");
  await expect(searchBox).toHaveClass(/input-search/);
  await expect(searchBox).toHaveAttribute("title", "Search units or containers...");
  const axeWorkloads = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeWorkloads.violations).toEqual([]);

  // 3. Change review Production warning & primary confirm label
  await page.locator("details.workload-row summary").first().click();
  await page.getByRole("button", { name: "Review restart" }).click();
  await expect(page.locator("main > div:not([hidden]) .card.env-prod")).toBeVisible();
  await expect(page.getByText(/Production server - verify every target/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve & run on Production" })).toBeVisible();
  const axeReview = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeReview.violations).toEqual([]);

  // 4. Terminal Production context
  await page.getByRole("button", { name: "Terminal", exact: true }).click();
  await expect(page.locator("main > div:not([hidden]) .card.env-prod .pill-warn", { hasText: "Production" })).toBeVisible();

  // 5. Access & checks: ssh-agent off copy, Helper Wizard dedupe + dynamic PS command + inline help + OS-05 probes
  await page.getByRole("button", { name: "Access & checks", exact: true }).click();
  await page.getByRole("button", { name: "Test SSH & agent" }).click();
  await expect(page.getByText("ssh-agent: off (key file used)")).toBeVisible();

  await expect(page.getByText("Helper not installed")).toHaveCount(0);
  await page.locator(".service-grid").getByLabel("docker.service").check();
  await expect(page.locator(".command-box").first()).toContainText("-AllowedServices 'docker.service'");

  const accessGuide = page.locator("main > div:not([hidden]) details.help-drawer summary").first();
  await accessGuide.click();
  await expect(page.getByText(/\/usr\/local\/libexec\/sshbay-action/).first()).toBeVisible();
  await expect(page.getByText(/Install-UbuntuProductionActions\.ps1/).first()).toBeVisible();

  await page.getByRole("button", { name: "Run probe" }).click();
  await expect(page.getByText(/200 · 7 ms/)).toBeVisible();
  expect(mock.calls.some((c) => c.cmd === "run_local_probe" && c.args?.url === "http://127.0.0.1:8080/healthz")).toBe(true);

  const axeAccessProd = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeAccessProd.violations).toEqual([]);
});
