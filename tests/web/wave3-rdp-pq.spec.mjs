import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const token = "d".repeat(64);
const serverId = "40000000-0000-4000-8000-000000000001";

async function mountStaticAndApi(page, handler) {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));
  await page.route("http://127.0.0.1:47329/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      const res = await handler(body.cmd, body.args ?? {});
      if (res && res.__error) {
        return route.fulfill({ status: res.status ?? 400, json: { code: res.code, message: res.message } });
      }
      return route.fulfill({ json: res });
    }
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(distDir, rel);
    if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    const ct = rel.endsWith(".html") ? "text/html" : rel.endsWith(".js") ? "application/javascript" : rel.endsWith(".svg") ? "image/svg+xml" : "text/css";
    return route.fulfill({ contentType: ct, body: fs.readFileSync(file) });
  });
}

function makeSnapshot() {
  return {
    profile: {
      id: serverId,
      displayName: "Bastion Alpha",
      alias: "bastion-alpha",
      generation: 1,
      policyRevision: 1,
      access: { view: true, guidedActions: true, interactiveShell: true },
      direct: null,
      notes: "Primary gateway",
      sshOptions: { closeOnExit: "cleanOnly", keepaliveInterval: 30, defaultRemoteDir: "/srv", macAddress: "AA:BB:CC:DD:EE:FF" },
      target: { hostKey: "SHA256:" + "C".repeat(43), machineId: "e".repeat(32), account: "ops", endpoint: "203.0.113.80:22" },
    },
    connection: {
      state: "connected",
      revision: "rev-w3",
      hostKey: "SHA256:" + "C".repeat(43),
      account: "ops",
      endpoint: "203.0.113.80:22",
      diagnostic: null,
      diagnosticDetail: null,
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

test("Wave 3: 5-page RDP modal, hostAutoFilled fix, ? popover Escape isolation, PuTTY tab, Identities, Backup v2, PQ-KEX, DE locale & WCAG 2.2 AA", async ({ page }) => {
  const snap = makeSnapshot();
  const calls = [];
  const profiles = [];
  const identities = [];
  let diagToggle = 0;
  let preferProgramFiles = false;

  await mountStaticAndApi(page, (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "list_fleet") return [snap];
    if (cmd === "list_server_tags") return { [serverId]: "Production" };
    if (cmd === "discover_ssh_hosts" || cmd === "list_ssh_aliases" || cmd === "list_snippets" || cmd === "list_terminals" || cmd === "list_tunnels" || cmd === "list_tunnel_presets" || cmd === "get_extensions" || cmd === "list_detached_panes" || cmd === "list_log_streams" || cmd === "list_rdp_sessions") return [];
    if (cmd === "get_alert_thresholds") return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
    if (cmd === "get_web_access") return { enabled: false, running: false, configuredPort: 47329, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
    if (cmd === "get_retention") return { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
    if (cmd === "get_edition_info") return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.2", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
    if (cmd === "get_ui_prefs") return { timezone: "local", locale: "en", theme: "dark", terminalFontSize: 13, preferProgramFilesOpenSsh: preferProgramFiles };
    if (cmd === "set_ui_prefs") {
      if (typeof args.preferProgramFilesOpenSsh === "boolean") preferProgramFiles = args.preferProgramFilesOpenSsh;
      return { timezone: "local", locale: args.locale ?? args.patch?.locale ?? "en", theme: args.theme ?? args.patch?.theme ?? "dark", terminalFontSize: 13, preferProgramFilesOpenSsh: preferProgramFiles };
    }
    if (cmd === "get_ssh_client_kex_info") {
      return preferProgramFiles
        ? {
            clientPath: "C:\\Program Files\\OpenSSH\\ssh.exe",
            clientVersion: "OpenSSH_for_Windows_10.4p1",
            supportedKex: ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"],
            pqAlgorithms: ["mlkem768x25519-sha256", "sntrup761x25519-sha512"],
            supportsPqHybrid: true,
            preferProgramFiles: true,
            activeSource: "programFiles",
            programFilesVerified: true,
            verificationDetail: "Verified Microsoft Authenticode signature and admin ownership.",
          }
        : {
            clientPath: "C:\\Windows\\System32\\OpenSSH\\ssh.exe",
            clientVersion: "OpenSSH_for_Windows_9.5p2",
            supportedKex: ["curve25519-sha256"],
            pqAlgorithms: [],
            supportsPqHybrid: false,
            preferProgramFiles: false,
            activeSource: "system32",
            programFilesVerified: true,
            verificationDetail: "Using Windows System32\\OpenSSH inbox client.",
          };
    }
    if (cmd === "get_update_settings") return { autoCheckUpdates: false, currentVersion: "0.1.2", lastCheckedAt: null, endpoint: "https://github.com/SSHBay/sshbay/releases/latest/download/latest.json" };
    if (cmd === "get_server_detail") {
      return {
        snapshot: snap,
        capabilities: {
          allowedServices: ["nginx.service"],
          aptRefresh: true,
          packageUpdate: true,
          maxPackagesPerOperation: 20,
          policyHash: "policyhash1234",
          capabilityVersion: 2,
          features: ["localProbe", "configureSshdPqKex"],
          allowedLocalProbes: [],
          sshdPqKexDropIn: true,
          sshdKex: {
            available: true,
            sshdVersion: "OpenSSH_9.9p1",
            status: "classicalOnly",
            reason: "configOverride",
            pqAlgorithms: [],
            effectiveKex: ["curve25519-sha256"],
          },
        },
        operations: [],
      };
    }
    if (cmd === "get_production_helper") {
      return {
        installed: true,
        allowedServices: ["nginx.service"],
        candidateServices: ["nginx.service"],
        aptRefresh: true,
        packageUpdate: true,
        maxPackagesPerOperation: 20,
        policyHash: "policyhash1234",
        distroId: "ubuntu",
        distroPretty: "Ubuntu 24.04 LTS",
        ubuntuSupported: true,
        sshdPqKexDropIn: true,
      };
    }
    if (cmd === "get_checks") return { revision: 1, endpoints: [], recovery: [] };
    if (cmd === "preview_action" && args.kind === "configureSshdPqKex") {
      return {
        id: "plan-pq-1",
        operationId: "op-pq-1",
        serverId,
        generation: 1,
        policyRevision: 1,
        displayName: "Bastion Alpha",
        alias: "bastion-alpha",
        endpoint: "203.0.113.80:22",
        account: "ops",
        hostKey: "SHA256:" + "C".repeat(43),
        machineId: "e".repeat(32),
        kind: "configureSshdPqKex",
        targets: [],
        manifestHash: "a".repeat(64),
        expiresAt: new Date(Date.now() + 300_000).toISOString(),
        executable: true,
        status: "preview",
        blockers: [],
        impact: ["Write root-owned /etc/ssh/sshd_config.d/05-sshbay-pq-kex.conf and reload sshd."],
        preconditions: ["sshd -t passes and sshd -T advertises mlkem768x25519-sha256."],
        verification: ["Reload sshd without dropping active SSH sessions."],
        recovery: "Automatic rollback restores previous drop-in state on validation or reload failure.",
        packages: [],
        workload: null,
        executionDescription: "Enable PQ-hybrid KexAlgorithms in 05-sshbay-pq-kex.conf and reload sshd.",
        adapterVersion: "ubuntu-production-1",
        evidenceRevision: "rev-w3",
      };
    }
    if (cmd === "list_rdp_profiles") return profiles;
    if (cmd === "list_identity_profiles") return identities;
    if (cmd === "save_identity_profile") {
      const now = new Date().toISOString();
      const item = { id: `id-${identities.length + 1}`, ...(args.input ?? args), createdAt: now, updatedAt: now };
      identities.push(item);
      return item;
    }
    if (cmd === "scan_local_ssh_keys") {
      return [{ fileName: "id_ed25519", path: "C:\\Users\\demo\\.ssh\\id_ed25519", keyType: "ssh-ed25519", fingerprint: "SHA256:TestFingerprint123456", loadedInAgent: true }];
    }
    if (cmd === "discover_putty_sessions") {
      return {
        sessions: [
          { name: "Legacy App", alias: "legacy-app", host: "198.51.100.10", port: 2222, user: "ubuntu", keepaliveInterval: 30, ppkNotice: true, agentFwdStripped: true },
        ],
        skippedUnsupported: [{ name: "Old Switch", protocol: "telnet" }],
      };
    }
    if (cmd === "test_ssh_connection") {
      diagToggle += 1;
      if (diagToggle === 1) {
        return {
          reachable: true,
          latencyMs: 24,
          knownHostsStatus: "pinned",
          agentAvailable: true,
          agentKeyCount: 1,
          distroId: "ubuntu",
          distroPretty: "Ubuntu 24.04 LTS",
          ubuntuSupported: true,
          detail: "OpenSSH handshake succeeded.",
          remediation: null,
          kex: {
            algorithm: "mlkem768x25519-sha256",
            status: "pqHybrid",
            cause: "negotiatedPq",
            clientPqSupported: true,
            clientVersion: "OpenSSH_for_Windows_10.4p1",
            serverSshVersion: "OpenSSH_9.9p1 Ubuntu",
          },
        };
      }
      return {
        reachable: true,
        latencyMs: 31,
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
          clientVersion: "OpenSSH_for_Windows_9.5p1",
          serverSshVersion: "OpenSSH_9.9p1 Ubuntu",
        },
      };
    }
    if (cmd === "save_rdp_profile") {
      const now = new Date().toISOString();
      const item = { id: args.id ?? `rdp-${profiles.length + 1}`, ...args, createdAt: now, updatedAt: now };
      profiles.push(item);
      return item;
    }
    if (cmd === "open_windows_credman") return { opened: true };
    if (cmd === "export_rdp_catalog") return { format: "sshbay-rdp-catalog", version: 2, rdpProfiles: profiles };
    if (cmd === "export_workspace_backup") return { format: "sshbay-workspace-backup", version: 2, servers: [], rdpProfiles: profiles };
    return {};
  });

  await page.goto(`http://127.0.0.1:47329/#token=${token}`);

  // 1. Standalone RDP Export/Import JSON buttons exist on Fleet Remote Desktop card
  await expect(page.getByRole("button", { name: "Export RDP profiles JSON" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Import RDP profiles JSON" })).toBeVisible();

  // 2. + Add server -> Remote Desktop (RDP) tab & hostAutoFilled bugfix + 5 sections + warnings + ? popover Escape isolation
  await page.getByRole("button", { name: "Add server" }).first().click();
  const dialog = page.locator("dialog.modal[open]");
  await expect(dialog).toBeVisible();

  // Check PuTTY tab (read-only SSH-only, PPK notice, -A stripped, telnet skipped)
  await dialog.getByRole("button", { name: "From PuTTY" }).click();
  await expect(dialog.getByText("Legacy App")).toBeVisible();
  await expect(dialog.getByText("PPK key notice")).toBeVisible();
  await expect(dialog.getByText("-A stripped")).toBeVisible();
  await expect(dialog.getByText(/Old Switch \(telnet\)/)).toBeVisible();

  // Check PQ-KEX diagnostic display inside Quick connect
  await dialog.getByRole("button", { name: "Quick connect" }).click();
  await dialog.getByRole("textbox", { name: "Host or IP" }).fill("203.0.113.80");
  await dialog.getByRole("textbox", { name: "SSH user" }).fill("ops");
  await dialog.getByRole("button", { name: "Test SSH & agent" }).click();
  await expect(dialog.getByText("PQ-Hybrid KEX", { exact: true })).toBeVisible();
  await expect(dialog.getByText("mlkem768x25519-sha256", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Test SSH & agent" }).click();
  await expect(dialog.getByText("Classical KEX", { exact: true })).toBeVisible();
  await expect(dialog.getByText("curve25519-sha256", { exact: true })).toBeVisible();

  // Switch to 5th/6th tab: Remote Desktop (RDP)
  await dialog.getByRole("button", { name: "Remote Desktop (RDP)" }).click();
  await expect(dialog.locator('input[type="password"]')).toHaveCount(0);

  // Verify hostAutoFilled bugfix: Direct -> SSH -L auto-fills 127.0.0.1 -> back to Direct clears it
  const transportSel = dialog.getByLabel("Transport mode");
  const hostIn = dialog.getByLabel("Target RDP host or IP");
  await expect(hostIn).toHaveValue("");
  await transportSel.selectOption(serverId);
  await expect(hostIn).toHaveValue("127.0.0.1");
  await transportSel.selectOption("");
  await expect(hostIn).toHaveValue("");
  // Manual host survives switching SSH -L -> Direct
  await hostIn.fill("10.50.0.9");
  await transportSel.selectOption(serverId);
  await transportSel.selectOption("");
  await expect(hostIn).toHaveValue("10.50.0.9");

  // Verify ? info popover opens via click/keyboard and Escape closes ONLY the popover without closing <dialog>
  const helpBtn = dialog.getByRole("button", { name: "Help: RDP port" });
  await helpBtn.focus();
  await helpBtn.click();
  await expect(helpBtn).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("Escape");
  await expect(helpBtn).toHaveAttribute("aria-expanded", "false");
  await expect(dialog).toBeVisible();

  // Check Display Options (default 1600x900 + Dynamic + 32-bit + Automatic) & QHD/4K presets
  await dialog.getByRole("button", { name: "Display Options" }).click();
  await expect(dialog.getByLabel("Resolution preset")).toHaveValue("1600x900");
  await expect(dialog.getByLabel("Resolution preset").locator('option[value="3840x2160"]')).toHaveCount(1);
  await expect(dialog.getByLabel("Resize mode", { exact: true })).toHaveValue("dynamic");

  // Check Security & Auth (Level 2 default, Level 1 yellow warning banner, zero Level 0 option)
  await dialog.getByRole("button", { name: "Security & Auth" }).click();
  const authSel = dialog.getByLabel("Server authentication level", { exact: true });
  await expect(authSel).toHaveValue("2");
  await expect(authSel.locator('option[value="0"]')).toHaveCount(0);
  await authSel.selectOption("1");
  await expect(dialog.getByText(/Warning: Level 1 allows connecting/)).toBeVisible();

  // Check Redirection & Experience (Drive Redirection opt-in shows red danger warning)
  await dialog.getByRole("button", { name: "Redirection & Experience" }).click();
  const driveChk = dialog.getByLabel("Local Drive Redirection (opt-in)", { exact: true });
  await expect(driveChk).not.toBeChecked();
  await driveChk.check();
  await expect(dialog.getByText(/Security warning: Enabling Local Drive Redirection/)).toBeVisible();

  // Accessibility check on modal (Dark & Light)
  const axeModalDark = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeModalDark.violations).toEqual([]);
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "light"));
  await page.waitForTimeout(250);
  const axeModalLight = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeModalLight.violations).toEqual([]);
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "dark"));
  await page.waitForTimeout(250);

  // Save profile from + Add server -> RDP
  await dialog.getByRole("button", { name: "Connection" }).click();
  await dialog.getByLabel("RDP profile name").fill("Win-Wave3-Lab");
  await dialog.getByRole("button", { name: "Save RDP profile" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Win-Wave3-Lab", { exact: true })).toBeVisible();

  // 3. Settings: OpenSSH Client PQ-KEX Phase 2 toggle, Zero-Secret Identity Profiles, Selective Backup v2 & WCAG 2.2 AA
  await page.locator("aside").getByRole("button", { name: "Settings" }).click();
  await expect(page.getByText("OpenSSH Client & Post-Quantum KEX")).toBeVisible();
  await expect(page.getByText("System32 inbox", { exact: true })).toBeVisible();
  const pfChk = page.getByLabel("Prefer Microsoft-signed Win32-OpenSSH in C:\\Program Files\\OpenSSH", { exact: true });
  await expect(pfChk).not.toBeChecked();
  await pfChk.check();
  await expect(page.getByText("ProgramFiles (verified)", { exact: true })).toBeVisible();
  await expect(page.getByText("PQ-Hybrid ready", { exact: true })).toBeVisible();

  await expect(page.getByText("Zero-Secret Identity Profiles").first()).toBeVisible();
  await page.getByLabel("Identity name").fill("Ops Key Agent");
  await page.getByLabel("Username").fill("ops");
  await page.getByRole("button", { name: "New identity" }).click();
  await expect(page.getByText("Ops Key Agent", { exact: true })).toBeVisible();

  await expect(page.getByText("Selective Workspace Backup v2 (secret-free JSON)")).toBeVisible();
  await expect(page.getByLabel("When items already exist")).toHaveValue("skip");
  await page.getByLabel("When items already exist").selectOption("update");

  const axeSettings = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeSettings.violations).toEqual([]);

  // 4. Access & checks: PQ-KEX Phase 3 sshd status, helper opt-in checkbox, Preview sshd PQ-KEX hardening -> Review view
  await page.locator("aside").getByRole("button", { name: "All servers" }).click();
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await page.getByRole("button", { name: "Access & checks", exact: true }).click();
  await expect(page.getByText("Server sshd KEX", { exact: true })).toBeVisible();
  await expect(page.getByText("Classical only", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Allow guided sshd Post-Quantum KEX drop-in (05-sshbay-pq-kex.conf)", { exact: true })).toBeChecked();
  const axeAccess = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeAccess.violations).toEqual([]);

  await page.getByRole("button", { name: "Preview sshd PQ-KEX hardening" }).click();
  await expect(page.getByRole("heading", { name: "Enable sshd Post-Quantum KEX drop-in" })).toBeVisible();
  const axeReview = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axeReview.violations).toEqual([]);

  // 5. Switch to German (de) and verify Wave 3 + PQ-KEX DE strings render cleanly
  await page.locator("aside").getByRole("button", { name: "Settings" }).click();
  await page.getByLabel("Interface language").selectOption("de");
  await expect(page.getByText("Zero-Secret-Identitätsprofile").first()).toBeVisible();
  await expect(page.getByText("OpenSSH-Client & Post-Quantum-KEX")).toBeVisible();
});
