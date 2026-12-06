import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const origin = "http://127.0.0.1:47341";
const distDir = fileURLToPath(new URL("../../src/ui/dist", import.meta.url));
const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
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
    const found = res.violations.map((v) => `${label} [${theme}] ${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`);
    expect(found).toEqual([]);
  }
  await setTheme(page, "dark");
}

function makeServer(overrides = {}) {
  return {
    id: overrides.id ?? "srv-b1-01",
    displayName: overrides.displayName ?? "OVH Edge",
    alias: overrides.alias ?? "ovh-edge",
    generation: overrides.generation ?? 1,
    policyRevision: 1,
    access: { view: true, guidedActions: false, interactiveShell: true, ...(overrides.access ?? {}) },
    target: overrides.target ?? null,
    direct: overrides.direct ?? { host: "203.0.113.42", user: "ops", port: 2222, identityFile: null, proxyJump: null },
    notes: null,
    sshOptions: { closeOnExit: "always", keepaliveInterval: 15 },
  };
}

function makeSnapshot(profile, connectionOverrides = {}) {
  return {
    profile,
    connection: {
      state: "disconnected",
      revision: null,
      hostKey: null,
      account: null,
      endpoint: null,
      diagnostic: null,
      diagnosticDetail: null,
      ...connectionOverrides,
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

function baseInvoke(state, calls) {
  return async (cmd, args) => {
    calls.push({ cmd, args });
    switch (cmd) {
      case "list_fleet": return state.fleet;
      case "get_server_detail": {
        const snap = state.fleet.find((s) => s.profile.id === args.serverId) ?? state.fleet[0];
        return { snapshot: snap, capabilities: null, operations: [] };
      }
      case "discover_ssh_hosts": return [];
      case "list_ssh_aliases": return [];
      case "list_snippets": return [];
      case "list_terminals": return state.terminals ?? [];
      case "list_tunnels": return [];
      case "list_tunnel_presets": return [];
      case "list_server_tags": return {};
      case "get_alert_thresholds": return { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 };
      case "get_web_access": return { enabled: false, running: false, configuredPort: 47291, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null };
      case "get_retention": return { rawMetricHours: 48, minuteAggregateDays: 7, operationDays: 30, cleanupIntervalMinutes: 5, state: "ok", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true };
      case "get_edition_info": return { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.4", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false };
      case "get_extensions": return [];
      case "get_ui_prefs": return { timezone: "local", locale: "en", theme: "dark", themeExplicit: true, terminalFontSize: 14, preferProgramFilesOpenSsh: false, commanderHotlist: [], customLocales: {} };
      case "get_update_settings": return { autoCheckUpdates: false, currentVersion: "0.1.4", lastCheckedAt: null, endpoint: "" };
      case "list_identity_profiles": return [];
      case "list_rdp_profiles": return [];
      case "list_rdp_sessions": return [];
      case "list_assets": return [];
      case "list_asset_suggestions": return [];
      case "list_schema_backups": return [];
      case "list_detached_panes": return [];
      case "list_log_streams": return [];
      case "get_ssh_client_kex_info": return { clientPath: "ssh.exe", clientVersion: "OpenSSH_9.8", supportedKex: [], pqAlgorithms: [], supportsPqHybrid: true };
      case "get_server_auth_modes": return state.authModes ?? {};
      case "get_server_transfer_protocols": return state.transferProtocols ?? {};
      case "set_server_auth_mode":
        state.authModes[args.serverId] = args.authMode;
        return { serverId: args.serverId, authMode: args.authMode };
      case "set_server_transfer_protocol":
        state.transferProtocols[args.serverId] = args.protocol;
        return { serverId: args.serverId, protocol: args.protocol };
      case "get_metric_history": return { range: "1h", bucketMinutes: 1, points: [], cpu: { latest: null, avg: null, peak: null }, memory: { latest: null, avg: null, peak: null }, disk: { latest: null, avg: null, peak: null } };
      case "get_checks": return { revision: 1, endpoints: [], recovery: [] };
      case "scan_local_ssh_keys": return state.localKeys ?? [];
      case "terminal_resize": return null;
      case "terminal_write": return null;
      case "close_terminal": return null;
      case "disconnect_server": {
        const idx = state.fleet.findIndex((s) => s.profile.id === args.serverId);
        if (idx >= 0) state.fleet[idx] = makeSnapshot(state.fleet[idx].profile, { state: "disconnected" });
        return null;
      }
      default:
        return state.custom?.(cmd, args) ?? null;
    }
  };
}

test("Quick Connect starts with neutral SSH user, persists authMode & FT-3A protocol, and separates prose vs command remediation", async ({ page }) => {
  await installDesktopShim(page);
  const calls = [];
  let diagCall = 0;
  const state = {
    fleet: [],
    authModes: {},
    transferProtocols: {},
    custom: (cmd, args) => {
      if (cmd === "test_ssh_connection") {
        diagCall += 1;
        if (diagCall === 1) {
          return {
            reachable: false,
            latencyMs: 35,
            resolvedAccount: args.direct?.user ?? "ops",
            resolvedEndpoint: "203.0.113.42:2222",
            knownHostsStatus: "pinned",
            agentAvailable: false,
            agentKeyCount: 0,
            distroId: null,
            distroPretty: null,
            ubuntuSupported: false,
            detail: "Password or keyboard-interactive login is required.",
            remediation: "Open the SSH terminal to sign in with your password.",
            remediationCommand: null,
            errorCode: "interactiveAuthRequired",
            kex: { status: "unknown", algorithm: null, cause: "unknown", clientVersion: "OpenSSH_9.8", serverSshVersion: null, clientSupportsPq: true, clientPqAlgorithms: [] },
          };
        }
        return {
          reachable: false,
          latencyMs: 22,
          resolvedAccount: args.direct?.user ?? "ops",
          resolvedEndpoint: "203.0.113.42:2222",
          knownHostsStatus: "missing",
          agentAvailable: false,
          agentKeyCount: 0,
          distroId: null,
          distroPretty: null,
          ubuntuSupported: false,
          detail: "Host key is not pinned yet.",
          remediation: "Verify the fingerprint via Verify & pin host key or once via OpenSSH.",
          remediationCommand: "ssh -p 2222 ops@203.0.113.42",
          errorCode: "hostKeyMissing",
          kex: { status: "unknown", algorithm: null, cause: "unknown", clientVersion: "OpenSSH_9.8", serverSshVersion: null, clientSupportsPq: true, clientPqAlgorithms: [] },
        };
      }
      if (cmd === "add_server") {
        const saved = makeServer({ id: "srv-new-1", displayName: args.displayName, alias: args.alias, direct: args.direct });
        state.fleet.push(makeSnapshot(saved));
        return saved;
      }
      return null;
    },
  };
  await mountMockApp(page, baseInvoke(state, calls));
  await page.goto(origin);

  await page.getByRole("button", { name: "Add server" }).first().click();
  const dlg = page.getByRole("dialog", { name: "Add server" });
  await expect(dlg).toBeVisible();

  // Neutral SSH user input (no hardcoded "ubuntu").
  const userIn = dlg.getByLabel("SSH user");
  await expect(userIn).toHaveValue("");

  await dlg.getByLabel("Server name").fill("OVH Edge");
  await dlg.getByLabel("Profile handle").fill("ovh-edge");
  await dlg.getByLabel("Host or IP").fill("203.0.113.42");
  await userIn.fill("ops");
  await dlg.getByLabel("Port").fill("2222");
  await dlg.getByLabel("Authentication mode").selectOption("password");
  await dlg.getByLabel("File transfer protocol").selectOption("legacyScp");

  // 1st test: prose remediation only -> NO <pre class="command-box">, NO "Copy command" button.
  await dlg.getByRole("button", { name: "Test SSH & agent" }).click();
  await expect(dlg.getByText("Open the SSH terminal to sign in with your password.")).toBeVisible();
  await expect(dlg.locator("pre.command-box")).toHaveCount(0);
  await expect(dlg.getByRole("button", { name: "Copy command" })).toHaveCount(0);
  expect(calls.some((c) => c.cmd === "test_ssh_connection" && c.args?.authMode === "password")).toBe(true);

  // 2nd test: remediationCommand present -> renders <pre class="command-box"> + "Copy command" + "Verify & pin host key".
  await dlg.getByRole("button", { name: "Test SSH & agent" }).click();
  await expect(dlg.locator("pre.command-box")).toHaveText("ssh -p 2222 ops@203.0.113.42");
  await expect(dlg.getByRole("button", { name: "Copy command" })).toBeVisible();
  await expect(dlg.getByRole("button", { name: "Verify & pin host key" })).toBeVisible();

  await expectAccessible(page, "quick-connect-diag");

  await dlg.getByRole("button", { name: "Add server" }).click();
  await expect(dlg).toBeHidden();
  expect(calls.some((c) => c.cmd === "set_server_auth_mode" && c.args?.authMode === "password")).toBe(true);
  expect(calls.some((c) => c.cmd === "set_server_transfer_protocol" && c.args?.protocol === "legacyScp")).toBe(true);
});

test("Host Identity Verification, Mismatch Rotation, and @revoked fail-closed modals work accessibly", async ({ page }) => {
  await installDesktopShim(page);
  const calls = [];
  const srv = makeServer();
  let connectPhase = "missing"; // "missing" -> "connected" -> "mismatch" -> "revoked"
  const state = {
    fleet: [makeSnapshot(srv)],
    authModes: {},
    transferProtocols: {},
    custom: (cmd, args) => {
      if (cmd === "connect_server") {
        if (connectPhase === "missing") return rpcError(403, "hostKeyMissing", "Host key is not pinned yet.");
        if (connectPhase === "mismatch") return rpcError(409, "hostKeyMismatch", "Host key changed.");
        state.fleet[0] = makeSnapshot(srv, { state: "connected", hostKey: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" });
        return state.fleet[0];
      }
      if (cmd === "probe_ssh_host_key") {
        if (connectPhase === "missing") {
          return {
            status: "unknown",
            endpoint: "203.0.113.42:2222",
            hostKeyAlias: null,
            lookupHost: "203.0.113.42",
            lookupPort: 2222,
            keyType: "ssh-ed25519",
            fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            knownHostLine: "[203.0.113.42]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA",
            existingFingerprints: [],
            verificationMethod: null,
          };
        }
        if (connectPhase === "mismatch") {
          return {
            status: "mismatch",
            endpoint: "203.0.113.42:2222",
            hostKeyAlias: null,
            lookupHost: "203.0.113.42",
            lookupPort: 2222,
            keyType: "ssh-ed25519",
            fingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            knownHostLine: "[203.0.113.42]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5BBBB",
            existingFingerprints: ["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
            verificationMethod: "independent",
          };
        }
        return {
          status: "revoked",
          endpoint: "203.0.113.42:2222",
          hostKeyAlias: null,
          lookupHost: "203.0.113.42",
          lookupPort: 2222,
          keyType: "ssh-ed25519",
          fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
          knownHostLine: "[203.0.113.42]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5CCCC",
          existingFingerprints: [],
          verificationMethod: null,
        };
      }
      if (cmd === "pin_ssh_host_key") {
        connectPhase = "connected";
        return { pinned: true, fingerprint: args.expectedFingerprint, verificationMethod: args.verificationMethod, exportedToOpenssh: Boolean(args.alsoExportToOpenssh), lookupKey: "[203.0.113.42]:2222" };
      }
      if (cmd === "rotate_ssh_host_key") {
        srv.generation += 1;
        connectPhase = "connected";
        return { rotated: true, serverId: srv.id, newGeneration: srv.generation, fingerprint: args.expectedFingerprint, verificationMethod: args.verificationMethod, updatedOpensshKnownHosts: Boolean(args.updateOpensshKnownHosts) };
      }
      return null;
    },
  };
  await mountMockApp(page, baseInvoke(state, calls));
  await page.goto(origin);

  // 1. First-time verification modal via Connect -> hostKeyMissing -> submit disabled until radio chosen -> TOFU + export -> Pin -> reconnects.
  await page.getByRole("button", { name: "Connect" }).first().click();
  const verifyDlg = page.getByRole("dialog", { name: "Verify SSH host identity" });
  await expect(verifyDlg).toBeVisible();
  await expect(verifyDlg.getByText("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")).toBeVisible();
  await expect(verifyDlg.getByRole("button", { name: "Pin host key" })).toBeDisabled();
  await verifyDlg.getByLabel(/Trust on first use/).check();
  await expect(verifyDlg.getByRole("button", { name: "Pin host key" })).toBeEnabled();
  await verifyDlg.getByLabel(/Also add this host key to ~\/\.ssh\/known_hosts/).check();
  await expectAccessible(page, "host-key-verify-modal");
  await verifyDlg.getByRole("button", { name: "Pin host key" }).click();
  await expect(verifyDlg).toBeHidden();
  expect(calls.some((c) => c.cmd === "pin_ssh_host_key" && c.args?.verificationMethod === "tofu" && c.args?.alsoExportToOpenssh === true)).toBe(true);
  await expect(page.getByText("Connected to OVH Edge (ovh-edge).")).toBeVisible();

  // 2. Host key mismatch rotation modal (requires explicit verification radio selection).
  await page.getByRole("button", { name: "Disconnect" }).first().click();
  await expect(page.getByRole("button", { name: "Connect" }).first()).toBeVisible();
  connectPhase = "mismatch";
  await page.getByRole("button", { name: "Connect" }).first().click();
  const rotDlg = page.getByRole("dialog", { name: "Rotate changed SSH host key" });
  await expect(rotDlg).toBeVisible();
  await expect(rotDlg.getByText("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")).toBeVisible();
  await expect(rotDlg.getByRole("button", { name: "Rotate pinned host key" })).toBeDisabled();
  await rotDlg.getByLabel(/Verified independently/).check();
  await expect(rotDlg.getByRole("button", { name: "Rotate pinned host key" })).toBeEnabled();
  await expectAccessible(page, "host-key-rotate-modal");
  await rotDlg.getByRole("button", { name: "Rotate pinned host key" }).click();
  await expect(rotDlg).toBeHidden();
  expect(calls.some((c) => c.cmd === "rotate_ssh_host_key" && c.args?.verificationMethod === "independent")).toBe(true);
  await expect(page.getByRole("button", { name: "Disconnect" }).first()).toBeVisible();

  // 3. @revoked fail-closed state (no Pin / Rotate submit button rendered).
  await page.getByRole("button", { name: "Disconnect" }).first().click();
  await expect(page.getByRole("button", { name: "Connect" }).first()).toBeVisible();
  connectPhase = "missing";
  state.custom = ((prev) => (cmd, args) => {
    if (cmd === "probe_ssh_host_key") {
      return {
        status: "revoked", endpoint: "203.0.113.42:2222", hostKeyAlias: null, lookupHost: "203.0.113.42", lookupPort: 2222,
        keyType: "ssh-ed25519", fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
        knownHostLine: "[203.0.113.42]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5CCCC", existingFingerprints: [], verificationMethod: null,
      };
    }
    return prev(cmd, args);
  })(state.custom);
  await page.getByRole("button", { name: "Connect" }).first().click();
  const revDlg = page.getByRole("dialog", { name: "SSH host key is revoked" });
  await expect(revDlg).toBeVisible();
  await expect(revDlg.getByRole("button", { name: "Pin host key" })).toHaveCount(0);
  await expect(revDlg.getByRole("button", { name: "Rotate pinned host key" })).toHaveCount(0);
  await expectAccessible(page, "host-key-revoked-modal");
  await revDlg.getByRole("button", { name: "Close" }).last().click();
});

test("Password-mode disconnected terminal launches directly, blocks Split-Broadcast, and Authorize SSH Key (FT-2A) verifies", async ({ page }) => {
  await installDesktopShim(page);
  const calls = [];
  const srv = makeServer({ id: "srv-pw-1", displayName: "Password Host", alias: "pw-host" });
  let termCount = 0;
  const state = {
    fleet: [makeSnapshot(srv)],
    authModes: { "srv-pw-1": "password" },
    transferProtocols: {},
    localKeys: [{ fileName: "id_ed25519", path: "C:\\Users\\ops\\.ssh\\id_ed25519", keyType: "ssh-ed25519", fingerprint: "SHA256:1111111111111111111111111111111111111111111", loadedInAgent: false }],
    custom: (cmd, args) => {
      if (cmd === "open_terminal") {
        termCount += 1;
        return {
          sessionId: `sess-${termCount}`,
          serverId: srv.id,
          displayName: srv.displayName,
          alias: srv.alias,
          account: "ops",
          endpoint: "203.0.113.42:2222",
          closeOnExit: "always",
          interactiveAuth: termCount === 1,
        };
      }
      if (cmd === "generate_local_ssh_key") {
        return {
          path: `C:\\Users\\ops\\.ssh\\${args.keyName}`,
          pubPath: `C:\\Users\\ops\\.ssh\\${args.keyName}.pub`,
          keyType: "ssh-ed25519",
          publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA sshbay",
          fingerprint: "SHA256:2222222222222222222222222222222222222222222",
        };
      }
      if (cmd === "prepare_ssh_key_authorization") {
        return {
          keyPath: args.keyPath,
          pubPath: `${args.keyPath}.pub`,
          keyType: "ssh-ed25519",
          publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA sshbay",
          fingerprint: "SHA256:2222222222222222222222222222222222222222222",
          scriptPreview: "sh -c \"mkdir -p ~/.ssh && chmod 700 ~/.ssh && ... && echo SSHBAY_KEY_AUTHORIZED_OK\"",
        };
      }
      if (cmd === "authorize_ssh_key_in_terminal") {
        return {
          sent: true,
          verified: true,
          fingerprint: "SHA256:2222222222222222222222222222222222222222222",
          detail: "Public key appended and verified.",
        };
      }
      if (cmd === "edit_server") {
        srv.direct = args.direct ?? srv.direct;
        return srv;
      }
      return null;
    },
  };
  await mountMockApp(page, baseInvoke(state, calls));
  await page.goto(origin);

  // Open server -> Terminal while DISCONNECTED.
  await page.locator("main").getByRole("button", { name: "Open", exact: true }).first().click();
  await page.getByRole("button", { name: "Terminal", exact: true }).click();
  const openBtn = page.getByRole("button", { name: "Open SSH terminal for Password Host" });
  await expect(openBtn).toBeEnabled();

  // Open two terminals (first has interactiveAuth=true), enable Split View -> Broadcast MUST be disabled!
  await openBtn.click();
  await openBtn.click();
  await page.getByRole("button", { name: "Split view" }).click();
  const broadcastBtn = page.getByRole("button", { name: /Broadcast/i });
  await expect(broadcastBtn).toBeDisabled();
  await expect(page.getByText(/Broadcast input is disabled while an interactive password/)).toBeVisible();

  // Open FT-2A Authorize SSH Key modal, generate Ed25519 key, preview, and verify.
  await page.getByRole("button", { name: "Authorize SSH key" }).click();
  const authDlg = page.getByRole("dialog", { name: "Authorize SSH public key via active terminal" });
  await expect(authDlg).toBeVisible();
  await authDlg.getByRole("button", { name: "Generate Ed25519 key" }).click();
  await expect(authDlg.getByText(/SSHBAY_KEY_AUTHORIZED_OK/)).toBeVisible();
  await expect(authDlg.getByText(/Generated keys have no passphrase/)).toBeVisible();
  await expectAccessible(page, "authorize-key-modal");
  await authDlg.getByRole("button", { name: "Send public key & verify" }).click();
  await expect(authDlg).toBeHidden();
  expect(calls.some((c) => c.cmd === "authorize_ssh_key_in_terminal")).toBe(true);
  // Backend handles attaching identity_file + authMode without calling edit_server (H-2).
  expect(calls.some((c) => c.cmd === "edit_server")).toBe(false);
});

test("Browser Web Access hides desktop-only Verify/Rotate host key and Authorize SSH key buttons", async ({ page }) => {
  const token = "a".repeat(64);
  const calls = [];
  const srv = makeServer({ id: "srv-web-1", displayName: "Web Test Host", alias: "web-host" });
  const state = {
    fleet: [makeSnapshot(srv)],
    authModes: { "srv-web-1": "password" },
    transferProtocols: {},
    custom: (cmd) => {
      if (cmd === "test_ssh_connection") {
        return {
          reachable: false, latencyMs: 12, resolvedAccount: "ops", resolvedEndpoint: "203.0.113.42:2222",
          knownHostsStatus: "missing", agentAvailable: false, agentKeyCount: 0, distroId: null, distroPretty: null,
          ubuntuSupported: false, detail: "Host key is not pinned yet.", remediation: "Verify out of band.",
          remediationCommand: "ssh -p 2222 ops@203.0.113.42", errorCode: "hostKeyMissing",
          kex: { status: "unknown", algorithm: null, cause: "unknown", clientVersion: "OpenSSH_9.8", serverSshVersion: null, clientSupportsPq: true, clientPqAlgorithms: [] },
        };
      }
      if (cmd === "open_terminal") {
        return {
          sessionId: "web-sess-1", serverId: srv.id, displayName: srv.displayName, alias: srv.alias,
          account: "ops", endpoint: "203.0.113.42:2222", closeOnExit: "always", interactiveAuth: true,
        };
      }
      return null;
    },
  };
  await mountMockApp(page, baseInvoke(state, calls));
  await page.goto(`${origin}/#token=${token}`);

  await page.locator("main").getByRole("button", { name: "Open", exact: true }).first().click();
  await page.getByRole("button", { name: "Access & checks" }).click();
  await page.getByRole("button", { name: "Test SSH & agent" }).click();
  await expect(page.getByText("Host key is not pinned yet.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Verify & pin host key" })).toHaveCount(0);

  await page.getByRole("button", { name: "Terminal", exact: true }).click();
  await page.getByRole("button", { name: "Open SSH terminal for Web Test Host" }).click();
  await expect(page.getByRole("button", { name: "Authorize SSH key" })).toHaveCount(0);
});

test("Minimal Linux server with pythonUnavailable shows non-Python overview state and Terminal CTA", async ({ page }) => {
  await installDesktopShim(page);
  const calls = [];
  const srv = makeServer({ id: "srv-alpine", displayName: "Alpine Router", alias: "alpine-gw" });
  const state = {
    fleet: [
      makeSnapshot(srv, {
        state: "connected",
        hostKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        account: "root",
        endpoint: "203.0.113.99:22",
        diagnostic: "pythonUnavailable",
        diagnosticDetail: "Connected over SSH (minimal Linux without /usr/bin/python3). Terminal, SSH Tunnels, and Bastion forwarding are active; Python telemetry collectors are skipped.",
      }),
    ],
    authModes: {},
    transferProtocols: {},
  };
  await mountMockApp(page, baseInvoke(state, calls));
  await page.goto(origin);

  await page.locator("main").getByRole("button", { name: "Open", exact: true }).first().click();
  await expect(page.getByText("Connected, live metrics unavailable")).toBeVisible();
  await expect(page.getByText(/minimal Linux without \/usr\/bin\/python3/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Open SSH terminal" })).toBeVisible();
  await expectAccessible(page, "minimal-linux-overview");
});
