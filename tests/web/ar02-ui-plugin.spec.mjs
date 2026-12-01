import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const requireWeb = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { expect, test } = requireWeb("@playwright/test");
const { default: AxeBuilder } = requireWeb("@axe-core/playwright");

const token = "b".repeat(64);
const serverId = "20000000-0000-4000-8000-000000000001";

test("AR-02 UI plugin registry mounts custom nav, view, palette command, settings card, and passes axe", async ({ page }) => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const distDir = path.resolve(fileURLToPath(new URL("../../src/ui/dist", import.meta.url)));

  await page.addInitScript(() => {
    window.__SSHBAY_UI_EXTENSIONS__ = [
      {
        id: "demo-plugin",
        name: "Demo Extension",
        navItems: [
          {
            id: "ext:demo-ops",
            section: "global",
            label: "Plugin Workspace",
            icon: "layers",
            badge: () => "2",
          },
        ],
        views: [
          {
            id: "ext:demo-ops",
            title: () => "Plugin Workspace",
            isGlobal: true,
            render: (host) => {
              const section = document.createElement("section");
              section.className = "card";
              const head = document.createElement("h2");
              head.textContent = "Registered Plugin View";
              const desc = document.createElement("p");
              desc.textContent = `Fleet count via host: ${host.router.fleet.length}`;
              const btn = document.createElement("button");
              btn.type = "button";
              btn.className = "btn primary sm";
              btn.textContent = "Back to fleet";
              btn.addEventListener("click", () => host.actions.navigate("fleet"));
              section.append(head, desc, btn);
              const wrap = document.createElement("div");
              wrap.className = "main-inner";
              wrap.appendChild(section);
              return wrap;
            },
          },
        ],
        paletteItems: (host) => [
          {
            id: "ext-open-demo",
            label: "Open Plugin Workspace",
            hint: "AR-02 demo extension",
            run: () => host.actions.navigate("ext:demo-ops"),
          },
        ],
        settingsSections: () => {
          const sec = document.createElement("section");
          sec.className = "settings-group";
          const title = document.createElement("div");
          title.className = "settings-group-title";
          title.textContent = "Extension Settings Slot";
          const row = document.createElement("div");
          row.className = "settings-row";
          const small = document.createElement("small");
          small.textContent = "Injected via AR-02 UiExtensionRegistry.";
          row.appendChild(small);
          sec.append(title, row);
          return [sec];
        },
      },
    ];
  });

  await page.route("http://127.0.0.1:47323/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/invoke") {
      const body = route.request().postDataJSON();
      const cmd = body.cmd;
      if (cmd === "list_fleet") {
        return route.fulfill({
          json: [
            {
              profile: {
                id: serverId,
                displayName: "Edge Node",
                alias: "edge-01",
                generation: 1,
                policyRevision: 1,
                access: { view: true, guidedActions: false, interactiveShell: false },
                target: null,
              },
              connection: { state: "disconnected", revision: null, hostKey: null, account: null, endpoint: null, diagnostic: null, diagnosticDetail: null },
              metrics: null, workloads: null, updates: null, cpuHistory: [], memoryHistory: [], diskHistory: [], errors: {},
            },
          ],
        });
      }
      if (cmd === "list_terminals" || cmd === "list_snippets" || cmd === "list_tunnels" || cmd === "list_detached_panes" || cmd === "list_rdp_profiles" || cmd === "list_rdp_sessions" || cmd === "discover_ssh_hosts" || cmd === "get_extensions") {
        return route.fulfill({ json: [] });
      }
      if (cmd === "list_server_tags") return route.fulfill({ json: {} });
      if (cmd === "get_alert_thresholds") return route.fulfill({ json: { cpuPercent: 90, memoryPercent: 90, diskPercent: 85 } });
      if (cmd === "get_web_access") return route.fulfill({ json: { enabled: false, running: false, configuredPort: 47323, activePort: null, bindAddress: "127.0.0.1", url: null, token: null, connectedClients: 0, lastError: null } });
      if (cmd === "get_retention") return route.fulfill({ json: { rawMetricHours: 24, minuteAggregateDays: 7, operationDays: 90, cleanupIntervalMinutes: 5, state: "ready", lastCleanupAt: null, rawSamples: 0, minuteBuckets: 0, walReclaimed: true, permanentReplayMarkers: true } });
      if (cmd === "get_edition_info") return route.fulfill({ json: { edition: "open-source", editionName: "SSHBay Open Source", license: "Apache-2.0", version: "0.1.0", proUrl: "https://sshbay.com/pro", isPlaceholderUrl: false } });
      if (cmd === "get_ui_prefs") return route.fulfill({ json: { timezone: "local", locale: "en" } });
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
  const navBtn = page.locator("aside").getByRole("button", { name: /Plugin Workspace/ });
  await expect(navBtn).toBeVisible();
  await navBtn.click();

  await expect(page.getByRole("heading", { name: "Plugin Workspace", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Registered Plugin View" })).toBeVisible();
  await expect(page.getByText("Fleet count via host: 1")).toBeVisible();
  const axePlugin = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
  expect(axePlugin.violations).toEqual([]);

  // Settings slot renders plugin contribution
  await page.getByRole("button", { name: /^Settings/ }).click();
  await expect(page.getByText("Extension Settings Slot")).toBeVisible();
  await expect(page.getByText("Injected via AR-02 UiExtensionRegistry.")).toBeVisible();

  // Command palette includes plugin item and navigates to ext:demo-ops
  await page.getByRole("button", { name: /Ctrl\+K/ }).click();
  const palette = page.getByRole("dialog", { name: "Command palette" });
  await palette.getByRole("combobox", { name: "Command palette search" }).fill("Open Plugin");
  await palette.getByRole("option", { name: /Open Plugin Workspace/ }).click();
  await expect(page.getByRole("heading", { name: "Registered Plugin View" })).toBeVisible();
});
