import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";

const requireUi = createRequire(new URL("../../src/ui/package.json", import.meta.url));
const { defineConfig } = requireUi("@playwright/test");

// Locally use the installed Chrome; in CI use Playwright's bundled Chromium.
// Override with PLAYWRIGHT_CHANNEL=<channel>, or PLAYWRIGHT_CHANNEL=none for bundled Chromium.
const channelEnv = process.env.PLAYWRIGHT_CHANNEL;
const channel = channelEnv === "none" ? undefined : channelEnv || (process.env.CI ? undefined : "chrome");

export default defineConfig({
  testDir: ".",
  testMatch: "*.spec.mjs",
  outputDir: join(tmpdir(), "sshbay-playwright"),
  reporter: "line",
  workers: 1,
  timeout: 30_000,
  use: {
    channel,
    viewport: { width: 1280, height: 900 },
    trace: "off",
    screenshot: "off",
    video: "off",
  },
});
