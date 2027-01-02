import { defineConfig, devices } from "@playwright/test";

// Run with scripts/screenshots.sh, which starts the demo instance (and its upstream) on
// 127.0.0.1:8053 and passes --update-snapshots=changed: only images whose pixels differ beyond
// the threshold are rewritten. The threshold stays at 1% because the demo queries are sent live,
// so times and counts differ on every run; a tighter one would rewrite the busy pages each time.
export default defineConfig({
  testDir: "./screenshots",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  timeout: 300_000,
  snapshotPathTemplate: "../docs/screenshots/{arg}{ext}",
  expect: {
    timeout: 15_000,
    toHaveScreenshot: { maxDiffPixelRatio: 0.01, animations: "disabled", caret: "hide", scale: "css" },
  },
  use: {
    baseURL: "http://127.0.0.1:8053",
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
    locale: "en-US",
    timezoneId: "UTC",
    colorScheme: "dark",
    actionTimeout: 15_000,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  outputDir: "test-results",
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 } }],
});
