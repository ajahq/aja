"use strict";
// Browser tests for the aja server. The server is started by e2e/start.sh.
//
//   AJA_E2E_URL       base URL of the server (default http://localhost:8899)
//   AJA_E2E_CHROMIUM  path of a Chromium binary to use instead of the one
//                     Playwright downloaded
const path = require("node:path");
const { defineConfig } = require("@playwright/test");

const executablePath = process.env.AJA_E2E_CHROMIUM || undefined;

module.exports = defineConfig({
  testDir: __dirname,
  testMatch: "**/*.spec.js",
  // e2e/visual is the visual check (scripts/visual-check.sh), with its own config.
  testIgnore: "**/visual/**",
  outputDir: path.join(__dirname, "test-results"),
  // The specs share one server and one person; they run one at a time, and
  // the setup spec comes first because it creates the first passkey.
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  expect: { timeout: 15_000 },
  reporter: [["list"]],
  use: {
    baseURL: process.env.AJA_E2E_URL || "http://localhost:8899",
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
    launchOptions: { executablePath },
  },
  projects: [
    { name: "setup", testMatch: "setup.spec.js" },
    {
      name: "chromium",
      testIgnore: ["setup.spec.js", "**/visual/**"],
      dependencies: ["setup"],
      use: { browserName: "chromium" },
    },
  ],
});
