"use strict";
// Visual and accessibility check (scripts/visual-check.sh). Not part of the
// normal browser tests: that config only matches e2e/*.spec.js, and this one
// only matches e2e/visual/visual.spec.js.
//
//   AJA_VC_URL       base URL of the server to look at
//   AJA_VC_SEED      directory with the session and ids that seed.js saved
//   AJA_VC_SNAP      directory of the reference screenshots
//   AJA_VC_OUT       directory for results, diffs and the JSON report
//   AJA_VC_PHASE    "setup": only the first-run setup page (before seeding)
//   AJA_VC_MODE      "baseline": write the reference screenshots;
//                    "candidate" (default): compare, and run the other checks
//   AJA_VC_WORKERS   parallel browsers (default 4)
const path = require("node:path");
const { defineConfig } = require("@playwright/test");

const out = process.env.AJA_VC_OUT || path.join(__dirname, "out");
// The setup page is looked at in its own pass (AJA_VC_PHASE=setup, before the
// seeding); its report and files must not be overwritten by the main pass.
const suffix = process.env.AJA_VC_PHASE === "setup" ? "-setup" : "";

module.exports = defineConfig({
  testDir: __dirname,
  testMatch: "visual.spec.js",
  outputDir: path.join(out, "test-results" + suffix),
  snapshotPathTemplate: path.join(
    process.env.AJA_VC_SNAP || path.join(out, "snapshots"),
    "{arg}{ext}",
  ),
  updateSnapshots: process.env.AJA_VC_MODE === "baseline" ? "all" : "none",
  fullyParallel: true,
  workers: Number(process.env.AJA_VC_WORKERS || 4),
  retries: 0,
  timeout: 60_000,
  expect: {
    timeout: 15_000,
    toHaveScreenshot: {
      // Anti-aliasing noise at rounded corners and text edges is below the
      // pixel threshold; a real change moves whole blocks of pixels.
      threshold: 0.2,
      maxDiffPixels: 30,
      animations: "disabled",
      caret: "hide",
    },
  },
  reporter: [["json", { outputFile: path.join(out, "report" + suffix + ".json") }]],
  use: {
    baseURL: process.env.AJA_VC_URL || "http://localhost:8911",
    launchOptions: { executablePath: process.env.AJA_E2E_CHROMIUM || undefined },
  },
});
