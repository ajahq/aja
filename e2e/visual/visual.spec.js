"use strict";
// One test per page, width and colour scheme: take a full-page screenshot and
// compare it with the reference (the previous release, written in "baseline"
// mode), then check the same page with axe, for horizontal scroll and for
// console errors. See scripts/visual-check.sh and docs/ci.md.
const fs = require("node:fs");
const path = require("node:path");
const { test, expect } = require("@playwright/test");

const seed = process.env.AJA_VC_SEED || path.join(__dirname, "out", "seed");
const out = process.env.AJA_VC_OUT || path.join(__dirname, "out");
const baseline = process.env.AJA_VC_MODE === "baseline";
// Two passes. "setup" looks at the first-run page before the owner exists
// (run.sh does it before seeding, so there is no ids.json yet); the other pass
// looks at everything else.
const setupPass = process.env.AJA_VC_PHASE === "setup";
const ids = setupPass ? {} : JSON.parse(fs.readFileSync(path.join(seed, "ids.json"), "utf8"));
const storageState = path.join(seed, "state.json");
const axePath = path.join(__dirname, "..", "vendor", "axe.min.js");

// click opens a tab or presses a button that has an id.
const click = (selector) => async (page) => {
  await page.locator(selector).click();
};
const tab = (name) => click("#tabbtn-" + name);
// maskAll hides things whose text is random (a typed value is not text).
const maskAll = (page, selector) =>
  page.locator(selector).evaluateAll((els) => els.forEach((e) => e.setAttribute("data-vc-mask", "")));
// agentButton presses a button in the action bar of an agent page.
const agentButton = (label) => async (page) => {
  await page.getByRole("button", { name: label, exact: true }).click();
};

// The pages. `ready` is something that shows once the page has drawn its data.
const pages = [
  { name: "inbox-needs", url: "/", ready: "#tab-needs table, #tab-needs ul" },
  { name: "inbox-waiting", url: "/", act: tab("waiting") },
  { name: "inbox-active", url: "/", act: tab("active") },
  { name: "inbox-recent", url: "/", act: tab("recent") },
  { name: "request-pending", url: "/r/" + ids.pending },
  { name: "request-k8s-pending", url: "/r/" + ids.k8s },
  { name: "request-approved", url: "/r/" + ids.approved },
  { name: "request-denied", url: "/r/" + ids.denied },
  { name: "agents", url: "/agents", ready: "#tab-agents tbody tr" },
  {
    name: "agents-inactive",
    url: "/agents",
    act: async (page) => {
      await page.getByRole("radio", { name: "Inactive" }).click();
    },
  },
  { name: "agents-waiting", url: "/agents", act: tab("waiting") },
  { name: "agents-pools", url: "/agents", act: tab("pools") },
  { name: "agent", url: "/agents/assistant" },
  { name: "agent-pool", url: "/agents/" + ids.poolAgent },
  { name: "pool", url: "/agents/pools/fleet" },
  { name: "people", url: "/people" },
  { name: "people-teams", url: "/people", act: tab("teams") },
  { name: "people-text", url: "/people", act: tab("edit") },
  { name: "people-changes", url: "/people", act: tab("changes") },
  { name: "targets", url: "/targets" },
  { name: "targets-text", url: "/targets", act: tab("edit") },
  { name: "targets-changes", url: "/targets", act: tab("changes") },
  { name: "rules", url: "/rules", ready: "#tab-rules tbody tr" },
  { name: "rules-text", url: "/rules", act: tab("edit") },
  { name: "rules-changes", url: "/rules", act: tab("changes") },
  { name: "rules-new", url: "/rules", act: click("#new-rule") },
  { name: "proposal", url: "/access/proposal/" + ids.proposal },
  { name: "history-requests", url: "/history", ready: "#tab-requests tbody tr" },
  { name: "history-audit", url: "/history", act: tab("audit") },
  { name: "settings-passkeys", url: "/settings", ready: "#tab-passkeys tbody tr" },
  { name: "settings-notifications", url: "/settings", act: tab("notifications") },
  { name: "settings-appearance", url: "/settings", act: tab("appearance") },
  // With a staged CA rotation when the build can stage one (see seed.js).
  { name: "site", url: "/site", ready: ids.caStaged ? "#ca-phase" : undefined },
  // Added in 0.5.0. The report is made of the seeded requests.
  { name: "report", url: "/report", ready: "#report-granted" },
  { name: "docs", url: "/docs" },
  // Its class list was removed in 0.3.18: the page the first comparison across
  // that release is expected to flag.
  { name: "docs-changing-the-look", url: "/docs/changing-the-look" },
  { name: "docs-how-it-works", url: "/docs/how-it-works" },
  { name: "docs-get-started", url: "/docs/get-started" },
  { name: "docs-keys", url: "/docs/keys" },
  { name: "docs-report", url: "/docs/report" },
  { name: "signin", url: "/signin", signedOut: true },
  { name: "invite", url: ids.invite, signedOut: true },
  // Open dialogs and forms: opened by clicking, then left to settle.
  {
    name: "agent-suspend-form",
    url: "/agents/assistant",
    act: async (page) => {
      await agentButton("Suspend")(page);
      await page.locator("#agent-suspend-reason").fill("Looks wrong");
    },
  },
  {
    name: "agent-remove-confirm",
    url: "/agents/assistant",
    act: async (page) => {
      await agentButton("Remove")(page);
      await page.locator("#agent-remove-reason").waitFor();
    },
  },
  {
    name: "agent-rename-form",
    url: "/agents/" + ids.poolAgent,
    act: async (page) => {
      await agentButton("Rename")(page);
      await page.locator("#agent-rename-row").waitFor();
      await maskAll(page, "#agent-result input");
    },
  },
  {
    name: "rules-edit-existing",
    url: "/rules",
    ready: "#tab-rules tbody tr",
    act: async (page) => {
      await page.locator("#tab-rules tbody tr").first().getByRole("button", { name: "Edit" }).click();
      await page.locator("#form-title", { hasText: "Edit rule" }).waitFor();
    },
  },
  {
    name: "pool-create-form",
    url: "/agents",
    act: async (page) => {
      await tab("pools")(page);
      await page.getByRole("button", { name: "Create a pool" }).click();
      await page.locator("#pool-f-name").fill("example");
    },
  },
  {
    name: "people-invite-form",
    url: "/people",
    act: async (page) => {
      await page.locator("#invite-name").fill("sam-ops");
    },
  },
];
const setupPage = { name: "setup", url: process.env.AJA_VC_SETUP_URL || "/setup", signedOut: true };
const todo = setupPass ? [setupPage] : pages;

const widths = [
  { w: 1280, h: 800 },
  { w: 375, h: 812 },
];
const schemes = ["light", "dark"];

// What changes between two runs is replaced by a fixed text of the same
// shape, and masked in the screenshot as well. Ids and keys are made of
// random letters, times and counts move on with the clock, and a pool agent
// gets a random suffix.
const dynamic = [
  [/\b(req|pol|chr|enr|inv)_[a-z0-9]{10,}/g, (m) => m.replace(/[a-z0-9]/g, "x")],
  [/\bfleet-[a-z0-9]{6,}\b/g, () => "fleet-xxxxxxxxxx"],
  // The state directory of each server (run/base or run/cand).
  [/\/run\/(base|cand)\b/g, () => "/run/xxxx"],
  [/SHA256:[A-Za-z0-9+/=]{20,}/g, () => "SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxx"],
  [/\b\d+ h \d+ min\b|\b\d+ min\b/g, (m) => m.replace(/\d/g, "0")],
  [/\b[0-9a-f]{12,}\b/g, (m) => "0".repeat(m.length)],
  [/\blocalhost:\d{4,5}\b/g, () => "localhost:0000"],
  [
    /\b(just now|\d+\s*(s|sec|secs|min|mins|m|h|hr|hrs|d|days?|hours?|minutes?|seconds?)\s+(ago|left|remaining)|(in|expires in)\s+\d+\s*(s|m|h|d|min|hours?|minutes?|days?)\b(\s+\d+\s*(s|m|h))?)/gi,
    // "just now" and "5 s ago" become "0 min ago", so a slow run (which lets
    // an age tick over from seconds to minutes) cannot change the width.
    (m) =>
      /^just now$|^\d+\s*(s|secs?|seconds?)\s+ago$/i.test(m) ? "0 min ago" : m.replace(/\d/g, "0"),
  ],
  [
    /\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? \d{1,2}(,? \d{4})?(,? (at )?\d{1,2}:\d{2}(:\d{2})?( ?[APap][Mm])?)?( [A-Z]{2,4})?/g,
    (m) => m.replace(/\d/g, "0"),
  ],
  [/\b\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?(\.\d+)?Z?)?/g, (m) => m.replace(/\d/g, "0")],
  [/\b\d{1,2}:\d{2}(:\d{2})?\b/g, (m) => m.replace(/\d/g, "0")],
].filter(([, f]) => f);
// Elements whose whole text is random or time-bound: the incarnation tag of an
// agent and the check code of a request.
const fixedElements = [".inst-tag", "#digest", "#ca-staged-at", "#ca-switch-after"];
// Elements that are masked as they are. A date input holds today (the report
// opens on the last 7 days). A native select draws its text a
// little differently from run to run (about 100 pixels), whatever it says.
const maskedElements = ["#invite-ttl", "input[type=date]"];
const dynamicSource = dynamic.map(([re, f]) => [re.source, re.flags, f.toString()]);

// installNormalizer wraps every dynamic piece of text in <span data-vc-mask>
// and gives it its fixed text. It runs again after every change of the page,
// because the page redraws its lists.
function installNormalizer({ rules, fixed, masked, scheme }) {
  try {
    localStorage.setItem("aja-theme", scheme);
  } catch {
    // Storage blocked: the page keeps its default theme.
  }
  const compiled = rules.map(([source, flags, fn]) => [
    new RegExp(source, flags),
    eval("(" + fn + ")"),
  ]);
  let busy = false;
  const skip = new Set(["SCRIPT", "STYLE", "TEXTAREA", "NOSCRIPT"]);
  function run() {
    if (busy || !document.body) return;
    busy = true;
    try {
      for (const el of document.querySelectorAll(fixed.join(","))) {
        if (el.textContent !== "xxxx") el.textContent = "xxxx";
        el.setAttribute("data-vc-mask", "");
      }
      for (const el of document.querySelectorAll(masked.join(","))) el.setAttribute("data-vc-mask", "");
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      const nodes = [];
      for (let n = walker.nextNode(); n; n = walker.nextNode()) {
        const p = n.parentElement;
        if (!p || skip.has(p.tagName) || p.hasAttribute("data-vc-mask")) continue;
        nodes.push(n);
      }
      for (const node of nodes) {
        const text = node.nodeValue;
        const hits = [];
        for (const [re, fn2] of compiled) {
          re.lastIndex = 0;
          for (let m = re.exec(text); m; m = re.exec(text)) {
            if (m[0] === "") {
              re.lastIndex++;
              continue;
            }
            hits.push({ start: m.index, end: m.index + m[0].length, text: fn2(m[0]) });
          }
        }
        if (!hits.length) continue;
        hits.sort((a, b) => a.start - b.start || b.end - a.end);
        const frag = document.createDocumentFragment();
        let at = 0;
        for (const h of hits) {
          if (h.start < at) continue;
          if (h.start > at) frag.appendChild(document.createTextNode(text.slice(at, h.start)));
          const span = document.createElement("span");
          span.setAttribute("data-vc-mask", "");
          span.textContent = h.text;
          frag.appendChild(span);
          at = h.end;
        }
        if (at < text.length) frag.appendChild(document.createTextNode(text.slice(at)));
        node.replaceWith(frag);
      }
    } finally {
      busy = false;
    }
  }
  let timer = null;
  const schedule = () => {
    if (busy || timer) return;
    timer = setTimeout(() => {
      timer = null;
      run();
    }, 20);
  };
  document.addEventListener("DOMContentLoaded", () => {
    new MutationObserver(schedule).observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
    });
    run();
  });
}

for (const p of todo) {
  for (const { w, h } of widths) {
    for (const scheme of schemes) {
      const id = `${p.name}-${w}-${scheme}`;
      test(id, async ({ browser }) => {
        const context = await browser.newContext({
          storageState: p.signedOut ? undefined : storageState,
          viewport: { width: w, height: h },
          colorScheme: scheme,
          reducedMotion: "reduce",
          timezoneId: "UTC",
          locale: "en-GB",
          serviceWorkers: "block",
        });
        const page = await context.newPage();
        const problems = [];
        page.on("console", (m) => {
          if (m.type() === "error") problems.push("console: " + m.text());
        });
        page.on("pageerror", (e) => problems.push("pageerror: " + e.message));
        await page.addInitScript(installNormalizer, {
          rules: dynamicSource,
          fixed: fixedElements,
          masked: maskedElements,
          scheme,
        });

        const response = await page.goto(p.url);
        if (!response || !response.ok())
          problems.push("http: " + (response ? response.status() : "no answer"));
        await page.waitForLoadState("networkidle");
        if (p.ready) await page.locator(p.ready).first().waitFor();
        if (p.act) {
          await p.act(page);
          // The pointer stays where the click was; park it away so a button
          // that opens under it is looked at at rest, not hovered.
          await page.mouse.move(0, 0);
          // A form that opens may scroll itself into view, smoothly. Settle
          // at the top so the sticky sidebar is in the same place every time.
          await page.evaluate(
            () =>
              new Promise((resolve) => {
                let last = -1;
                let still = 0;
                const tick = () => {
                  window.scrollTo({ top: 0, behavior: "instant" });
                  still = window.scrollY === last ? still + 1 : 0;
                  last = window.scrollY;
                  if (still >= 5) resolve();
                  else setTimeout(tick, 60);
                };
                tick();
              }),
          );
          await page.waitForLoadState("networkidle");
        }
        await page.evaluate(() => document.fonts.ready);
        // Let the page redraw and the normalizer run once more.
        await page.waitForTimeout(150);

        await expect.soft(page).toHaveScreenshot(id + ".png", {
          fullPage: true,
          mask: [page.locator("[data-vc-mask]")],
          maskColor: "#ff00ff",
        });

        const result = {
          id,
          page: p.name,
          width: w,
          scheme,
          axe: [],
          scroll: null,
          console: problems,
        };
        if (!baseline) {
          await page.route("**/vc-axe.js", (route) =>
            route.fulfill({ path: axePath, contentType: "application/javascript" }),
          );
          await page.addScriptTag({ url: "/vc-axe.js" });
          result.axe = await page.evaluate(async () => {
            const r = await window.axe.run(document, { resultTypes: ["violations"] });
            return r.violations
              .filter((v) => v.impact === "serious" || v.impact === "critical")
              .map(
                (v) =>
                  v.impact +
                  " " +
                  v.id +
                  ": " +
                  v.help +
                  " [" +
                  v.nodes.map((n) => n.target.join(" ")).join(" | ") +
                  "]",
              );
          });
          const over = await page.evaluate(() => ({
            scroll: document.documentElement.scrollWidth,
            client: document.documentElement.clientWidth,
          }));
          if (over.scroll > over.client) result.scroll = over;
          fs.mkdirSync(path.join(out, "results"), { recursive: true });
          fs.writeFileSync(path.join(out, "results", id + ".json"), JSON.stringify(result));
        }
        await context.close();
      });
    }
  }
}
