"use strict";
// The browser steps of verify.sh. A virtual WebAuthn authenticator acts as the
// person's passkey, the same way as in the e2e suite (e2e/helpers.js).
//
//   node verify-browser.js setup SETUP_LINK
//   node verify-browser.js approve-agent AGENT_NAME
//   node verify-browser.js approve-request REQUEST_LINK [SHOT_PREFIX]
//   node verify-browser.js shot-active SHOT_PREFIX
//   node verify-browser.js suspend-agent AGENT_NAME
//
// Environment: AJA_URL (https://localhost:8443), WORK_DIR (a directory for the
// passkey and the session between steps). Needs @playwright/test (NODE_PATH).
// The certificate of the quick start comes from a local CA that this browser
// does not know, so the browser ignores certificate errors. A real browser
// should trust the CA instead (see docs/quickstart-kubernetes.md).
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("@playwright/test");

const url = process.env.AJA_URL || "https://localhost:8443";
const work = process.env.WORK_DIR || "/work";
const credentialsFile = path.join(work, "credentials.json");
const storageFile = path.join(work, "state.json");
const counterFile = path.join(work, "sign-count");

async function authenticator(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

// aja refuses a signature counter that does not rise, so each restored
// passkey starts 1000 above the last one.
async function restore(cdp, authenticatorId) {
  let next = 0;
  try {
    next = parseInt(fs.readFileSync(counterFile, "utf8"), 10) || 0;
  } catch {
    next = 0;
  }
  next += 1000;
  fs.writeFileSync(counterFile, String(next));
  for (const credential of JSON.parse(fs.readFileSync(credentialsFile, "utf8"))) {
    await cdp.send("WebAuthn.addCredential", {
      authenticatorId,
      credential: { ...credential, signCount: next },
    });
  }
}

async function open(browser, theme, signedIn) {
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1280, height: 800 },
    colorScheme: theme,
    storageState: signedIn ? storageFile : undefined,
  });
  // The theme key is the one that theme.js reads.
  await context.addInitScript((t) => {
    try {
      localStorage.setItem("aja-theme", t);
    } catch {
      /* no storage */
    }
  }, theme);
  const page = await context.newPage();
  const auth = await authenticator(page);
  if (signedIn) await restore(auth.cdp, auth.authenticatorId);
  return { context, page, ...auth };
}

function must(cond, message) {
  if (!cond) throw new Error(message);
}

async function expectVisible(locator, what) {
  await locator
    .first()
    .waitFor({ state: "visible", timeout: 30000 })
    .catch(() => {
      throw new Error("not visible: " + what);
    });
}

async function setup(browser, link) {
  fs.mkdirSync(work, { recursive: true });
  const { context, page, cdp, authenticatorId } = await open(browser, "light", false);
  await page.goto(link);
  await page.getByLabel("Name for this device").fill("quickstart laptop");
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expectVisible(page.getByRole("heading", { name: "Inbox", level: 1 }), "Inbox after setup");
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  fs.writeFileSync(credentialsFile, JSON.stringify(credentials));
  await context.storageState({ path: storageFile });
  await context.close();
  console.log("setup: passkey made, signed in as the first person");
}

async function approveAgent(browser, name) {
  const { context, page } = await open(browser, "light", true);
  await page.goto(url + "/agents#waiting");
  const waiting = page.locator("#tab-waiting").getByRole("listitem").filter({ hasText: name });
  await expectVisible(waiting, "agent " + name + " under Waiting to join");
  await waiting.getByRole("button", { name: "Approve" }).click();
  await waiting.waitFor({ state: "hidden", timeout: 30000 });
  await context.close();
  console.log("approve-agent: " + name + " approved with the passkey");
}

async function shoot(page, file) {
  await page.waitForTimeout(3000);
  await page.screenshot({
    path: file,
    clip: { x: 0, y: 0, width: 1280, height: file.includes("active") ? 640 : 800 },
  });
  console.log("screenshot: " + file);
}

async function approveRequest(browser, link, prefix) {
  if (prefix) {
    // The dark page is only looked at. The person approves on the light page.
    const dark = await open(browser, "dark", true);
    await dark.page.goto(link);
    await expectVisible(
      dark.page.getByRole("button", { name: "Approve" }),
      "Approve button (dark)",
    );
    await shoot(dark.page, prefix + "-dark.png");
    await dark.context.close();
  }
  const { context, page } = await open(browser, "light", true);
  await page.goto(link);
  await expectVisible(page.getByRole("button", { name: "Approve" }), "Approve button");
  // The approval page shows the checked scope: cluster, namespace, resources, verbs.
  const body = await page.locator("body").innerText();
  for (const word of ["quickstart", "demo", "pods"]) {
    must(body.includes(word), "the approval page does not show " + word);
  }
  // The page names where the request came from. It must be the address that the
  // TLS proxy saw (X-Forwarded-For), not the pod of the proxy, whose address is
  // in the pod network 10.244.0.0/16 of the kind cluster.
  const source = (await page.locator("#req-source").innerText()).trim();
  const from = /^From (\S+)/.exec(source);
  must(from !== null, "the approval page shows no source address: " + JSON.stringify(source));
  must(
    !from[1].startsWith("10.244."),
    "the approval page shows the address of the proxy pod, not the client: " + source,
  );
  console.log("approve-request: the source address is " + source);
  if (prefix) await shoot(page, prefix + "-light.png");
  await page.getByRole("button", { name: "Approve" }).click();
  await expectVisible(page.getByText(/^Approved by/), "Approved by ...");
  await context.close();
  console.log("approve-request: approved with the passkey");
}

async function shotActive(browser, prefix) {
  for (const theme of ["light", "dark"]) {
    const { context, page } = await open(browser, theme, true);
    await page.goto(url + "/");
    await page.getByRole("tab", { name: "Active" }).click();
    await expectVisible(
      page.locator("#tab-active").getByRole("heading", { name: "Access in use now" }),
      "Access in use now",
    );
    await expectVisible(
      page.locator("#tab-active").getByText("demo-agent"),
      "the agent in the list",
    );
    await shoot(page, prefix + "-" + theme + ".png");
    await context.close();
  }
}

async function suspendAgent(browser, name) {
  const { context, page } = await open(browser, "light", true);
  await page.goto(url + "/agents/" + name);
  await page.getByRole("button", { name: "Suspend", exact: true }).click();
  await page.getByRole("button", { name: "Yes, suspend" }).click();
  await expectVisible(page.getByText(/^Suspended\. /), "the result of the suspension");
  await context.close();
  console.log("suspend-agent: " + name + " suspended");
}

(async () => {
  const [cmd, arg, arg2] = process.argv.slice(2);
  const browser = await chromium.launch({
    executablePath: process.env.AJA_E2E_CHROMIUM || undefined,
  });
  try {
    if (cmd === "setup") await setup(browser, arg);
    else if (cmd === "approve-agent") await approveAgent(browser, arg);
    else if (cmd === "approve-request") await approveRequest(browser, arg, arg2);
    else if (cmd === "shot-active") await shotActive(browser, arg);
    else if (cmd === "suspend-agent") await suspendAgent(browser, arg);
    else
      throw new Error(
        "usage: verify-browser.js setup|approve-agent|approve-request|shot-active|suspend-agent ARG",
      );
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error("verify-browser: " + err.message);
  process.exit(1);
});
