// Seeds one visual-check instance with a fixed, rich state through the real
// UI and API, the way the browser tests do: the first person signs in with a
// passkey (a virtual authenticator), then there are requests in every state,
// an agent pool with a joined agent, a waiting agent and a pending policy
// proposal. Saves the owner's session and the ids it made.
//
// Usage: node seed.js BASE_URL RUN_DIR AJA_BINARY OUT_DIR
"use strict";
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFile } = require("node:child_process");
const { chromium } = require("@playwright/test");
const { expect } = require("@playwright/test");

const [baseURL, runDir, bin, outDir] = process.argv.slice(2);
if (!outDir) {
  console.error("usage: seed.js BASE_URL RUN_DIR AJA_BINARY OUT_DIR");
  process.exit(2);
}
const tokens = { assistant: "e2e-assistant-token", builder: "vc-builder-token" };

// The keys in requests come from a counter, not from chance, so two runs send
// the same keys.
let keyCount = 0;
function sshKey() {
  const seed = crypto.createHash("sha256").update("aja-vc-request-key-" + ++keyCount).digest();
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const publicKey = crypto.createPublicKey(
    crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" }),
  );
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const part = (d) => {
    const b = Buffer.from(d);
    const l = Buffer.alloc(4);
    l.writeUInt32BE(b.length);
    return Buffer.concat([l, b]);
  };
  return "ssh-ed25519 " + Buffer.concat([part("ssh-ed25519"), part(raw)]).toString("base64");
}

async function agentPost(request, agent, url, data) {
  const res = await request.post(url, {
    headers: { Authorization: "Bearer " + tokens[agent] },
    data,
  });
  const body = await res.json();
  if (res.status() !== 201 && res.status() !== 202) {
    throw new Error(url + " " + res.status() + " " + JSON.stringify(body));
  }
  return body;
}

function sshRequest(request, agent, command, reason) {
  return agentPost(request, agent, "/api/requests", {
    host: "web1",
    login: "deploy",
    public_key: sshKey(),
    ttl_seconds: 3600,
    command,
    reason,
  });
}

// tick waits past a second boundary: lists are sorted by time in whole
// seconds, so two events in one second could swap places between two runs.
const tick = (page) => page.waitForTimeout(1100);

function run(args, home) {
  return new Promise((resolve) => {
    execFile(bin, args, { env: { ...process.env, HOME: home } }, (err, stdout, stderr) =>
      resolve({ code: err ? err.code : 0, stdout, stderr }),
    );
  });
}

(async () => {
  fs.mkdirSync(outDir, { recursive: true });
  const browser = await chromium.launch({
    executablePath: process.env.AJA_E2E_CHROMIUM || undefined,
  });
  const context = await browser.newContext({ baseURL });
  const page = await context.newPage();
  page.on("dialog", (d) => d.accept());
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const ids = {};

  // First-run setup: the person becomes gracie, the owner named in the policy.
  const log = fs.readFileSync(path.join(runDir, "server.log"), "utf8");
  const link = log.match(/^https?:\/\/\S+\/setup\?token=\S+$/m)[0];
  await page.goto(link);
  await page.getByLabel("Name for this device").fill("laptop");
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByRole("heading", { name: "Inbox", level: 1 })).toBeVisible();
  const request = context.request;

  // Requests: one approved, one denied, two pending (SSH and Kubernetes).
  const approved = await sshRequest(
    request,
    "assistant",
    "echo deploy-finished",
    "Restart check after the release",
  );
  await tick(page);
  const denied = await sshRequest(request, "builder", "echo rotate-logs", "Rotate the logs early");
  await tick(page);
  await page.goto("/r/" + approved.id);
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText(/^Approved by gracie/).first()).toBeVisible();
  await tick(page);
  await page.goto("/r/" + denied.id);
  await page.getByRole("button", { name: "Deny" }).click();
  await expect(page.getByText(/^Denied by gracie/)).toBeVisible();
  await tick(page);
  const pending = await sshRequest(
    request,
    "assistant",
    "echo check-disk-space",
    "Check disk space on the web host",
  );
  await tick(page);
  const k8s = await agentPost(request, "assistant", "/api/k8s/requests", {
    cluster: "lab",
    namespace: "aja-lab",
    rules: [{ resource: "pods", verbs: ["get", "list"] }],
    ttl_seconds: 3600,
    reason: "Look at the lab pods",
  });
  ids.approved = approved.id;
  ids.denied = denied.id;
  ids.pending = pending.id;
  ids.k8s = k8s.id;

  await tick(page);
  // An agent that asks to join and waits.
  const enrolled = await request.post("/api/agents/enroll", {
    data: {
      name: "newcomer",
      description: "Agent that waits to be let in",
      token: "vc-newcomer",
      token_sha256: crypto.createHash("sha256").update("vc-newcomer").digest("hex"),
    },
  });
  if (enrolled.status() !== 202) throw new Error("enroll " + enrolled.status());

  // A pool, and an agent that joins it with the exported key.
  await page.goto("/agents#pools");
  await page.getByRole("button", { name: "Create a pool" }).click();
  await page.locator("#pool-f-name").fill("fleet");
  await page.locator("#pool-f-labels").fill("ci");
  await page.locator("#pool-f-max").fill("5");
  await page.locator("#pool-f-submit").click();
  await expect(page).toHaveURL(/\/agents\/pools\/fleet$/);
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "aja-vc-"));
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.locator("#pool-export").click(),
  ]);
  const keyFile = path.join(home, "fleet.aja-fleet-key.json");
  await download.saveAs(keyFile);
  fs.chmodSync(keyFile, 0o600);
  const joined = await run(["join", "--fleet-key", keyFile], home);
  if (joined.code !== 0) throw new Error("join: " + joined.stderr);
  ids.poolAgent = /joined pool \S+ as (\S+) /.exec(joined.stdout)[1];
  fs.rmSync(home, { recursive: true, force: true });

  // A pending policy proposal, made in the policy text editor.
  await page.goto("/rules");
  await page.getByRole("tab", { name: "Policy text" }).click();
  const text = page.getByRole("textbox", { name: "Policy text" });
  const current = await text.inputValue();
  await text.fill(
    current +
      [
        "",
        'rule "uptime" {',
        '  description = "Allow uptime on web1"',
        '  agents = ["assistant"]',
        "  ssh {",
        '    hosts    = ["web1"]',
        '    logins   = ["readonly"]',
        '    commands = ["uptime"]',
        "  }",
        '  max_ttl   = "30m"',
        '  approvers = ["ops"]',
        "}",
        "",
      ].join("\n"),
  );
  const panel = page.getByRole("tabpanel", { name: "Policy text" });
  await panel.getByRole("button", { name: "Review" }).click();
  await page.getByLabel("One-line summary of the change").fill("Allow uptime on web1");
  await page.getByRole("button", { name: "Propose" }).click();
  await expect(page.getByText("Proposed.", { exact: true })).toBeVisible();
  await page.getByRole("tab", { name: "Changes" }).click();
  const link2 = page.getByRole("link", { name: /Allow uptime on web1/ });
  await expect(link2).toBeVisible();
  ids.proposal = (await link2.getAttribute("href")).split("/").pop();

  // An invite, for the page a new person opens from the link. The token is
  // in the link only; the page never shows it.
  const invited = await request.post("/api/invites", {
    headers: { "X-Aja": "1" },
    data: { person: "sam-ops" },
  });
  if (!invited.ok()) throw new Error("invite " + invited.status() + " " + (await invited.text()));
  const inviteURL = new URL((await invited.json()).url);
  ids.invite = inviteURL.pathname + inviteURL.search;

  // A staged SSH CA rotation, when this build can stage one (prepare.js gave
  // it a next key file). It needs the owner's passkey, so it goes through the
  // page. The Site page then shows the staged phase.
  const cfg = JSON.parse(fs.readFileSync(path.join(runDir, "config.json"), "utf8"));
  if (cfg.ca_next_key_file) {
    await page.goto("/site");
    await page.locator("#ca-stage").click();
    await page.locator("#ca-stage").click();
    await expect(page.locator("#ca-phase")).toContainText("Staged");
    ids.caStaged = true;
  }

  // The policy editor keeps its draft in the browser; start every look clean.
  await page.evaluate(() => localStorage.clear());
  await context.storageState({ path: path.join(outDir, "state.json") });
  fs.writeFileSync(path.join(outDir, "ids.json"), JSON.stringify(ids, null, 2));
  await browser.close();
  console.log("seeded " + baseURL + " " + JSON.stringify(ids));
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
