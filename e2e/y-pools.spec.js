"use strict";
// Agent pools: the owner makes a pool, exports its key, an agent joins with the
// aja client and the key file (no person approves the join), the agent shows
// as "joined via pool", the audit log names the pool, and the owner revokes the
// pool and removes its agents. The pool endpoints have their own rate limit,
// so this file does not use up the join budget of the other specs.
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFile } = require("node:child_process");
const { test, expect } = require("./helpers");

const bin = process.env.AJA_E2E_BIN || path.join(__dirname, ".run", "aja");

// aja runs the client with its own home directory, so the credential goes
// under it and nothing else is read.
function aja(args, home) {
  return new Promise((resolve) => {
    execFile(bin, args, { env: { ...process.env, HOME: home } }, (err, stdout, stderr) =>
      resolve({ code: err ? err.code : 0, stdout, stderr }),
    );
  });
}

test("a pool: create, export the key, join with the client, see it, revoke, remove all", async ({
  signedIn: page,
  request,
}) => {
  const pool = "pl" + crypto.randomBytes(3).toString("hex");
  const label = "pool" + crypto.randomBytes(2).toString("hex");
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "aja-pool-"));

  // Create it on the Pools tab, with the passkey.
  await page.goto("/agents#pools");
  await page.getByRole("button", { name: "Create a pool" }).click();
  await page.locator("#pool-f-name").fill(pool);
  await page.locator("#pool-f-labels").fill(label);
  await page.locator("#pool-f-max").fill("3");
  await page.locator("#pool-f-submit").click();
  await expect(page).toHaveURL(new RegExp("/agents/pools/" + pool + "$"));
  await expect(page.locator("#pool-title")).toHaveText(pool);
  await expect(page.locator("#pool-labels")).toContainText(label);
  await expect(page.locator("#pool-key")).toContainText("Made by aja");
  await expect(page.locator("#pool-status")).toContainText("open");
  // Registering a public key is behind a disclosure.
  await expect(page.locator("#pool-reg-pub")).toBeHidden();
  await page.locator("#pool-register-details summary").click();
  await expect(page.locator("#pool-reg-pub")).toBeVisible();

  // Export the key: a download, after a passkey.
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.locator("#pool-export").click(),
  ]);
  const keyFile = path.join(home, pool + ".aja-fleet-key.json");
  await download.saveAs(keyFile);
  fs.chmodSync(keyFile, 0o600);
  const kf = JSON.parse(fs.readFileSync(keyFile, "utf8"));
  expect(kf.format).toBe("aja-fleet-key-v1");
  expect(kf.pool).toBe(pool);
  await expect(page.locator("#pool-msg")).toContainText("downloaded");
  // The page itself never shows the key.
  await expect(page.locator("body")).not.toContainText(kf.private_key);

  // An agent joins with the client. Nobody approves it.
  // The key file alone is enough: the pool and the server come from it.
  const joined = await aja(["join", "--fleet-key", keyFile], home);
  expect(joined.code, joined.stderr).toBe(0);
  const m = /joined pool \S+ as (\S+) \(key:/.exec(joined.stdout);
  expect(m, joined.stdout).not.toBeNull();
  const agent = m[1];
  expect(agent).toMatch(new RegExp("^" + pool + "-[a-z2-9]{10}$"));
  expect(joined.stdout + joined.stderr).not.toContain(kf.private_key);
  expect(joined.stderr).toBe("");
  const tokenFile = path.join(home, ".aja-poc", "agents", agent, "token");
  expect(fs.statSync(tokenFile).mode & 0o777).toBe(0o600);
  const token = fs.readFileSync(tokenFile, "utf8").trim();

  // Its own token works; the fleet key does not.
  const ok = await request.get("/api/agent/pending", {
    headers: { Authorization: "Bearer " + token },
  });
  expect(ok.status()).toBe(200);
  const no = await request.get("/api/agent/pending", {
    headers: { Authorization: "Bearer " + kf.private_key },
  });
  expect(no.status()).toBe(401);

  // The pool page lists it; the Agents list and the agent page say how it joined.
  await page.reload();
  await expect(page.locator("#pool-agents")).toContainText(agent);
  await expect(page.locator("#pool-agents-count")).toContainText("1 of 3");
  await page.goto("/agents");
  const row = page.locator("#tab-agents").getByRole("row", { name: new RegExp(agent) });
  await expect(row).toContainText("joined via pool " + pool);
  await row.getByRole("link", { name: agent }).click();
  await expect(page.locator("body")).toContainText("joined via pool " + pool);

  // The audit log names the pool, and the filter shows only its events.
  await page.goto("/history?pool=" + pool + "#audit");
  const joinRow = page
    .locator("#tab-audit tbody tr")
    .filter({ hasText: "Agent joined" })
    .filter({ hasText: agent });
  await expect(joinRow).toContainText("pool " + pool);

  // Remove all agents, then revoke the pool; each is a two-step button and a passkey.
  await page.goto("/agents/pools/" + pool);
  await page.locator("#pool-remove-all").click();
  await page.locator("#pool-remove-all").click();
  await expect(page.locator("#pool-msg")).toContainText("Removed 1 agents");
  await expect(page.locator("#pool-agents-empty")).toBeVisible();
  const gone = await request.get("/api/agent/pending", {
    headers: { Authorization: "Bearer " + token },
  });
  expect(gone.status()).toBe(401);
  await page.locator("#pool-revoke").click();
  await page.locator("#pool-revoke").click();
  await expect(page.locator("#pool-status")).toContainText("revoked");
  await expect(page.locator("#pool-status")).toContainText("by ");
  await expect(page.locator("#pool-export")).toHaveCount(0);

  // A revoked pool admits nobody.
  const again = await aja(["join", "--pool", pool, "--fleet-key", keyFile], home);
  expect(again.code).not.toBe(0);
  expect(again.stderr).toContain("pool_revoked");
});
