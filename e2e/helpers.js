"use strict";
// Shared helpers for the browser tests: the WebAuthn virtual
// authenticator, the signed-in page, the agent API and the server log.
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const base = require("@playwright/test");

const runDir = path.join(__dirname, ".run");
const authDir = path.join(__dirname, ".auth");
const credentialsFile = path.join(authDir, "credentials.json");
const storageFile = path.join(authDir, "state.json");

// The bearer token of the agent "assistant" in the server config
// (e2e/start.sh passes the same default to e2e/fixtures/prepare.js).
const assistantToken = process.env.AJA_E2E_ASSISTANT_TOKEN || "e2e-assistant-token";

// addAuthenticator attaches a virtual platform authenticator to the page:
// it holds discoverable passkeys and approves every user-verification
// prompt at once, so a passkey ceremony runs without a person. Returns the
// CDP session and the authenticator id.
async function addAuthenticator(page) {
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

// restoreCredentials puts the passkey that the setup spec created onto a
// virtual authenticator. aja checks the WebAuthn signature counter (a counter
// that does not rise is a cloned key), and a restored credential would start
// again at the counter it was saved with, so each restore gets a fresh block
// of 1000 counter values above every earlier one. The specs run one at a
// time, so the order of the blocks is the order of use.
async function restoreCredentials(cdp, authenticatorId) {
  const counterFile = path.join(authDir, "sign-count");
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

// saveSession stores the passkeys of the authenticator and the cookies of
// the page's context, so later specs can be the same person.
async function saveSession(page, cdp, authenticatorId) {
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  fs.mkdirSync(authDir, { recursive: true });
  fs.writeFileSync(credentialsFile, JSON.stringify(credentials));
  await page.context().storageState({ path: storageFile });
}

// setupUrl reads the one-time setup link the server printed at start-up.
function setupUrl() {
  const log = fs.readFileSync(path.join(runDir, "server.log"), "utf8");
  const m = log.match(/^https?:\/\/\S+\/setup\?token=\S+$/m);
  if (!m) {
    throw new Error("no setup link in the server log");
  }
  return m[0];
}

// The tests that need a signed-in person get a page whose context carries
// the session cookie and whose virtual authenticator holds the passkey the
// setup spec created.
const test = base.test.extend({
  signedIn: async ({ browser }, use) => {
    const context = await browser.newContext({ storageState: storageFile });
    const page = await context.newPage();
    const { cdp, authenticatorId } = await addAuthenticator(page);
    await restoreCredentials(cdp, authenticatorId);
    await use(page);
    await context.close();
  },
});

// agentApi returns a small client for the agent-facing HTTP API.
function agentApi(request, token) {
  const headers = token ? { Authorization: "Bearer " + token } : {};
  return {
    async post(url, data) {
      const res = await request.post(url, { headers, data });
      return { status: res.status(), body: await res.json() };
    },
    async get(url) {
      const res = await request.get(url, { headers });
      return { status: res.status(), body: await res.json() };
    },
  };
}

// sshPublicKey makes an authorized_keys line for a fresh ed25519 key.
function sshPublicKey() {
  const { publicKey } = crypto.generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const part = (data) => {
    const buf = Buffer.from(data);
    const len = Buffer.alloc(4);
    len.writeUInt32BE(buf.length);
    return Buffer.concat([len, buf]);
  };
  return "ssh-ed25519 " + Buffer.concat([part("ssh-ed25519"), part(raw)]).toString("base64");
}

module.exports = {
  test,
  expect: base.expect,
  addAuthenticator,
  restoreCredentials,
  saveSession,
  credentialsFile,
  setupUrl,
  agentApi,
  assistantToken,
  sshPublicKey,
};
