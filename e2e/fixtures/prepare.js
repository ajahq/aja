// Writes the throwaway server configuration, policy and keys for a test
// run. Usage: node prepare.js RUN_DIR ASSISTANT_TOKEN
"use strict";
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const [runDir, assistantToken] = process.argv.slice(2);
if (!runDir || !assistantToken) {
  console.error("usage: prepare.js RUN_DIR ASSISTANT_TOKEN");
  process.exit(2);
}

// keyPair makes an ed25519 key pair. With AJA_FIXTURE_FIXED set (the visual
// check sets it) the key comes from a fixed seed, so two runs make the same
// keys and their fingerprints do not move a screenshot. Only this test fixture
// reads that variable; the server never does.
function keyPair(label) {
  if (!process.env.AJA_FIXTURE_FIXED) return crypto.generateKeyPairSync("ed25519");
  const seed = crypto.createHash("sha256").update("aja-fixture-" + label).digest();
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  return { privateKey, publicKey: crypto.createPublicKey(privateKey) };
}

// The CA key is a PKCS#8 ed25519 key; the server accepts that form.
const ca = keyPair("ca");
fs.writeFileSync(
  path.join(runDir, "ca_key"),
  ca.privateKey.export({ type: "pkcs8", format: "pem" }),
  {
    mode: 0o600,
  },
);

// A host key line in authorized_keys form. Nothing connects to the host.
const host = keyPair("host");
const raw = host.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
const wire = Buffer.concat([lenPrefixed("ssh-ed25519"), lenPrefixed(raw)]);
const hostKey = "ssh-ed25519 " + wire.toString("base64");

function lenPrefixed(data) {
  const buf = Buffer.from(data);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length);
  return Buffer.concat([len, buf]);
}

const here = __dirname;
const config = fs
  .readFileSync(path.join(here, "config.json"), "utf8")
  .replaceAll("@RUN@", runDir)
  .replace(
    "@ASSISTANT_TOKEN_SHA256@",
    crypto.createHash("sha256").update(assistantToken).digest("hex"),
  )
  .replace("@HOST_KEY@", hostKey);
fs.writeFileSync(path.join(runDir, "config.json"), config, { mode: 0o600 });
fs.mkdirSync(path.join(runDir, "policy-history"), { recursive: true, mode: 0o700 });
fs.copyFileSync(path.join(here, "policy.aja"), path.join(runDir, "policy.aja"));
fs.chmodSync(path.join(runDir, "policy.aja"), 0o600);
