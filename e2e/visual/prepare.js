// Writes the throwaway configuration, policy and keys for one visual-check
// instance. Usage: node prepare.js RUN_DIR PORT
// It starts from the browser-test fixture (e2e/fixtures) and adds what the
// visual check needs: more agents, a Kubernetes cluster, long windows so
// nothing expires during a run, and the policy in this directory.
"use strict";
const { execFileSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const [runDir, port] = process.argv.slice(2);
if (!runDir || !port) {
  console.error("usage: prepare.js RUN_DIR PORT");
  process.exit(2);
}
const tokens = { assistant: "e2e-assistant-token", builder: "vc-builder-token" };

fs.mkdirSync(runDir, { recursive: true });
execFileSync(
  "node",
  [path.join(__dirname, "..", "fixtures", "prepare.js"), runDir, tokens.assistant],
  { env: { ...process.env, AJA_FIXTURE_FIXED: "1" } },
);

const file = path.join(runDir, "config.json");
const cfg = JSON.parse(fs.readFileSync(file, "utf8"));
cfg.listen = "127.0.0.1:" + port;
cfg.public_url = "http://localhost:" + port;
cfg.agents.assistant.labels = ["ci"];
cfg.agents.builder = {
  token_sha256: crypto.createHash("sha256").update(tokens.builder).digest("hex"),
};
// The cluster files sit in secrets/targets/, where aja 0.4 expects target
// secrets (0.3 accepts any path), so both builds start on the same config.
const targetsDir = path.join(runDir, "secrets", "targets");
fs.mkdirSync(targetsDir, { recursive: true, mode: 0o700 });
fs.writeFileSync(path.join(targetsDir, "k8s-token"), "visual-check\n", { mode: 0o600 });
// The cluster is never contacted: only requests that stay pending are made
// for it. The server only needs a certificate file it can parse.
execFileSync(
  "openssl",
  [
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    "/dev/null",
    "-subj",
    "/CN=lab",
    "-days",
    "3650",
    "-out",
    path.join(targetsDir, "k8s-ca.pem"),
  ],
  { stdio: "ignore" },
);
cfg.clusters = {
  lab: {
    api_server: "https://127.0.0.1:1",
    ca_file: path.join(targetsDir, "k8s-ca.pem"),
    token_file: path.join(targetsDir, "k8s-token"),
    identity_namespace: "aja-identities",
    namespaces: { "aja-lab": { resources: { pods: ["get", "list"] } } },
  },
};
cfg.policy.approval_window_seconds = 86400;
// A fixed next CA key, so the Site page can show a staged rotation. Only a
// build that knows ca_next_key_file gets it (run.sh passes AJA_VC_NEXT_CA=1);
// an older base build would refuse the unknown setting.
if (process.env.AJA_VC_NEXT_CA === "1") {
  const seed = crypto.createHash("sha256").update("aja-fixture-ca-next").digest();
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const pem = crypto
    .createPrivateKey({ key: der, format: "der", type: "pkcs8" })
    .export({ type: "pkcs8", format: "pem" });
  const nextFile = path.join(runDir, "ca_next_key");
  fs.writeFileSync(nextFile, pem, { mode: 0o600 });
  cfg.ca_next_key_file = nextFile;
}
fs.writeFileSync(file, JSON.stringify(cfg, null, 2), { mode: 0o600 });

fs.copyFileSync(path.join(__dirname, "policy.aja"), path.join(runDir, "policy.aja"));
fs.chmodSync(path.join(runDir, "policy.aja"), 0o600);
