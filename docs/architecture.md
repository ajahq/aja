# Architecture

This page describes how aja works now. When this page and the code disagree, the code is correct.
Fix this page.

## 1. What aja does

An agent asks for access to one target with an exact scope and a time to live (TTL). Policy decides
if the request is allowed at once, needs approval, or is refused. A person approves the exact scope
with a passkey. Then aja issues a credential for that scope and lifetime only. The credential
expires without further action.

There are three request kinds:

| Kind | Credential | Create route |
|---|---|---|
| `ssh` | OpenSSH user certificate, signed by the aja CA key | `POST /api/requests` |
| `k8s` | Kubernetes service account token, with a temporary Role and RoleBinding | `POST /api/k8s/requests` |
| `aws` | AWS STS session (AssumeRoleWithSAML), limited by a session policy | `POST /api/aws/requests` |

The product contains no language model, classifier or score. Every decision is a function of the
request, the policy, the stored state and the clock. Random values only create identifiers,
nonces and keys.

## 2. Components

aja is one Go binary (`cmd/aja`). The subcommands are `server`, `request`, `k8s`, `aws`, `mcp`,
`policy`, `version`, `rules`, `cancel`, `join`, `keys` and `copy-secrets`. The server is one process that holds all state in memory.

| Package | Task |
|---|---|
| `internal/server` | HTTP server, request lifecycle, sessions, audit, notification, embedded web UI (`static/`, `ui_templates.html`, `docs_templates.html`, `skills/`) |
| `internal/policy` | Policy language: lexer, parser, compiler, evaluator, formatter, explain |
| `internal/grant` | Grant documents, validators, challenge computation |
| `internal/passkey` | WebAuthn assertion verification, passkey file |
| `internal/connector` | Connector interface, scope types, plan digest, registry; sub-packages `ssh`, `k8s`, `aws` |
| `internal/sshca` | SSH certificate builder |
| `internal/awsclient` | The AWS client that opens sealed credentials |
| `internal/k8s`, `internal/k8sclient` | Kubernetes API client for the server; the agent-side client |
| `internal/client`, `internal/mcp` | Agent-side HTTP client; stdio MCP server |
| `internal/config` | JSON configuration and its validation |

External components: `aja-operator` (Kubernetes operator mode), a Kubernetes cluster, AWS STS,
an OIDC provider, ntfy, Slack or webhook receivers.

## 3. Trust model

The server is the root of trust. It evaluates policy, verifies passkey assertions and signs SSH
certificates with `ca_key_file`. It also holds the SAML signing key for AWS and the Kubernetes issuer
token. A person who controls the server or these keys can create access. Protect them as you
protect any CA key.

These properties hold:

1. Every approval is a passkey signature over the digest of the exact grant. The person approves
   what the screen shows.
2. The agent private key never leaves the agent. SSH certificates are issued for a public key that
   the agent generated.
3. aja seals AWS credentials and operator-mode Kubernetes tokens to the agent key. Plaintext
   exists only in memory. State never holds a credential that aja issued. It does hold the operator
   secrets listed in the Operations page (keys, ntfy tokens, webhook secrets, fleet keys).
4. In Kubernetes operator mode, `aja-operator` verifies the passkey signature itself. A
   compromised server cannot create cluster access that no person signed. The server still serves
   the approval page, so a person must trust the page.
5. Everything unknown, malformed, expired or unverifiable is refused (fail closed). No default
   path allows.
6. An agent holds no approval power unless policy gives it an `approver_key`. AWS requests
   always need a passkey (`aws_needs_passkey`). Operator-mode Kubernetes requests also always need
   a passkey (`operator_needs_passkey`).

Accepted risks in a deployment (the owner accepts them or closes them in the cluster and the Git
repository; see `SECURITY.md` and `/docs/accepted-risks`): a host that holds cluster-admin
bypasses every aja control; whoever can merge to the GitOps repository of the operator trust root and
the aja config adds approvers without a passkey; state and backups are plaintext on the volume; a
workload that reads Secrets cluster-wide reads the keys of aja.

## 4. Request flow

1. The agent sends a request with a bearer token. The server validates the fields.
2. The server evaluates policy ([policy.md](policy.md), Evaluation). It stores the request with its
   requirements and builds the grant.
3. The server computes the digest of the grant bytes. The digest is the passkey challenge.
4. Decision `allow` or `standing` approves the request at once ([approvals.md](approvals.md)).
   Decision `approve` waits until the required approvers sign.
5. A person opens `/r/{id}`, reads the scope and signs with a passkey. The server verifies the
   assertion with `internal/passkey`.
6. When all requirements are met, the server issues the credential through the connector.
7. The agent polls `GET /api/requests/{id}` and receives the credential. The agent can read the
   exact signed bytes at `GET /api/requests/{id}/grant`.
8. At expiry the credential stops working. The server deletes Kubernetes objects. SSH
   certificates and STS sessions cannot be revoked early.

### Request states

`pending`, `approved`, `denied`, `expired`, `failed`, `cancelled`, and `issuing` for an AWS or a direct-mode
Kubernetes request while the server calls the connector. `issuing` is stored. A restart turns it into `failed`.
`GET /api/requests/{id}` reports `expired` for an approved request after `valid_before` (SSH, Kubernetes and
AWS). These rules hold under the server lock:

- A request is decided once. A second decision gives 409 `not_pending`.
- An approval counts once per approver. A repeat gives 409 `already_approved`.
- A policy change ends a waiting request, a standing approval or a charter only when the change touches what it was approved under (reason `policy_changed`). An unrelated change keeps them.
- A grant of an older format is never usable (`legacy_grant`).

## 5. Grant, digest and challenge

A grant is a JSON document. The server marshals it once, stores the bytes, and never marshals it
again. The digest is the plain SHA-256 of these bytes. There is no canonical JSON. The agent and the
browser read the bytes from the server.

| Grant | `version` | Source file |
|---|---|---|
| SSH | `aja-poc/2` | `internal/grant/grant.go` |
| AWS | `aja/aws-grant/2` | `internal/grant/aws.go` |
| Kubernetes, direct | `aja-poc/k8s/2` | `internal/grant/k8s.go` |
| Kubernetes, operator | `aja/k8s-grant/4` (version 2 plus `recipient_key` and `approvals_required` last) | `internal/grant/k8s.go` |

Common fields: `version`, `id`, `agent`, `ttl_seconds`, `reason`, `created_at`,
`approval_expires_at`, `policy_version`, `rules`, and optional `decision`, `allow_rule`,
`standing_id`. SSH adds `host`, `address`, `login`, `principal`, `command`, `key_fingerprint`.
AWS adds `account`, `account_id`, `role`, `role_arn`, `actions`, `resources`, `regions`,
`recipient_key`. Kubernetes adds `cluster`, `api_server`, `namespace`, `service_account`,
`rbac_rules`. Lists are sorted and without duplicates, so the bytes do not depend on input order.

A request id is `req_` plus 26 characters of lowercase base32 (16 random bytes, no padding).

The passkey challenge has one domain per purpose. All are SHA-256 of the listed input.

| Purpose | Input |
|---|---|
| Approval | the grant bytes |
| Denial | `"aja-poc deny v1"`, 0x00, digest |
| Standing approval | `"aja-poc standing v1"`, 0x00, digest, uint64 big-endian seconds |
| Charter | `"aja-poc charter v1"`, 0x00, charter digest |
| Sign-in | `"aja-poc signin"`, 0x00, nonce bytes |

Domain separation stops a sign-in assertion from working as an approval. Other signed documents
(enrollment, agent lifecycle, policy proposal) use the SHA-256 of their own stored bytes.

The connector plan digest is a second digest, over the typed scope. See [connectors.md](connectors.md).

## 6. Sealing

For `aws` and operator-mode `k8s`, the agent sends `recipient_key`: the standard base64 of a
32-byte X25519 public key. The server seals the secret with `box.SealAnonymous`
(`golang.org/x/crypto/nacl/box`, function `sealToRecipient`). The agent opens it with
`box.OpenAnonymous`. State stores only the sealed value (`sealed_credentials`, `sealed_token`).
Direct-mode Kubernetes tokens are not sealed. They stay in memory until the agent collects them.

## 7. Storage

All state is JSON on disk. There is no database. The server runs as one process only.

| Config key | Content |
|---|---|
| `state_file` | Requests, standing approvals, charters, notification settings, enrollments, enrolled agents, last-seen times, suspended config agents, owner baseline version |
| `passkeys_file` | Array of passkey records: `name`, `person`, `credential_id`, `public_key_spki`, `alg`, `created_at`, `last_used_at`, `sign_count` (the highest WebAuthn signature counter accepted; absent while 0) |
| `audit_file` | Append-only JSON lines |
| (state directory) | `people.aja`, `targets.aja`, `rules.aja`: the three texts in force. The model version is in `state_file` (`model_version`) |
| `policy_history_dir` | `history.json` and one `NNNNNN.aja` file per version of the Rules text. `people-history` and `targets-history` hold the same versions of the other two texts |
| `secrets_dir` | The secrets directory. The secret files the Targets text names (cluster CA and token) are in its `targets` subdirectory, and only there |
| `policy_file` | The 0.3 policy file. Only the migration reads it, once; the copy is `policy.aja.pre-0.4` |
| `ca_key_file` | SSH CA private key (optional: default `keys/ssh_ca` in the state directory, made on the first start) |
| `ca_next_key_file` | The next SSH CA key of a rotation, for a configured CA only. A generated CA makes `keys/ssh_ca_next` itself |

Rules:

- A write goes to a temporary file in the same directory, then `fsync`, then rename, mode 0600.
  The function is `writeFileAtomic` in `internal/server/state_write.go`.
- In memory only (lost at restart): invites, passkey additions, sign-in nonces, policy proposals, OIDC
  attempts, rate-limit counters.
- One mutex `s.mu` guards all maps. `allowMu` serialises the allow-rule count, evaluate and insert.
  Take `allowMu` before `s.mu`. A function with the comment "Caller holds s.mu" must not lock again.
- The server clock is `s.now` (an atomic pointer). Tests replace it.
- Background jobs: Kubernetes cleanup every 30 s (also logs the AWS connector's health), the standing
  approval sweeper, the AWS expiry sweep, and the dormant-agent sweep. `Stop()` ends them.
- The audit file has its own mutex. It has no hash chain, no signature and no rotation.
- Every audit event of an agent carries `agent_inst`, the incarnation of the agent (`internal/server/incarnation.go`,
  [identity.md](identity.md) section 7). It is set where the event is built, from the request record or from
  `agentIdentityLocked`, never looked up inside `Append` (which runs under `s.mu` in many places).
  `TestAuditLiteralsNameTheIncarnation` fails when a new `AuditEvent` with `Agent` has no `AgentInst`.
- The source IP and the client version of an agent call live on the request (`request.caller`, persisted) and on the
  audit event. They are evidence for admins: the API and the audit read path drop them for members.

High availability and a database are not built.

## 8. Limits

| Item | Value | Owner |
|---|---|---|
| SSH TTL | 60 s up to `policy.max_ttl_seconds` | `internal/grant` |
| Kubernetes TTL | 600 s up to `policy.k8s_max_ttl_seconds` (default 3600) | `internal/grant/k8s.go` |
| AWS TTL | 900 s up to the role maximum (at most 43200 s) | `internal/connector/aws` |
| Command | 0 to 1024 bytes, printable ASCII (0x20 to 0x7E) | `internal/grant` |
| Reason | 1 to 500 bytes, printable ASCII | `internal/grant` |
| Request body | 1 MiB | `internal/server` |
| Person and agent names | `^[a-z][a-z0-9-]{0,31}$` | `internal/config` |
| Policy duration | `^[1-9][0-9]{0,5}(s\|m\|h)$` | `internal/policy` |
| Session | 8 h absolute, 1 h idle, sealed in `sessions.json` (a restart keeps them) | `signin.go` |
| Passkey re-authentication window | 5 min | `api.go` |
| Operator timeout (Kubernetes operator mode) | 2 min | `internal/server/k8s.go` |
| Dormant agent | 90 days default (`policy.agent_inactive_days`) | `inactive.go` |

Clients get 429 `rate_limited` with `Retry-After: 60` when a limit applies. Enrollment, invite and
OIDC pages have separate limits ([identity.md](identity.md)).

## 9. Security rules for contributors

- Never log or audit a key, token, credential or plaintext from sealing.
- Text typed by an agent (command, names, reason) is untrusted. Notifications show the validated
  scope first and put agent text last, quoted and cut. Reasons and descriptions must be printable
  ASCII. Strip control characters and bidirectional marks from every string that reaches a terminal
  or log.
- Policy text refuses invisible and misleading code points (C0 and C1 controls, DEL, bidirectional
  controls, zero-width and format characters, U+2028, U+2029, private-use, unassigned and
  non-characters).
- Use one refusal class where distinct codes would let an agent map the configuration.
- Compare tokens and nonces in constant time. Store only the SHA-256 of agent tokens and sessions.
- Comments in code say why. They never contain task identifiers. `scripts/check-task-ids.sh` blocks
  new ones.
