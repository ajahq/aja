# Security design

This page describes how aja protects access, what it trusts and where its protection stops. It is for security reviewers and for people who decide whether to deploy aja. To report a vulnerability, read [SECURITY.md](../SECURITY.md).

The code is the source of truth. Each claim below names the package that enforces it. Paths are in the `github.com/ajahq/aja` module unless the text says `aja-operator`.

## 1. The design in short

An agent asks for one exact scope for a limited time. Policy decides who must approve. A person approves with a passkey. The passkey signs the SHA-256 digest of the exact grant. aja then issues a credential for that scope and that lifetime only.

Three decisions shape the design:

1. **Approval is a signature over the exact grant.** Nobody approves "a request". They approve a byte string, and the credential follows that byte string.
2. **No AI in the product.** Every decision is a function of signed inputs, configuration, stored state and the clock. A model cannot argue with it.
3. **For Kubernetes, the cluster verifies.** In operator mode, `aja-operator` verifies the passkey signatures inside the cluster, against approver keys that the cluster owner configured. A stolen aja server cannot make Kubernetes access that no approver signed.

## 2. Assets and trust boundaries

| Asset | Where it lives | Who must protect it |
|---|---|---|
| SSH CA private key | `keys/ssh_ca` on the state volume, or a secret that you name (`ca_key_file`) | The deployer |
| SAML signing key (AWS) | `keys/` on the state volume | The deployer |
| Passkey public keys, policy texts, audit log | Files on the state volume | The deployer |
| Approver private keys | The authenticators of the approvers. aja never sees them | The approvers |
| Agent private keys (SSH key, X25519 key) | On the agent. aja never sees them | The agent host |
| Agent bearer tokens | On the agent. aja stores only the SHA-256 | The agent host |
| Operator trust (approver keys, ceiling) | A ConfigMap in the cluster, from Helm values | The cluster owner |
| Issued credentials | With the agent. aja holds none in clear | The agent host |

The trust boundaries:

- **Agent to aja.** The agent is untrusted. It holds a bearer token and may request only what policy names.
- **aja server to person.** The person trusts the approval page to show what the passkey signs. See section 8.
- **aja server to cluster.** In operator mode, the cluster does not trust the server. It trusts only the approver keys in its own trust ConfigMap.
- **aja server to host or AWS.** For SSH and AWS, the target trusts aja: the host trusts the SSH CA and AWS trusts the SAML provider. A person who controls the server controls those keys.

## 3. What the passkey signs, and why

The server builds one JSON document for each request: the grant. It marshals the grant once, stores the bytes and never marshals them again. There is no canonical JSON, so no second encoder can disagree about the bytes. Lists are sorted and without duplicates.

The WebAuthn challenge is the SHA-256 digest of those bytes (`internal/grant`). The browser fetches the bytes, computes the digest itself and shows the scope from the same bytes. It never uses a challenge that the server sends (`internal/server/static/request.js`).

The Kubernetes grant (`aja/k8s-grant/4`) holds the agent, the cluster, the API server address, the namespace, the ServiceAccount name, the RBAC rules, the TTL, the reason, the creation and approval-expiry times, the policy version, the matching rule names, the decision, the agent's `recipient_key` and the number of approvals required. The signature therefore binds the approval to:

- the exact resources, verbs and object names;
- the exact lifetime;
- one agent: the token is sealed to the key in the grant;
- one cluster and one API server;
- one request: the id is in the bytes;
- the quorum that the policy required.

Each kind of signature has its own domain, so a signature for one purpose never works for another:

| Purpose | Challenge |
|---|---|
| Approve | SHA-256 of the grant bytes |
| Deny | SHA-256 of `"aja-poc deny v1"`, 0x00, digest |
| Standing approval | SHA-256 of `"aja-poc standing v1"`, 0x00, digest, TTL as 8 bytes |
| Charter | SHA-256 of `"aja-poc charter v1"`, 0x00, charter digest |
| Sign-in | SHA-256 of `"aja-poc signin"`, 0x00, nonce |

The domain strings keep the early project name. Changing them would break existing signatures.

The operator does not use any digest from aja. It decodes `spec.grant` itself, computes the SHA-256 and checks each assertion against that value. If one byte of the grant changes, every signature fails. A test in `aja-operator` (`internal/trust`) checks this.

## 4. Invariants that the code enforces

| Invariant | Where |
|---|---|
| A decision applies to the stored grant bytes, never to a re-encoded copy | `internal/grant`, `internal/server` |
| A deny signature never counts as an approval, and an approval never counts as a deny | `internal/grant/grant.go` (`DenyChallenge`), `internal/server/decisions.go`, `charter.go`, `policy.go` |
| A sign-in signature never counts as an approval | `internal/server/signin.go` (own challenge domain) |
| An assertion needs user presence and user verification, the exact origin and RP ID, and no cross-origin flag | `internal/passkey/passkey.go` |
| The signature counter must rise (clone detection) | `internal/passkey/passkey.go` (`CounterAcceptable`), `internal/server/passkey_counter.go` |
| The passkey that signs belongs to the person who acts (`not_your_passkey`) | `internal/server/enroll.go`, `charter.go`, `policy.go` |
| A request is decided once. An approver counts once | `internal/server` (`not_pending`, `already_approved`) |
| A deny rule wins over every allow rule. Evaluation is a pure function with no clock and no I/O | `internal/policy/eval.go` |
| An allow rule uses exact commands, no shells, a short TTL and a use limit | `internal/policy/harden.go`, `schema.go`, `eval.go` |
| `*` is not a Kubernetes verb or resource in policy | `internal/policy/harden.go` (`wildcard_not_allowed`) |
| A policy change that makes access easier needs an owner's passkey. The check also compares with the last policy that an owner signed | `internal/policy/owner.go`, `widen.go`, `internal/server/owner_approval.go` |
| Kubernetes operator requests and AWS requests always need a person's passkey | `internal/server` (`operator_needs_passkey`, `aws_needs_passkey`) |
| Everything unknown, malformed, expired or unverifiable is refused | All packages. A policy text that cannot be read counts as a widening |
| The agent's text (command, names, reason) is untrusted. It is validated and shown after the validated scope | `internal/grant` (validators), `internal/server` (notifications), `internal/policy/textcheck.go` (policy text) |
| Credentials are sealed to the agent's key. The state holds no clear credential | `internal/server/aws.go` (`sealToRecipient`), operator `internal/seal` |
| The agent client does not follow redirects and never uses a broker-sent id as a path | `internal/client`, `internal/mcp` |
| The operator accepts only grant version 4, the right cluster and API server, a grant inside the ceiling, a bounded window and a first issue | `aja-operator` `internal/trust`, `internal/controller` |

## 5. Threat model

### A compromised agent

The attacker holds an agent's bearer token or controls the agent.

- It may request only scopes that a rule names for that agent. A request with no rule gets `no_matching_rule`. A deny rule gets `denied_by_policy`.
- It cannot approve its own request. An agent holds no approval power unless policy gives it an approver key. Then `self_approval` still applies.
- It cannot read the requests of other agents. The server stores only the SHA-256 of the token.
- Its credentials are short. Its allow rules are narrow, limited to 30 minutes and to 20 uses an hour.
- An owner or admin may suspend it. aja suspends an idle agent after 90 days by default. A suspended agent loses its standing approvals and its Kubernetes access.

### A malicious or prompt-injected agent

This agent follows hostile instructions. It tries to get more than its task needs, or tries to fool the approver.

- The agent's text is data. A command, an object name and a reason must be printable ASCII and are length-limited. aja shows the validated scope first and the agent's text last, quoted and cut. Slack messages strip formatting, control and bidirectional characters, so the text cannot make a fake link.
- Approver agents get an explicit label in their tools: scope fields come from aja and the other fields are typed by the requester. An attack review found that this guidance was missing where an approver agent reads it. It is now in the tool descriptions.
- The scope cannot change after approval. The signature covers the bytes.
- A prompt-injected agent can still request something harmful that policy allows. Then the person who approves is the control. See section 8.

### A stolen or compromised aja server

The attacker controls the server process, or the state volume and its keys.

In Kubernetes operator mode:

- The attacker cannot make access that no approver signed. The operator checks the signatures against keys in the cluster.
- The attacker cannot widen a grant. The ceiling is in the operator trust, which aja cannot write.
- The attacker cannot replay a signed grant. The operator records each grant id before it issues. aja has no right on that record. The approval window is capped by the operator.
- The attacker can refuse service, and can show a misleading approval page to a person. The ceiling, the TTL and the quorum limit what a misled approval can do.

For SSH and AWS, the target trusts aja. The attacker holds the SSH CA key and the SAML key. It can make certificates and AWS sessions without any approval. Limits: a host maps only the principal `login@host`, a certificate is short, and an AWS role has its own maximum permissions. Protect the key as you protect any CA. In Kubernetes direct mode, the server holds an issuer token. The attacker gets whatever that token may grant. That is why operator mode exists.

### Setting up operator trust

At setup, the cluster admin trusts aja to show the right keys, like a person who accepts an SSH host key at the first connection. aja exports the public key of each approver with a fingerprint (`SHA256:` and the base64 of the SHA-256 hash of the key). Each approver sees the fingerprint of their own passkeys on the Passkeys page in aja. The operator logs one `approver_loaded` line for each passkey, with the name and the fingerprint. The comparison of these fingerprints catches mistakes and old exports. It does not catch an aja that was already compromised at setup, because aja also serves the fingerprint on the Passkeys page. After the setup, the keys are in the cluster, and a compromised aja cannot make a grant that no approver signed.

Two checks do not depend on aja. First, each approver reads the `approver_loaded` lines in the operator log. The log must show their name once for each passkey that they own, and no name that they do not know. Second, one real test approval must be accepted by the operator. The [deploy guide of aja-operator](https://github.com/ajahq/aja-operator/blob/main/deploy/README.md) has the steps.

The cluster enforces one quorum and one list of approvers for all of its grants, whatever the rules in aja say. The quorum is the largest number that any rule for the cluster asks for. The list has the approvers of all the rules for the cluster. A person in the list may approve any grant within the namespace ceiling of the operator. `aja operator-values` warns when the rules for a cluster differ. Split the namespaces or the clusters if that matters.

### A rogue approver

A person with a valid passkey approves what they should not.

- A rule may need more than one approval. Approvals must come from distinct people. A person with two passkeys counts once.
- A policy change needs two people when the two-person rule is on. The author of a proposal cannot approve it.
- A change that makes access easier also needs an owner. A change cannot be split into small steps to avoid this. The check compares each change with the last policy that an owner signed.
- An owner can list the passkeys of any person and remove one. A new passkey for a person who has one is not in force at once. Another owner approves it. If the person is the only owner, it applies after 24 hours unless someone cancels it.
- In operator mode, the operator holds its own `required_approvals`. aja cannot lower it.
- Every approval names the person in the audit log. AWS sessions carry the approver as a principal tag.

aja cannot make a person approve carefully. See section 8.

### A network attacker

- A passkey works only in a secure context, so deployers need HTTPS. The operator refuses an `http://` origin. Each assertion is checked against the exact origin and RP ID.
- The agent client refuses a redirect, so a bearer token is never sent to another place. aja refuses a cluster address that is not `https` and pins the cluster CA. Agents get the host key with the certificate.
- aja stores only the SHA-256 of agent tokens and sessions, and compares nonces in constant time. Sessions last 8 hours at most and end after 1 hour idle. Every state-changing session request needs the `X-Aja` header.
- A network attacker cannot read a Kubernetes token in operator mode or an AWS credential. They are sealed to the agent's key.

### Replay

- A signature covers one grant: the id and the times are in the bytes. A request is decided once.
- Deny, standing, charter and sign-in signatures have separate domains.
- A passkey whose counter does not rise is refused.
- The operator issues a grant at most once. It records the id in the `aja-operator-issued` ConfigMap before it creates anything. A write conflict leaves the grant unissued and retried. A deleted and re-created `AccessGrant` gets `already_issued`.
- The operator caps `approval_expires_at - created_at` (default 1 hour). Both times are inside the signed bytes. A grant with a longer window, or one created in the future, gets `approval_window_invalid`.
- A grant format change makes old requests unusable (`legacy_grant`). The operator accepts one format.

## 6. How each connector limits the damage

**SSH.** aja signs an OpenSSH user certificate for a key that the agent made.

- One principal: `login@host`. The host lists it in `AuthorizedPrincipalsFile`.
- `ValidBefore` is now plus the TTL (at most `max_ttl`). `ValidAfter` is 60 seconds before now.
- With a command, the certificate has the critical option `force-command` and no extensions. Without one, it has `permit-pty` only.
- No `source-address`, port forwarding, agent forwarding, X11 or `user-rc`.
- The serial is the first 8 bytes of the grant digest. The key id is the request id, so a host log ties a session to a request.
- Allow rules may not name a shell or an interpreter as a command (`broad_command`).

**Kubernetes with the operator.**

- The operator makes a ServiceAccount (`automountServiceAccountToken: false`), a Role with exactly the approved rules, and a RoleBinding. The token comes from the TokenRequest API and is sealed to the agent's key.
- The ceiling is a per-namespace list of resources and verbs. It cannot hold `escalate`, `bind`, `impersonate`, RBAC resources, `secrets`, `serviceaccounts/token`, `pods/exec`, `pods/attach`, `pods/portforward` or `nodes/proxy`. The identity namespace and the operator namespace cannot be in it. A Role may not name `*`.
- The identity namespace has a ResourceQuota of zero pods, so no pod can mount the ServiceAccount token. The chart labels it for the `restricted` Pod Security level.
- Names derive from the grant id, which has one allowed shape. The operator deletes only objects that it created and that carry its owner reference.
- At expiry the operator deletes the RoleBinding, the Role and the ServiceAccount. The token stops working at once.
- Replay record: see section 5.

**Kubernetes direct mode.** aja holds an issuer token. The token's own Role rights bound what aja can make. They should not include `escalate` or `bind`, so the cluster stops aja from granting more than it holds. aja deletes the objects at expiry. Use operator mode when you need the property that the cluster does not trust aja.

**AWS.** aja holds no AWS key. It is a SAML identity provider.

- The session policy is built from the approved scope. It can only narrow the role.
- `sts`, `iam` and `organizations` actions are always refused. A wildcard service is refused.
- The assertion is valid for 2 minutes. The session lasts at most the role maximum.
- The credentials are sealed to the agent's key. The principal tags name the request, the agent and the approver.
- At issue time, aja compares the role configuration with the grant. A change after approval fails the request.
- AWS requests always need a person's passkey.

## 7. What aja does not protect against

These are limits, not secrets. Plan for each one.

- **A broad grant is a broad grant.** An SSH request with no command is a shell with the rights of that login. A Kubernetes `patch` on `deployments` lets the holder run any image in that namespace. The ceiling blocks the known escalation paths. It cannot know what a verb means in your cluster. Keep scopes small.
- **A person who approves without reading.** The passkey proves that a person approved the bytes. It does not prove that they read them. Use the two-person rule and narrow rules for risky scopes.
- **An approver agent.** If policy lets an agent approve, an AI makes that decision. Use it only for low-risk scopes. Operator-mode Kubernetes and AWS never allow it.
- **Revocation.** An SSH certificate and an AWS session cannot be revoked before they expire. Use short TTLs. "Pause" stops new requests. Suspending an agent revokes its Kubernetes access (direct and operator mode).
- **A stolen SSH CA key or SAML key.** See section 5. Rotate the SSH CA with the built-in rotation.
- **The approval page.** The server serves the page and its script. A compromised server can serve a page that shows one thing and signs another. The page computes the digest from the bytes that it shows, and an approver agent computes the digest itself. A human cannot check bytes by eye. Operator mode limits what a misled approval can do. A separate approval origin is not built.
- **How you deploy it.** The [accepted risks](../SECURITY.md) are real: a host with cluster-admin bypasses aja. Whoever can merge to the repository that holds the trust values can add approvers. State and backups are plaintext on the volume. A workload that can read Secrets cluster-wide can read aja's keys.
- **The audit log.** It is append-only but has no hash chain. Anyone who can write the volume can edit it. Ship it to storage that you trust. `aja state verify` compares a restored log with a later copy.
- **Availability.** aja runs as one instance. A server outage stops new grants. It does not stop grants already issued.
- **Independent assurance.** No third party has audited aja. The review below was done by the project, with AI reviewers and a large test suite.

## 8. Review history

The security core has been attacked on purpose, more than once. The reviews found real defects. Each one became a task with an acceptance checklist, a fix and a regression test.

### An adversarial invariant review (30 October 2026)

Claude Fable, a model from Anthropic, reviewed five invariants of the approval core in code that other models had written and that had already been reviewed. It found four real breaks.

| Break | Why it mattered | Fix |
|---|---|---|
| **A deny signature counted as an approval.** A deny was signed over the same bytes as an approve. A hostile proxy could post a captured deny to `/approve`. | The access that a person refused was issued. | A deny signs its own challenge (`DenyChallenge`). This holds for requests, charters and policy proposals. The approve challenge did not change, because the operator verifies against the plain digest. Tests post each signature to the other route and expect 403. A test runs the browser script in Node and checks that it computes the same bytes as Go. |
| **The owner gate could be bypassed in steps.** Each of several proposals passed alone. Together they lowered the bar without an owner. For example: delete an approve rule, then add it back weaker. | Authority could shrink with no owner signature. | Every proposal is also compared with the owner baseline: the last policy that an owner signed. If the baseline is unreadable, an owner is needed. |
| **The gate and the evaluator disagreed on `*`.** The gate treated `*` in a Kubernetes list as covering everything. The evaluator treated it as a literal that matches nothing. Narrowing an allow rule from `["*"]` to `["pods"]` turned on pre-approval with no owner. Two more gaps came with it: removing a deny rule when no allow rule existed, and raising an approve rule's `max_ttl`. | A weakening passed as harmless. | The gate uses exact inclusion where the evaluator matches exactly. Each comparison names the evaluator function that it must agree with. A new check covers deny rules and TTL. A differential test runs a fixed table of rule pairs and checks that no request becomes easier unless the gate asks for an owner. Policy also refuses `*` as a Kubernetes verb or resource. |
| **The operator could issue the same grant twice.** A compromised server could delete an `AccessGrant` and create it again. The operator then issued fresh credentials each time. The approval window was chosen by aja and had no limit. | The cluster trusted aja for the one thing that it should not. | The operator records the id of each grant it issues, before it creates anything, in a ConfigMap that aja cannot write. The operator caps the approval window. The chart uses a `Recreate` strategy, so two operators never run together. |

The same review habit continues. A change to the security core (challenges, owner gates, the evaluator, sessions, passkeys, OIDC, operator trust, credential issue) gets an adversarial review of its diff before merge. The question is: does this close the hole, and does it open a new one?

### A structured source audit (29 October 2026)

A multi-agent hunt over a frozen commit checked the whole code base against attack classes. It produced 19 records. 13 were confirmed (6 medium, 7 low) and 6 needed more validation.

All 13 confirmed findings are fixed. The medium ones:

- Two agents could share one token digest. One token then resolved to a random agent. Startup now refuses duplicate or non-canonical digests (`internal/config`).
- The Kubernetes API address was not required to be `https`. The issuer token could go out in clear. Now the configuration refuses it.
- A rule with two connector blocks lost one block in the canonical text. A deny could disappear when a policy passed through the proposal flow. Now a rule has exactly one block.
- A charter approval accepted an assertion from any registered passkey. Now the passkey must belong to the acting person. The same check was applied to every handler that verifies an assertion.
- An invite for a person who was already named as an approver could create a second approver identity, so one human could satisfy a quorum. A name that carries authority now gets its first passkey only through an owner's invite.
- The state file did not record the cluster of a Kubernetes request. After a restart, the objects were never deleted. Now it does.

Three of the six unconfirmed leads led to fixes in 0.5.6: a broker-sent id used as a path, an unbounded operator credential lifetime and a CA key that was checked and read in two steps.

### Whole-system reviews

Whole-system reviews with a named attacker found more. Examples:

- **A malicious agent (0.4.5).** An allow rule with `commands = ["*"]` was an unattended shell. Allow rules now take exact commands only, and may not start shells, editors, pagers or other wrappers. A deny rule compared text, so a requested `*` slipped past it. Names are lowercase ASCII.
- **A malicious member and a stolen approver device (0.4.6).** A re-key could let one owner become another person and so beat the two-person rule. Now it needs a second owner. Sessions are shorter, members read less, and an owner can list and remove any passkey.
- **The agent side (0.4.8).** Go's default HTTP client re-sent the bearer token on a redirect. The clients now refuse redirects. A one-time worker token no longer enters the model's context.
- **The deployment (0.4.7).** The chart gained an egress NetworkPolicy with default deny, image digest pinning and resource limits. The documentation gained the accepted-risks list.
- **An attack review of the agent text (31 October).** Text that a requester types could fake the scope in a phone notification preview, and could carry instructions to an approver agent. Notifications now put the validated scope first. The tool descriptions and the skill label the agent's text as untrusted.

### Checks that run on every change

`go test -race`, `go vet`, `staticcheck`, `govulncheck`, gitleaks, 26 fuzz targets (20 seconds each), browser tests with a virtual passkey, and a chart install on a real kind cluster, including an upgrade. See [ci.md](ci.md).

## 9. Reporting a problem

Use GitHub private vulnerability reporting, as [SECURITY.md](../SECURITY.md) describes. Do not open a public issue for a vulnerability.
