# Approvals: implementation notes

The limits and the use of allow rules, standing approvals, agent approvals and charters are described for
deployers in the in-app docs (`/docs/approvals`, `/docs/approver-agents`, `/docs/notifications-and-webhooks`). This page has the
routes, the check orders and the storage that only contributors need.

AWS requests use none of these. They always need a passkey (`aws_needs_passkey`). Operator-mode
Kubernetes requests also always need a passkey.

## 1. Allow rules (pre-approval)

An `allow` rule approves a request at once. A person approved the policy that contains the rule.

Compile rules (`internal/policy/schema.go`; for deployers, see `/docs/approvals`):

- `max_ttl` is required and at most 1800 s (`exceeds_allow_ceiling`). The connector ceiling also applies.
- `approvers` and `approvals` are not allowed (`not_allowed_in_allow`). `notify` (default true) is allowed
  only here (`only_in_allow`).
- `too_broad` is an error for an `ssh` block with empty `commands` or with `full_shell`, for a `k8s` block
  with a verb outside `get`, `list`, `watch`, and for every `aws` block.
- `reason_pattern` applies. A reason mismatch makes the rule not qualify.

Evaluation order: [policy.md](policy.md), Evaluation. A rule qualifies only if the agent used allow rules
fewer than 20 times in the last hour (`AllowUsesPerHour`). `allowUsesLocked` counts the requests and `allowMu`
serialises count and insert. The agent name `*` matches configured agents, not workers.

Server behavior: the request is created `approved` and issued at once. The grant gets `decision: "allow"`
and `allow_rule`. The digest is computed again from the final bytes. The answer is 201 with `id`,
`approve_url`, `state`, `allow_rule`. The audit event is `auto_approved` (rule, policy version). If the
policy version changed meanwhile, the answer is 409 `policy_changed`.

On an operator-mode cluster, allow and standing are off, because only a person approves there. A request that
an allow rule matches gets 403 `allow_not_supported_in_operator_mode` (the answer also has `rule` and a `message`).
aja creates no request, and the audit log has a `request_refused` event. A policy owner must add an approve rule
for that scope.

## 2. Standing approvals

A person can approve a request and also approve the same scope for 1, 4 or 8 hours (3600, 14400, 28800 s).
Later identical requests of the same agent are approved without a tap.

Create: `POST /api/requests/{id}/approve` with the assertion fields plus `standing_seconds` (0 or absent
means none). The passkey signs `SHA-256("aja-poc standing v1" || 0x00 || grant digest || uint64 big-endian
standing_seconds)`. Checks before verification: `standing_seconds` on a deny gives `bad_request`; a value
outside the three allowed gives `bad_standing`; an operator-mode or AWS request gives
`standing_not_supported`.

aja creates the standing approval only if this approval completes the request and every requirement needs
exactly one approval. Otherwise it creates none and gives no error (the answer has no `standing_id`). If the
agent already has 10 active standing approvals (`maxStandingPerAgent`), the approval still succeeds and the
answer has `standing_limit: "too_many_standing"` with status 200.

Record (state file): `id` (`std_` plus 26 base32), `agent`, `kind` (`ssh` or `k8s`), `scope` (SSH: `host`,
`login`, `command`; Kubernetes: `cluster`, `namespace`, `rules`), `max_ttl_seconds` (the TTL of that request),
`rules` (requirement rule names in file order), `policy_version`, `approved_by` (`person`, `passkey`),
`created_at`, `expires_at`, `uses`.

Match (`standingMatches`, only when evaluation did not give `allow`, only for SSH and direct Kubernetes):
same agent and kind, scope JSON identical byte for byte, TTL not above `max_ttl_seconds`, policy version
equal to the current version, identical ordered rule names, not revoked or expired. A match sets
`decision: "standing"` and `standing_id`, approves and issues at once, and audits `standing_used`.
Standing use has no limit of its own. The per-agent request limits still apply to the request that a standing approval matches.

End of a standing approval:

- `POST /api/standing/{id}/revoke` (session). The person must be in an approver team of one of its rules in
  the current policy (`not_an_approver`). Audit `standing_revoked`.
- A policy apply removes a standing approval only when the apply changes what it was approved under (see "What an apply
  ends" below). Audit `standing_revoked`, error `policy_changed: <what differed>`.
- Suspending or removing the agent removes its standing approvals (error `agent_suspended`).
- The sweeper (every 30 s) deletes expired ones (audit `standing_expired`).

`GET /api/standing` lists them (`can_revoke` included), sorted by `expires_at`, then `id`. Revoking does
not cut access that aja already issued.

## 3. Agent approvals

An agent can approve or deny another agent's request when policy names it as an approver.

Setup:

1. Give the agent an `approver_key` in configuration or at enrollment (types: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `sk-ssh-ed25519@openssh.com`).
2. Name the agent in the `agents` list of an approver group. The compiler refuses a group agent with no
   `approver_key` (`agent_cannot_approve`) and any group agent in `settings.policy_approvers`
   (`agents_cannot_approve_policy`). The approver identity is `agent:<name>`.

Routes:

- `GET /api/agent/pending` returns, sorted by `id`, `id`, `agent`, `kind`, `created_at`,
  `approval_expires_at`, `requirements` (`rule`, `approvers`, `approvals`, `have`), `grant_b64`, and `charter`
  for a worker request. It omits the caller's own requests, non-pending and legacy requests, all AWS
  requests, and requests where the caller is not eligible. Workers get 403 `not_an_approver`.
- `POST /api/requests/{id}/agent-decision` with `{"decision": "approve"|"deny", "signature": <base64 of
  ssh.Marshal(ssh.Signature)>}`. The signed message is
  `"aja-poc agent-decision v1" || 0x00 || decision word || 0x00 || SHA-256(stored grant bytes)`.

Check order in `handleAgentDecision`:

1. 401 `unauthorized` or `agent_suspended`. A worker gets 403 `not_an_approver`.
2. 400 `bad_request`.
3. 404 `not_found`; 409 `not_pending`.
4. 403 `self_approval`; 403 `operator_needs_passkey`; 403 `aws_needs_passkey`.
5. 403 `not_an_approver` (or, for a supervisor's own worker, the charter codes in section 4).
6. 403 `bad_signature`.
7. Checks 3 to 5 again under the lock. For an approval: 409 `already_approved`.

The server applies the decision as person `agent:<name>` with no standing approval. An approval from an agent
that is later suspended or removed stops counting. An agent deny is final. The audit shows the agent as
person and credential name.

MCP (`aja mcp`): the approver tools exist only if `AJA_APPROVER_PUBKEY` and `SSH_AUTH_SOCK` are set. The key
must be in the SSH agent (`approver_key_not_in_agent`). `aja_pending_approvals` prints, for each item, the
validated scope first and then the text typed by the requesting agent, quoted and labeled untrusted, and the
first 16 hex characters of the grant digest that it computed itself. `aja_decide` needs `id`, `decision`
and that `digest`. If the digest differs from the digest of the grant that the server returns, it refuses
(`grant_changed`).

## 4. Charters, workers and supervisors

A supervisor agent (one with an `approver_key`) asks a person to approve a charter. A charter lets the
supervisor start worker agents and approve their requests inside a set of rules.

Charter document (exact bytes stored): `version` `aja-poc/charter/1`, `id` (`chr_` plus 26 base32),
`supervisor`, `rules`, `max_workers`, `created_at`, `expires_at`, `policy_version`, `reason`.
`expires_at` is `created_at` plus `hours` times 3600, counted from the request time. States: `pending`,
`active`, `denied`, `revoked`, `expired`.

Create: `POST /api/charters` (supervisor token), body `rules`, `max_workers` (1 to 100), `hours` (1 to 24),
`reason`. Refusals: 403 `not_a_supervisor` (a worker or an agent with no key); 400 `bad_request`,
`bad_reason`, `unknown_rule` (the rule must exist and must be an `approve` rule); 403 `not_in_rule` (the
supervisor must be named in the rule, or the rule uses `*`). The answer is 201 `{id, state: "pending"}`.
Audit `charter_requested`. aja notifies the members of `settings.policy_approvers`.

Decide: `POST /api/charters/{id}/approve` or `/deny` (session, `X-Aja: 1`, passkey assertion). The approve
challenge is `SHA-256("aja-poc charter v1" || 0x00 || SHA-256(charter bytes))`. The deny challenge is the
deny challenge of the charter digest. The person must be a member of a `settings.policy_approvers` group
(`not_an_approver`) and must own the passkey (`not_your_passkey`). One approval is enough. The approval
window is 3600 s from `created_at`; later decisions give 409 `not_pending`. A charter that nobody decided
becomes `lapsed`. aja deletes it one hour after the end of its approval window.

Read: `GET /api/charters` (session: all; supervisor token: own), `GET /api/charters/{id}`, `.../document`
(exact bytes; session or the supervisor), `.../rules` (rule names with a sentence).

Revoke: `POST /api/charters/{id}/revoke` by a policy approver (session) or by the supervisor, from `pending`
or `active`. A policy apply revokes a pending or active charter only when the apply changes one of its rules (`revoked_by`
`policy_changed`; the audit event says what differed).
The sweeper marks charters `expired` (audit `charter_expired`).

When a charter ends, `endCharterLocked` cancels the pending requests of its workers (reason
`charter_revoked` or `charter_expired`), revokes issued Kubernetes access (state `failed` with the reason, audit
`revoked`, objects deleted), revokes issued AWS sessions,
and lets SSH certificates run out. Worker tokens stop working at once, because `workerForToken` needs an
active, unexpired charter.

Workers: `POST /api/charters/{id}/workers` (supervisor token), body `{name}`. The response is 201
`{agent: "<supervisor>/<name>", token, expires_at}`. The token is 32 random bytes in base64url; aja stores
only its SHA-256. Refusals: 409 `not_active`, `worker_exists`, `too_many_workers` (counts all workers ever
created on the charter). Audit `worker_created`. A worker cannot create charters or workers, cannot approve,
and `*` in an `approve` or `allow` rule does not cover it. A rule must name `<supervisor>/*`.

Supervisor approval of a worker request (`charterApprovalOK`), for approve and deny. Checks in order:

1. AWS request: 403 `aws_needs_passkey`.
2. No active, unexpired charter of this supervisor that contains the worker: 403 `no_charter`.
3. A requirement rule is not in the charter: 403 `outside_charter`.
4. Evaluate the same request as the supervisor. If that fails or lacks a requirement rule: 403
   `exceeds_supervisor`. An `allow` result passes.
5. Request time plus TTL is after the charter expiry: 403 `outside_charter`.

The approval is recorded with `via_charter` and counts as one approval for each requirement whose rule is in
the charter. A rule that needs two approvals still needs a second distinct approver. Uncovered worker
requests stay pending for people.

MCP tools: `aja_request_charter`, `aja_create_worker`, `aja_revoke_charter` (approver environment only).

## What an apply ends

An apply of any of the three texts no longer ends everything that is waiting. `reconcileAfterApply`
(`internal/server/reeval.go`) runs after the new model is installed. It evaluates each waiting request, standing
approval and charter again under the new model. The item stays only when the result is identical to the one it was
requested or approved under. If anything differs, or the two results cannot be compared, the item ends as before.
Issued access is never changed.

The comparison, for a waiting request or a standing approval:

- The decision is still "approve". An error (deny, no matching rule, bad TTL, reason format) or an "allow" decision is
  a difference.
- The requirement rules are the same rules in the same order, each with the same number of approvals and the same
  `max_ttl`.
- The people who may approve each rule are the same, and the approver entries are the same. A standing approval needs
  exactly the same people. A waiting request also stays when the people are fewer. More or other people, or other
  entries (even entries that name the same people), are a difference.
- The targets each rule reaches are the same before and after: the set of hosts, clusters or accounts its patterns
  match in the old and in the new Targets text, so a host that joins a pattern is a difference too. Each of them is
  still present and equal in every field, so its ceiling is the same. The connector TTL limits are unchanged.
- The `approval_window` and the two-person rule are unchanged.
- A waiting request also needs the same agent labels. For a standing approval, the reason pattern and hint of each of
  its rules (its own, else the default) must be unchanged; it is evaluated without a reason, because a later request
  brings its own.

For a charter, each rule of the charter must be defined the same (the description and the notify flag excepted), have
the same approver people and the same effective reason pattern, and every target the rule can reach must be unchanged.

An item that stays gets the new model version. Of the approvals on a kept waiting request, aja keeps those whose person
is still eligible under the new People text. If that leaves too few, the request keeps waiting. A request, standing
approval or charter that does not stay ends with the same events as before. Its audit `error` (or, for a charter,
`credential_name`) is `policy_changed: <what differed>`. The stored `cancel_reason` and `revoked_by` stay
`policy_changed`. The assertions of an operator-mode request are dropped with their approvals. Audit `kept_after_policy_change`: one event per kept item when there are 20 or fewer, in sorted id order, then one summary event with the counts and the number of approvals dropped.

## 5. Notification content

ntfy targets: the personal channels of eligible persons (host must be in
`allowed_hosts`), without duplicates. There is no shared channel (removed in 0.3.24). A channel on a host that is not in `allowed_hosts` is ignored, and aja logs a warning at start. "ntfy: nobody to notify" gives `no_channel` and `host_not_allowed` counts. When you upgrade from 0.3, add the host of the old `ntfy.url` to `ntfy.allowed_hosts`. Agents never receive notifications. The timeout is 5 s. Errors are
logged without the URL, because the topic is a secret. Headers: `Title`, `Click`, `Priority`, `Tags`, and
`Authorization` when a token exists.

| Event | Title | Priority | Click |
|---|---|---|---|
| Approval needed | `aja: approval needed` | high | `/r/<id>` |
| Pre-approved | `aja: pre-approved` | low | `/r/<id>` |
| Decided by agent | `aja: decided by agent` | low | `/r/<id>` |
| Charter requested | `aja: charter requested` | high | `/charters/<id>` |
| Standing approval used | none | none | none |

The body starts with the validated scope. Text typed by the agent comes last: the command in quotes and cut to
80 characters, names in quotes and cut to 60, then `Reason: ...` only for approval-needed messages. The
duration is the TTL rounded up to whole minutes, at least 1.

Webhooks (`webhooks.go`): `json` sends the audit event with headers `X-Aja-Timestamp`, `X-Aja-Event-Id` (same
on retries) and `X-Aja-Signature: sha256=` plus HMAC-SHA256 of `timestamp + "." + body`. `slack` sends
`{"text": ...}`; backtick, `*`, `_` and `~` in the command become spaces, and `&`, `<`, `>` are escaped. `loki`
sends a stream with labels `app=aja`, `event`, `kind` and the hook labels. The URL must be HTTPS unless
`insecure`. Each hook has a queue of 1000 events, a 5 s timeout and 5 attempts with delays of 1, 2, 4 and 8 s
for network errors, 5xx and 429.

Webhooks set in Site settings (`site_webhooks.go`, `site_webhook_guard.go`) use the same dispatcher. The server
builds the dispatcher once, from the config. `replaceSite` then swaps the UI hooks under the write lock of `sendMu`
(the lock `publish` holds for reading). A hook with the same id, format and URL keeps its queue and worker, and a
rename or an event edit is applied to it in place. Turning a hook off drops what is still queued.
A removed or changed hook is retired: its queue closes, its worker skips what is queued and does not retry, and the
request on the wire finishes. After `stop`, `replaceSite` does nothing. A UI hook has its own HTTP client: no proxy,
no redirects, and a `net.Dialer.Control` that refuses blocked addresses on the IP that is dialed (a host in
`site_webhook_allowed_hosts` uses a client without that check). The result of each delivery (time and a short code,
never a body or a URL) is kept in memory for the page and for the attention count.
