# HTTP API, clients, audit and errors

Routes are registered in `internal/server/routes.go`. Handlers are in the files of the same package.

## 1. Conventions

- Bodies and answers are JSON. A request body is limited to 1 MiB.
- An error answer is `{"error": "<code>"}`. Some also have `message` (`agent_suspended`, `rate_limited`, `paused`
  and refusals such as `no_matching_rule` or `bad_ttl`). The codes are string literals in the handlers;
  there is no central list. Section 5 lists them.
- A 429 answer has `Retry-After: 60`, except `rate_limited` from the per-agent request limit, whose `Retry-After` is the
  seconds until the agent has a token again. Browser pages (`/invite`, `/signin/oidc`) show an HTML page for 429
  and the header `X-Aja-Error: <code>`.
- An unknown path under `/api/` gives 404 `not_found` (JSON).
- Agent routes need `Authorization: Bearer <token>`. Person routes need the session cookie and, for
  `POST`, `PUT` and `DELETE`, the header `X-Aja: 1` ([identity.md](identity.md) section 3).
- Security headers (middleware `securityHeaders`): `Content-Security-Policy: default-src 'self';
  script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'`.
  The web UI has no inline script and no inline style. All assets are embedded with `go:embed`.

## 2. Routes

### Requests

| Route | Caller | Purpose |
|---|---|---|
| `POST /api/requests`, `/api/k8s/requests`, `/api/aws/requests` | agent | Create a request |
| `GET /api/requests/{id}` | agent or person | State, and the credential when issued |
| `GET /api/requests/{id}/grant` | any while pending; later a session or the agent | The exact grant bytes |
| `POST /api/requests/{id}/approve` | person | Body: passkey assertion |
| `POST /api/requests/{id}/deny` | person | Body: passkey assertion over the deny challenge |
| `GET /api/agent/rules` | agent (a worker too) | The rules that cover this agent now: see below |
| `POST /api/agent/requests/{id}/cancel` | agent (a worker too) | Cancel the agent's own pending request: see below |
| `GET /api/agent/pending`, `POST /api/requests/{id}/agent-decision` | approver agent | [approvals.md](approvals.md) |
| `GET /api/inbox`, `GET /api/catalog` | person | Pending items (filters `agent`, `inst`, `since`, `until`); the policy catalogue |

`POST /api/agent/requests/{id}/cancel` (no body) cancels a request that is still `pending` and answers `{"state":"cancelled"}`.
Only the incarnation of the agent that made the request may cancel it; any other caller (another agent, or the same name
enrolled again) gets `404 not_found`, the same as for an id that does not exist. A request that is not pending answers
`409 not_pending` with a `message` and the `state`. An agent cannot end access that was already granted: it runs to its
`valid_before`. The request is cancelled with the reason `agent_cancelled` (the request's `error`, and the audit event
`cancelled` with `error` `agent_cancelled`). People see it as cancelled.

`GET /api/agent/rules` returns `{policy_version, rules: [...]}`: only the rules that cover the calling agent now (by
name, by `label:` entry using its current labels, by `*`, or `<supervisor>/*` for a worker), found by the matcher the
evaluator uses. A suspended or removed agent gets the same 401 as on the other agent endpoints. Each rule has `name`,
`decision` (`allow`: no approval needed, `approve`: a person approves). Deny rules are never listed (a refusal names the
rule, and its scope is not for every agent to read). `kind` (`ssh`, `k8s` or `aws`), the scope in that connector's terms (`ssh`: `hosts`, `logins`, `commands`, `full_shell`;
`k8s`: `cluster`, `namespaces`, `resources`, `verbs`, `names`; `aws`: `account`, `role`, `actions`, `resources`,
`regions`), `max_ttl_seconds` (the rule's maximum, held down by the connector's ceiling), `min_ttl_seconds` (SSH 60,
Kubernetes 600, AWS 900), `reason_pattern` and `reason_hint` when there are any, `approvals` (a number, for `approve`
rules) and `allow_uses_per_hour` (`allow` rules only: past it, or past `max_ttl_seconds`, the request falls through to
the approve rules and waits for a person). When several approve rules cover one target, the shortest maximum applies.
For a worker token the top level also has `charter_expires_at` (Unix seconds, when its team-lead permission ends); a
worker's access is also limited by its supervisor's rules.
Never in it: other agents' rules, approver names or teams, the policy text, labels, or anything about people.

SSH create body: `host`, `login`, `public_key` (one `ssh-ed25519` key, not a certificate), `ttl_seconds`,
`command` (optional), `reason`. Validation order, first failure wins: `unknown_host`, `login_not_allowed`,
`bad_public_key`, `bad_ttl`, `bad_command`, `bad_reason`. Then policy ([policy.md](policy.md), Evaluation).
Kubernetes and AWS validation: [connectors.md](connectors.md).

Every agent call may send `X-Aja-Client: aja/<version> (<goos>/<goarch>)`. The `aja` client always does. A request
summary has `agent_inst` for everyone, and `source_ip`, `source_peer` and `client` for admins only. `GET /api/standing` entries have `agent_inst` and `current`.

### Sign-in, people, passkeys

`POST /api/signin/begin`, `POST /api/signin/finish`, `POST /api/signout`, `GET /api/me`,
`GET|PUT|DELETE /api/me/notifications`, `POST /api/me/notifications/test`, `GET /api/people`,
`GET|POST /api/passkeys` (a second passkey is a pending addition: `{"state":"pending"}`), `POST /api/passkeys/begin`, `GET /api/passkeys/add-allowed`, `DELETE /api/passkeys/{credential_id}`, `POST /api/me/signout-all`,
`POST /api/register/begin`, `POST /api/register`, `GET /setup`,
`GET /invite`, `POST /api/invites/redeem/begin`, `POST /api/invites/redeem`, `GET|POST /api/invites`, `DELETE /api/invites/{name}`,
`GET /signin/oidc`, `GET /signin/oidc/callback`. See [identity.md](identity.md).

0.4.6, person security (owner routes need a passkey over the document, see [identity.md](identity.md) sections 2 and 3):

| Route | Who | Purpose |
|---|---|---|
| `POST /api/me/signout-all` | person | End every session of the caller |
| `GET|POST /api/people/{person}/signout[/decision-document]` | owner, passkey | End every session of that person (`ended`) |
| `GET /api/people/{person}/passkeys` | owner | Name, created, last used, credential id of each passkey |
| `GET .../passkeys/{id}/decision-document`, `POST .../passkeys/{id}/remove` | owner, passkey | Remove one passkey; ends the person's sessions |
| `GET .../rekey/decision-document`, `POST .../rekey` | owner, passkey | Ask for a re-key (pending; no link) |
| `GET /api/rekeys`, `DELETE /api/rekeys/{id}` | owner (all), person (own) | Pending re-keys (never a link); cancel one |
| `GET /api/rekeys/{id}/decision-document`, `POST .../approve` | owner other than the asker, or the person, passkey | Apply the re-key. An owner gets the invite link once; the person gets it by push |
| `GET /api/passkey-additions`, `DELETE /api/passkey-additions/{id}` | person (own), owner (all) | Pending passkey additions; cancel one |
| `GET /api/passkey-additions/{id}/decision-document`, `POST .../approve` | owner other than the person, passkey | Put a pending addition in force |
| `GET|POST /api/people/{person}/pause-flag/[decision-document|clear]` | admin, owner, passkey | A member may pause once more |

`GET /api/people` returns only the caller for a member (a person who may read the People text sees everybody; an owner
or admin also gets `pause_used`). `GET /api/catalog` returns, for a member, only the hosts, clusters and AWS accounts
named by a rule whose approver teams include them. `GET /api/audit` and its export return, for a member, only the
events whose `id` is a request or a policy proposal that the member approved, denied or may decide; `GET /api/inbox`, `GET /api/standing` and the grant by id of a decided request the
requests they may decide or decided (404 otherwise); `GET /api/policy`, `/api/policy/history` and `/api/policy/check` have the team
members and the owners and admins blanked in the model and no team sentences in the summary. Owners and
admins are unchanged. New error codes: `pause_used` 403, `addition_pending` 409, `addition_cooldown` 409, `rekey_pending` 409, `rekey_cooldown` 409, `needs_second_owner` 409, `needs_channel` 409, `cannot_apply` 409, `own_passkey`
403/409.

Registration bodies (`POST /api/register`, `POST /api/invites/redeem`, `POST /api/passkeys`): `token` (setup and
invite only), `name`, `client_data_json` and `attestation_object` (base64url, from `navigator.credentials.create`
over the challenge of the matching `.../begin` call), and optionally `transports`. `credential_id`, `public_key_spki`
and `alg` are no longer read: aja takes the id and key from the attestation and stores the authenticator's first signature
counter. Details and errors: [identity.md](identity.md).

### Site settings: webhooks

All routes need a session of an admin or above (403 `not_an_admin` otherwise). Every change needs a passkey
assertion in `assertion` (same fields as the agent remove body, plus `nonce`) over the SHA-256 of the document from
`GET /api/site/webhooks/decision-document`. The document binds the whole change: `action`, `name`, `rev` (existing
webhook), `format`, `enabled`, `events`, and `url_sha256` (SHA-256 of the exact URL) or `"url":"keep"`, plus a
server-issued single-use `nonce`. It never holds the URL. Query: `?action=add&name=&format=&enabled=&events=a,b&url_sha256=`,
`?action=change&id=[&name=&enabled=&events=&url_sha256=]` (absent fields keep their value), `?action=remove|test&id=`.
The server rebuilds the document from the request body, so a body that differs from what was signed gets 403
`passkey`. A nonce works once, for 5 minutes, for the person and the action it was issued for: a second use gets
403 `document_expired`.

- `GET /api/site/webhooks`: `webhooks` (id, name, format, `url_hint`, events, enabled, status `ok|failing|untested`,
  `last_ok_at`, `last_fail_at`, `last_code`), `config_webhooks` (read-only, from the config file), `allowed_hosts`,
  `max`.
- `POST /api/site/webhooks`: `{name, format (json|slack|loki), url, events?, enabled?, assertion}`. A `json` webhook
  answers once with `signing_secret`.
- `PUT /api/site/webhooks/{id}`: `{name?, url?, events?, enabled?, assertion}`. An absent or empty `url` keeps the
  stored URL. The format does not change (`format_fixed`).
- `DELETE /api/site/webhooks/{id}` with `{assertion}`.
- `POST /api/site/webhooks/check` with `{url}` (admin and above, no passkey): the same URL checks as add and change,
  and for a host name that is not in `site_webhook_allowed_hosts` it resolves the name and refuses when every address
  is private. Answer `{"ok":true}`, or the 400 code that add gives. It never connects to the URL and never returns or
  logs it. A name that does not resolve is not refused. At most 20 checks a minute per person (429 `rate_limited`).
  The page calls it before it asks for the passkey; add and change check again.
- `POST /api/site/webhooks/{id}/test` with `{assertion}`: sends one test event now. Answer `{ok, code?}`.

The URL is write-only. Refusals: `invalid_name`, `invalid_format`, `invalid_url`, `url_not_https`,
`blocked_address`, `invalid_events` (400); `name_taken`, `too_many_webhooks` (409); `passkey` (403); `not_found`.

### Agents

`/api/agents/...` routes: [identity.md](identity.md) section 5.

`GET /api/agents/{name}` gives an admin `labels` (always a list), `labels_source` (`config`, `join`, `owner` or
empty), `labels_rev` and `can_edit_labels` (true for an owner of an enrolled agent). `teams` and `rules` may have a
`label`: the label of the agent that the rule covers it by. `GET /api/catalog` has `labels` (admins, owners and policy approvers only): `[{"label","agents"}]`
for the labels some agent has now. `GET /api/policy/proposals` entries have `label_notes`: one sentence per rule of
the proposal that names a label, with who has the label now. `POST /api/agents/enroll` takes `labels`;
`GET /api/agents/enrollments` returns them. Change labels with `GET /api/agents/labels-document` and
`POST /api/agents/{name}/labels` (identity.md).

| Route | Caller | Purpose |
|---|---|---|
| `GET /api/agents?show=active\|inactive\|all` | person | The agent list for the Agents page. The default is `active`. Other values give 400 `bad_show` |
| `GET /api/attention` | person | `{"inbox":N,"agents":N,"rules":N,"site":N}`: what waits for this person |

Each agent in the list has `name`, `display_name`, `source` (`config`, `enrolled` or `worker`), `status`
(`state`, `reason`, `by`, `at`), `inactive`, `cause` and `href`. An admin also gets `last_seen` and `joined_at`.
An admin also gets `labels` (a sorted list, left out when empty). A helper agent has `charter`. The answer has `show`, `counts` (`active`, `inactive`) and `inactive_days`.
`status.state` is `active`, `suspended`, `removed` or `ended`. `cause` is empty for an active agent. It is
`person`, `inactivity`, `removed`, `charter_expired` or `charter_revoked` for an inactive agent.

### Agent pools

`/api/pools/...`: [identity.md](identity.md) section 8.

| Route | Caller | Purpose |
|---|---|---|
| `GET /api/pools/challenge?pool=` | public (per-IP limit) | A single-use join nonce |
| `POST /api/pools/join` | public (fleet key + agent key signatures) | Join a pool. Answers `name`, `agent_inst`, `pool`, `labels`, `expires_at` |
| `GET /api/pools` | admin | The pools with `live`, `joins_last_hour`, `key` (id, source, `can_export`), `rules`, `can_manage` |
| `GET /api/pools/{name}` | admin | One pool, its `agents` and its 20 `recent_joins` |
| `GET /api/pools/document?action=…` | admin | The bytes to sign, with a nonce |
| `GET /api/pools/label-rules?labels=a,b` | admin | The rules that cover those labels |
| `POST /api/pools` | admin, passkey | Create (`name`, `labels`, `allowed_labels`, limits, `key`: `generate` or `external` + `public_key`) |
| `PUT /api/pools/{name}` | admin, passkey | Change labels and limits |
| `POST /api/pools/{name}/key` | admin, passkey | Replace the fleet key (`key`, `public_key`) |
| `POST /api/pools/{name}/export` | admin, passkey | The key file as a download |
| `POST /api/pools/{name}/revoke` | admin, passkey | No new joins |
| `POST /api/pools/{name}/remove-agents` | admin, passkey | Remove every agent of the pool. Answers `removed` |
| `POST /api/pools/{name}/delete` | admin, passkey | Delete a revoked pool with no agents. Answers `deleted`. `409 pool_not_revoked`, `409 pool_has_agents` (+ `count`). The name stays reserved. `GET /api/pools/{name}` of a deleted pool answers `410 pool_deleted`; `GET /api/pools` has `deleted` (a count) |

`GET /api/agents` and `GET /api/agents/{name}` have `pool` and `joined_via` (`pool`) for a pool agent; `GET /api/audit` and
its export take `pool`. Pool errors: `bad_nonce`, `bad_signature`, `wrong_server`, `pool_revoked`, `pool_expired`,
`pool_full`, `pool_rate_limited`, `label_not_allowed`, `key_taken`, `no_private_key`, `bad_public_key`, `bad_labels`,
`bad_max_agents`, `bad_joins_per_hour`, `bad_lifetime`, `bad_inactive_days`, `bad_expiry`, `too_many_pools`, `name_taken`.

### Pause

`GET /api/pause`, `GET /api/pause/decision-document`, `POST /api/pause` and `POST /api/pause/resume`:
the emergency pause of all new requests, see [identity.md](identity.md) section 5. An owner or admin may pause freely;
a member once, then 403 `pause_used` (audited as `site_pause_refused`) until an owner or admin clears the flag. `GET /api/pause`
has `can_pause`. While paused,
every route that makes a request, a charter, a helper agent or a join request, and every approval,
answers 409 `paused`.

### SSH CA rotation

The CA signs with one key. A rotation adds a second key, then moves the signing to it, with no outage. The code is
`internal/server/carotation.go`. The phase is in the state file (`ca_rotation`; absent means `steady`).

- `GET /api/ca` (owner or admin): `phase` (`steady`, `staged`, `switched`), `source` (`generated` or `configured`),
  `current`, `next` (staged), `retiring` (switched), `staged_at`, `switch_after`, `switched_at`, `retire_at`,
  `min_staged_seconds`, `can_change`, `next_key_configured` (configured CA, steady), `config_swap_needed` (configured CA,
  switched). Fingerprints and times only.
- `GET /api/ca/decision-document?action=stage|switch|cancel` (owner): the document the passkey signs:
  `{"action":"ca_stage","current":FP,"next":FP|"new","nonce":N}`. The nonce is one-shot and lives 5 minutes. A step that
  cannot run now is refused here with the codes below.
- `POST /api/ca/stage`, `POST /api/ca/switch`, `POST /api/ca/cancel` (owner, session, `X-Aja`, passkey assertion).
  Refusals: 409 `not_steady`, `not_staged`, `no_next_key`, `next_key_unusable`, `next_key_is_current`, `too_early`
  (with `ready_at`); 403 `not_an_owner`, `passkey`.
- Switch is refused until the rotation has been staged for `ca_rotation.min_staged` (default 24 h).
- `GET /ca.pub` (public): the key that signs first, then the next key (staged) or the retiring key (switched), one
  line each.
- The retiring key leaves `/ca.pub` at `retire_at`: the switch time plus the SSH TTL ceiling plus one hour. A configured
  CA also needs the running config to name the new key as `ca_key_file`. Then aja writes `ca_rotation_completed`.
- Pins are a set. A start refuses any key that is not the key in use, the staged next key or the retiring key.
  `aja keys repin --kind ssh_ca` drops a rotation.

### Policy

| Route | Purpose |
|---|---|
| `GET /api/policy` | Current policy text and version |
| `POST /api/policy/check` | Compile a draft and run the role checks |
| `POST /api/policy/proposals` | Create a proposal (`base_version`, text, summary of 1 to 200 characters) |
| `GET /api/policy/proposals`, `GET /api/policy/proposals/{id}/grant` | List; the document to sign |
| `POST /api/policy/proposals/{id}/approve`, `.../deny` | Passkey decision |
| `GET /api/policy/history`, `GET /api/policy/history/{n}` | Versions |

### Standing approvals and charters

`GET /api/standing`, `POST /api/standing/{id}/revoke`, `POST|GET /api/charters`,
`GET /api/charters/{id}`, `.../document`, `.../rules`, `POST .../approve`, `.../deny`, `.../revoke`,
`POST /api/charters/{id}/workers`. See [approvals.md](approvals.md).

### Audit

`GET /api/audit` needs a session. Filters: `event` (repeatable), `agent`, `person`, `kind`, `cluster`,
`id`, `inst` (an agent incarnation, [identity.md](identity.md) section 7), `q` (substring), `since`, `until` (RFC 3339), `limit` (default 100, at most 500), `before` (`seq`).
The answer is `{events: [...with seq], next_before, skipped}`, newest first. `seq` is the zero-based line
number at read time. Malformed lines are skipped and counted. `GET /api/audit/export` takes the same
filters plus `format=jsonl` (default) or `csv`, at most 10000 rows. CSV cells that begin with a formula
character are escaped (`csvSafe`). A member gets no `ip`, `peer` or `client` in the events, and `q` does not search
them. The CSV has the columns `agent_inst`, `ip`, `client`, `peer` at the end (empty for members). `GET /api/inbox` also takes `agent` and `inst`.

### Report

`GET /api/report?from=&to=` needs a session of an owner or an admin (a member gets 403 `not_an_admin`). The window is
`[from, to)`. `from` and `to` are RFC 3339 times or dates (`YYYY-MM-DD`, server local time; a date `to` is the start of the
day after, so the whole day is in the window). With neither, the window is the last 7 days. With only `from`, it runs to
now. With only `to`, it is the 7 days before it. A window that is not positive, or longer than 366 days, is 400
`bad_window`. The answer has `generated_at`, `window`, `granted` (`total`, `total_seconds` and `rows` by agent and target,
most grants first, each with `approvers`), `approvers` (`person`, `approvals`, `denials`), `alive` (`grants`, `standing`,
`charters`: the state now, not in the window), `refusals` (`total` and `rows` by `code` and `agent`, with the counts of
`refusals_coalesced` summaries added), `changes` (`counts` by group, `items`, `truncated` at 1000), `first_time` (agent and
target pairs with their first grant in the whole log inside the window) and `scan` (`lines`, `skipped`). A grant is an
`approved`, `auto_approved` or `standing_used` event; its time is the TTL. `GET /api/report/export?from=&to=&format=csv|json`
is the same data as a download (CSV by default, one table with a `section` column; cells that start with a formula
character are escaped). The audit log is read as a stream and only the window is decoded, so a large log costs time, not
memory. `GET /report` is the page (403 for a member).

### Client download

| Route | Caller | Purpose |
|---|---|---|
| `GET /download/aja` | any | The running binary (the server and the agent client). `application/octet-stream`, `Content-Disposition: attachment; filename=aja` |
| `GET /download/aja.sha256` | any | The SHA-256 in `sha256sum` format: `<hex>  aja` |
| `GET /download/aja?os=&arch=` | any | The client for `os` (`linux`, `darwin`) and `arch` (`amd64`, `arm64`); `/download/aja.sha256` takes the same query. Another value is 400 with the valid values. A platform without a file is 404. Without a query, the server's own binary |
| `GET /download/install.sh` | any | A POSIX `sh` script. It finds the system with `uname`, downloads the client and its checksum from the `public_url`, refuses a wrong checksum and installs `DIR/aja` (default `.`). It never uses `sudo` |

No session or token is needed. Both responses carry `X-Aja-Platform` (`<GOOS>/<GOARCH>`) and `X-Aja-Version`.
The server opens and hashes its executable once at start and serves that same file, so the hash always
matches the bytes. The clients of `?os=&arch=` are the files `aja-<os>-<arch>` in `/clients` (`AJA_CLIENTS_DIR`) of the image, checked against `SHA256SUMS` at start; the map of the four platforms is the only way to a file, so no path comes from the query. The unsigned macOS binary runs when `curl` fetched it (no quarantine flag); a browser download is blocked by Gatekeeper. The no-query binary runs only on the platform that the header names. Any other path under
`/download/` is 404. Verify with `sha256sum -c`.

### Health and metrics

| Route | Caller | Purpose |
|---|---|---|
| `GET /healthz` | any | Liveness. 200 `{"status":"ok"}` while the HTTP server answers. It takes no lock and reads no file |
| `GET /readyz` | any | Readiness. 200 when the state is loaded, the policy is compiled, the state directory is writable (a write, rename and remove of a small file, at most every 10 s, under 2 s) and the audit log opens for append. Else 503 `{"status":"not_ready","reasons":[...]}` with `state_not_loaded`, `policy_not_compiled`, `state_dir_not_writable`, `audit_log_not_writable` |
| `GET /metrics` | scraper | Prometheus text. 404 when `metrics.enabled` is off. 403 when the address or the bearer token fails (the address is the TCP peer, never `X-Forwarded-For`) |

`/healthz` and `/readyz` need no session, are not rate limited and show no path or version. For deployers, see
`/docs/monitoring`.

### Pages

`/` (inbox), `/r/{id}` (request), `/charters/{id}`, `/access/proposal/{id}`, `/agents`,
`/agents/{name}` (`?inst=` names a removed incarnation), `/teams`, `/rules`, `/settings` (your settings),
`/site` (site settings, admin or owner; 403 for a member), `/report` (admin or owner; 403 for a member), `/history`, `/signin`, `/setup`, `/invite`, `/docs` and
`/docs/{slug}` (served from `docs_templates.html`), `/skills` and `/skills/aja/SKILL.md` (agent skill,
from `internal/server/skills/`), `/manifest.webmanifest`. Old paths redirect.

## 3. Audit events

The file `audit_file` has one `AuditEvent` per line (`internal/server/audit.go`). Fields: `time` (RFC 3339),
`event`, `id`, `agent`, `agent_inst`, `person_inst`, `kind`, `cluster`, `namespace`, `rules`, `aws` (account, role, actions, resources,
regions, role ARN, session name, access key id; no secret), `host`, `login`, `principal`, `command`,
`ttl_seconds`, `person`, `credential_name`, `error`, `rule`, `policy_version`, `count`, `via_charter`, `ip`, `peer`, `client`,
`token_fingerprint`, `labels`, `labels_old`, `pool`, `via`, `fleet_key`, `approval` (`request_id`, `kind`, `expires_at`, `approver_groups`, `approver_agents`,
`links`). Webhooks forward events from the same publisher (`webhooks.go`).

Events: `requested`, `approved`, `denied`, `auto_approved`, `issued`, `issue_failed`, `cleaned`,
`revoke_unsupported`, `request_refused`, `refusals_coalesced`, `agent_decision_refused`, `charter_refused`, `worker_refused`, `auth_failed`, `cancelled`, `signed_in`, `oidc_link_missing`, `passkey_registered`,
`passkey_added`, `passkey_removed`, `passkey_addition_requested`, `passkey_addition_cancelled`, `rekey_requested`, `rekey_cancelled`, `person_rekeyed`, `sessions_ended`, `pause_flag_cleared`, `site_pause_refused`, `invite_created`, `invite_redeemed`, `invite_cancelled`,
`policy_applied`, `proposal_approval_recorded`, `proposal_denied`, `agent_enroll_requested`,
`agent_enrolled`, `agent_enroll_denied`, `agent_suspended`, `agent_resumed`, `agent_removed`,
`agent_renamed`, `agent_labels_changed`, `pool_created`, `pool_updated`, `pool_key_exported`, `pool_key_rotated`, `pool_revoked`, `pool_agents_removed`, `passkey_counter_replayed`, `passkey_counter_regressed`, `site_paused`, `site_resumed`, `ca_rotation_staged`, `ca_rotation_switched`, `ca_rotation_cancelled`, `ca_rotation_completed` (with `fingerprint` and `old_fingerprint`), `charter_requested`, `charter_revoked`, `charter_expired`, `worker_created`,
`workers_revoked`, `standing_used`, `notify_set`, `notify_cleared`, `owner_recovery_enabled`, `site_webhook_added`,
`site_webhook_changed`, `site_webhook_removed`, `site_webhook_tested` (these carry `webhook`: `name` and `format`,
never the URL).

`cancelled` is one event per request that ends without a decision. It carries the request `id`, `agent`, `agent_inst`,
`pool` (a pool agent), `labels`, and `error`, the reason: `policy_changed` (a new policy version, or a change of the
agent's labels), `agent_suspended`, `agent_removed` (also a pool agent removed), `charter_ended` (a charter that was
revoked or expired ended its workers' requests), and `agent_cancelled` (the agent cancelled it). A request is audited
once even when two paths reach it.

`request_refused` also records the per-agent limits (`error` `too_many_open_requests` or `rate_limited`), and the
refusal of an unknown host, cluster, account or role. A refusal is written once a minute for each agent, incarnation,
code and target (the host, login, command, cluster, namespace, rules or AWS scope). The ones left out are counted:
when the minute ends, aja writes one `refusals_coalesced` event with the same fields, `count` (how many were left out),
`error` (the code) and `reason` (the event that was coalesced). `agent_decision_refused` (an agent that tried to
decide what it may not: `not_an_approver`, `self_approval`, `bad_signature`, `aws_needs_passkey`,
`operator_needs_passkey`, ...), `charter_refused`, `worker_refused` and `auth_failed` (an agent token that is not valid;
keyed by the client network, IPv6 /64 or IPv4 address, at most 60 new networks a minute, the rest in one global
`refusals_coalesced` without an address; a webhook gets it only when its `events` list names it;
the token is never written) are coalesced the same way. At most 2048 keys are live; over that, an agent's refusals
are counted in one overflow bucket for that agent and code, whose summary has no target fields, only `count`.

A supervisor may have 5 charters that wait for a decision. The sixth is refused with 429 `too_many_open_charters`. A
charter that nobody decided is `lapsed`, and aja deletes it one hour after the end of its approval window.

`POST /api/agents/enroll` (public) takes `token`, the token itself, next to `token_sha256`. aja checks the hash
(`token_required`, `token_mismatch`, 400) and does not store the token. A name or a token that cannot be used is
one answer: 409 `not_available` (a retired name too), so the endpoint does not say which of the two is in use.

Never write a secret, token, assertion or sealed value to the audit file.

## 4. Clients

The commands of `aja` and the MCP tools are described in the in-app docs (`/docs/command-line`). The code is in
`cmd/aja` (usage text: `cmd/aja/help.go`) and `internal/mcp/mcp.go` (tools are registered there and in `pool.go`).
Keep the in-app page in step with `help.go` and the tool list when you change either.

## 5. Error codes

HTTP status is 400 unless the table says otherwise.

| Group | Codes |
|---|---|
| Generic | `bad_request`, `not_found` 404, `internal` 500, `unavailable` 503, `rate_limited` 429, `too_many_requests` 429, `too_many_pending` 429, `too_many_open_requests` 429, `too_many_open_charters` 429 |
| Authentication | `unauthorized` 401, `agent_suspended` 401, `unauthenticated` 401, `session_required` 401, `csrf` 403, `reauth_required` 403, `bad_nonce` 403, `unknown_credential` 403, `bad_signature` 403, `bad_token` 403, `bad_invite` 403, `bootstrap_closed` 403, `not_your_passkey` 403, `passkey` 403, `passkey_counter` 403, `passkey_counter_suspect` 403, `operator_needs_passkey` 403, `aws_needs_passkey` 403, `unknown_entity` 403, `oidc_state_invalid`, `oidc_token_invalid` 401 |
| Role | `not_an_owner`, `not_an_admin`, `not_an_approver`, `not_a_policy_approver`, `not_a_supervisor`, `not_in_rule`, `self_approval`, `own_proposal`, `no_charter`, `outside_charter`, `exceeds_supervisor` (all 403) |
| Passkey check | `not_pending`, `unknown_credential`, `bad_client_data`, `challenge_mismatch`, `bad_origin`, `bad_rp_id`, `user_not_verified`, `bad_signature` |
| SSH | `unknown_host`, `login_not_allowed`, `bad_public_key`, `bad_ttl`, `bad_command`, `bad_reason` |
| Kubernetes | `unknown_cluster` 404, `namespace_not_allowed`, `resource_not_allowed`, `verb_not_allowed`, `bad_names`, `names_required`, `bad_ttl`, `bad_request` (a `*` in a verb or a resource); failure `k8s_error` |
| AWS | `unknown_account_or_role` 404, `bad_actions`, `bad_resources`, `bad_regions`, `bad_ttl`, `bad_reason`, `bad_recipient_key`, `agent_not_allowed` 403, `aws_denied_service`, `action_not_allowed`, `resource_not_allowed`; failures `aws_error`, `aws_sts_error`, `forbidden_by_connector`, `invalid_params`, `plan_mismatch` |
| Policy | `denied_by_policy` 403, `no_matching_rule`, `reason_format`, `bad_ttl`, `unknown_rule`, `standing_not_supported`, `allow_not_supported_in_operator_mode` 403, `bad_standing`, `policy_changed` 409, `exceeds_connector`, `broad_command`, `deny_commands`, `wildcard_not_allowed`, `bad_name_chars` (compile) |
| State 409 | `paused`, `already_paused`, `not_paused`, `not_pending`, `stale`, `already_approved`, `already_suspended`, `not_suspended`, `config_agent`, `duplicate_credential`, `duplicate_name`, `name_taken`, `token_taken`, `not_available`, `last_passkey`, `legacy_grant`, `needs_owner_invite`, `no_channel`, `not_active`, `person_has_passkeys`, `too_many_workers`, `worker_exists` |
| Validation | `bad_approver_key`, `bad_date`, `bad_description`, `bad_name`, `bad_token_sha256`, `token_required`, `token_mismatch`, `display_name`, `reason` |

Passkey verification (`internal/passkey`) requires: user presence and user verification; the challenge
equal to the expected value; the origin from `public_url`; the RP ID hash from `rp_id`; a valid signature.
A failed request ends in state `failed` with `fail_error` `issue_failed`, `aws_error` or `k8s_error`.

To list the codes from the source, run
`grep -rhoE 'writeError\(w, http\.[A-Za-z]+, "[a-z_0-9]+"' internal/server`.
