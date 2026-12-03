# Identity: people, agents and sessions

## 1. Principals

| Principal | Credential | Where checked |
|---|---|---|
| Agent | Bearer token. aja stores only the SHA-256 (64 lowercase hex characters). | `agentForToken` in `internal/server/register.go` |
| Person | Passkey (WebAuthn), or OIDC sign-in, then a session cookie | `internal/server/signin.go`, `oidc.go` |
| Public caller | None | Setup, invite, enrollment, sign-in, pool join, `/r/{id}` and its grant while the request is pending, the `/charters/{id}` page (the document needs a session or the supervisor), `/docs`, `/skills`, `/ca.pub`, `/download/aja` |

The approval link `/r/{id}` and `GET /api/requests/{id}/grant` need no session while the request is pending. Anyone who holds the link sees the request scope: agent, host, login, command, reason and TTL. Send the link only to the approvers. A decided grant needs a session or the token of the agent.

An agent token is compared in constant time. The order is: configured agents, enrolled agents,
worker tokens. A suspended agent gets 401 `agent_suspended`. A bad token gets 401 `unauthorized`.
A person-only route called with a bearer token and no session gives 401 `session_required`.

## 2. Passkey sign-in

1. The browser calls `POST /api/signin/begin`. The server returns `{"nonce": <base64url of 32 random bytes>}`.
2. The browser asks the authenticator to sign the challenge `SHA-256("aja-poc signin" || 0x00 || nonce)`.
3. The browser calls `POST /api/signin/finish` with `nonce`, `credential_id`, `client_data_json`,
   `authenticator_data` and `signature` (all base64url).
4. The server verifies the assertion with `internal/passkey`. It requires user presence and user
   verification. Keys are ES256 (P-256) or EdDSA. The origin is the scheme and host of `public_url`.
   The RP ID is `rp_id`.
5. The server checks the signature counter (see below), then sets the session cookie.

A nonce lives 120 s and is used once. At most 100 nonces are open. Refusals: 403 `bad_nonce`,
403 `unknown_credential`, and the verification codes in [api.md](api.md) section 5.

Signature counter (clone detection). The passkey record keeps `sign_count`, the highest counter aja has
accepted. On a sign-in and on every live decision (request, proposal, charter, agent resume and remove,
enrollment approval, pause and resume), the server compares the counter in `authenticator_data` with the stored
one. If either is above 0, the new one must be strictly greater. It does not have to be `stored + 1`, since
some keys share one counter between credentials. If both are 0 (synced passkeys report 0) the check is skipped.
The new value is stored under the server lock, in the same step as the decision or the sign-in, so two
concurrent assertions with one counter let only one through. A counter that did not go up applies
nothing and gives 403. A lower counter, right after the stored one was raised (`recent`), gives
`passkey_counter`: the pages say "Your passkey was used for another approval at the same moment. Try again."
Every other refusal gives `passkey_counter_suspect`: an equal counter, a lower one that is not recent, and any
refusal at sign-in. The pages say "This passkey's counter went backwards. This can mean the passkey was copied.
Nothing was done. Use another passkey, or ask an admin to look at the audit log." The audit events are the same
for both codes. The audit event is `passkey_counter_replayed` when the counter equals the stored one,
and `passkey_counter_regressed` when it is lower. Both carry `credential_name`, `stored_counter` and
`seen_counter`. A regressed event has `recent: true` when the stored counter was raised in the last 30 seconds
(aja keeps that time in memory only). An assertion that aja stored earlier and verifies again later (the
Kubernetes operator re-checks the stored approval) is not compared with the counter: `passkey.Verify` ignores it.

Two approvals in flight from one hardware key can refuse the later-arriving one. A person signs request A
(counter 10) and request B (counter 11), and B reaches the server first and stores 11; A then arrives with a
lower counter and gets 403 `passkey_counter` (it is recent). The rule stays strict, because a clone cannot be told from this.
Retrying signs with a higher counter and works. A `recent: true` regressed event with no repeat is this case.

Recovery from a poisoned counter: if the stored `sign_count` is above anything the real key will present (a
clone used the key, or the file was edited), every assertion of that passkey is refused, sign-in too. There is
no reset endpoint. Remove the passkey and add a new one. A person with a second passkey signs in with it and
removes the poisoned one (`DELETE /api/passkeys/{credential_id}`; a person cannot remove another person's
passkey). If it was the person's only passkey, they cannot sign in: whoever runs the server removes that entry
from the passkeys file and restarts aja, and an owner invites the person again. The removed person's name is retired, so the invite is under a new name.

Passkey registration paths:

- `GET /setup` while no passkey exists. aja prints a one-time setup URL at startup.
  `bootstrap_person` names the first person. After the first passkey the route gives `bootstrap_closed`.
- `GET /invite` with an invite created by an admin (`POST /api/invites`). The inviter chooses how long the link works:
  body field `ttl_hours` of 1, 24 (the default when it is left out), 72 or 168. Any other value is `400 bad_ttl`. The config
  setting `invites.max_ttl_hours` (default 168) caps the choice: a larger value is `bad_ttl` too. The expiry is stored with
  the invite, shown as `expires_at` in the answer and in `GET /api/invites`, and checked when the link is opened or
  redeemed. `GET /api/invites` also sends the cap in the `X-Aja-Invite-Max-Hours` header.
- `POST /api/passkeys` from a recent sign-in (within 5 min, else 403 `reauth_required`). The pages show "sign in again" as a link to `/signin?next=<this page>`.

Every registration proves that an authenticator holds the key. Each path has two steps:

1. A begin call returns a random challenge (`challenge`, base64url, 32 bytes): `POST /api/register/begin`
   (body `{"token"}`), `POST /api/invites/redeem/begin` (body `{"token"}`), `POST /api/passkeys/begin` (session and
   `X-Aja`; the same re-sign-in rule as `POST /api/passkeys`). A challenge works once, for 5 minutes, and only
   for the flow, setup token, invite or session that asked for it. At most 200 are held; the oldest go first. They are
   kept apart from the sign-in nonces.
2. The browser runs `navigator.credentials.create` over that challenge and sends `client_data_json` and
   `attestation_object` (base64url), plus `transports` if it has them (accepted, not stored). aja spends the challenge
   first, then checks: the client data type is `webauthn.create`, its challenge is the issued one, its origin is the
   public origin, the RP ID hash in the authenticator data is the `rp_id`, the user-present and user-verified flags
   are set (as at sign-in), and attested credential data is present. The credential id and the public key are
   read from the authenticator data and stored (ES256 on P-256 and EdDSA on Ed25519; any other algorithm gives 400
   `unsupported_alg`). The signature counter in the authenticator data is the first `sign_count`. A credential id or key
   sent in the body is not read.

aja does no attestation trust. It accepts the `none` format, `packed` self attestation and any other format
without checking the attestation statement or any certificate chain. What registration proves is that an
authenticator with user verification made this key for this server's challenge and origin; it does not say what kind
of authenticator it is.

Registration errors: 400 `bad_client_data`, `bad_attestation`, `bad_origin`, `bad_rp_id`, `user_not_verified`,
`unsupported_alg`; 403 `bad_challenge` (unknown, spent, expired or for another flow).

Removing the last passkey of a person gives 409 `last_passkey`. Removing any passkey of a person ends all
sessions of that person, this one included.

### Adding a passkey to a person who has one (0.4.6)

The first passkey of a person (setup, an invite, the first OIDC passkey) is stored at once. `POST /api/passkeys` for a
person who already has a passkey (after the 5 minute sign-in rule and the registration proof above) stores a
**pending addition** and answers `{"state":"pending","id","needs":"owner"|"24_hours","apply_at"}`. It is not a
credential: nobody signs in with it. One addition per person waits at a time (409 `addition_pending`).

- `GET /api/passkey-additions`: the caller's own pending additions; an owner sees all
  (`id`, `person`, `name`, `credential_prefix`, `requested_at`, `apply_at`, `expires_at`, `can_approve`, `can_cancel`).
- `GET /api/passkey-additions/{id}/decision-document` and `POST /api/passkey-additions/{id}/approve`: an owner other than
  the person, with a passkey over the document `{"action":"passkey_add","id","person","credential_id","name"}`. Else 403
  `not_an_owner` or `own_passkey`.
- `DELETE /api/passkey-additions/{id}`: the person or any owner.
- When the person is an owner and no other owner has a passkey, the addition applies by itself 24 hours after the
  request (the sweeper, and every read of the list). Any other addition never applies by itself and is dropped after 7
  days. Additions are in memory: a restart drops them. Removing a passkey of the person or re-keying them cancels
  theirs.

Events: `passkey_addition_requested`, `passkey_added` (with `reason`: `approved by <owner>` or `after 24 hours`),
`passkey_addition_cancelled`.

### Owners and passkeys (0.4.6)

- `GET /api/people/{person}/passkeys` (owner): name, `created_at`, `last_used_at`, `credential_id` and
  `credential_prefix` of every passkey of the person.
- `GET .../passkeys/{id}/decision-document` and `POST .../passkeys/{id}/remove` (owner, passkey over
  `{"action":"passkey_remove","person","credential_id"}`): removes the passkey, ends all sessions of the person, cancels
  their pending additions. 409 `own_passkey` for the owner's own person (they use their own page), 409 `last_passkey`
  for the last one. Audited as `passkey_removed` with `reason` `removed by owner <owner>`.
- `GET .../rekey/decision-document` and `POST .../rekey` (owner, passkey over
  `{"action":"rekey","person","credentials":[...]}`, which names every passkey it would remove; optional `ttl_hours`):
  stores a **pending re-key** and answers `{"state":"pending","id","needs":"owner"|"24_hours","apply_at"}`. It changes
  nothing and returns no link (an owner who re-keyed a person and redeemed the invite with their own key would become
  that person). Who may approve it, with a passkey over `{"action":"rekey_approve","id","person","credentials":[...]}`
  (`GET /api/rekeys/{id}/decision-document`, `POST /api/rekeys/{id}/approve`):
  - a second owner, other than the one who asked and the person. The answer to that approver has `url`, once. The link
    is in no other answer and is stored nowhere: `GET /api/rekeys` never has it, and a lost link means a new re-key;
  - the person themselves, with a passkey they still hold (consent). The answer has no `url`: the link is pushed to
    the person's own ntfy channel only (409 `needs_channel` when they have none).
  When no such second owner has a passkey the request refuses at once with 409 `needs_second_owner` unless the person
  has a personal ntfy channel; with one, it applies by itself 24 hours after the request unless cancelled, and the link
  is pushed to the person's channel only, to no owner. `DELETE /api/rekeys/{id}`: the asker, the person or any owner;
  a cancel blocks a new re-key of that person for 24 hours (409 `rekey_cooldown`). A pending re-key is dropped after
  7 days and by a restart. When it applies, aja removes every passkey of the person, ends their sessions, cancels their
  additions and makes an invite for the same name. The name is kept in `state_file` (`rekey`) until the person has a
  passkey again, so a restart does not retire it, and the OIDC first-passkey route is closed for that person. An owner
  cannot re-key themselves. Audited as `rekey_requested`, `rekey_cancelled`, `person_rekeyed` and `invite_created`; each
  is pushed to the person and every owner, and so is the use of the invite.
- `POST /api/people/{person}/signout` and `POST /api/people/{person}/pause-flag/clear` need the owner's (admin's for the
  flag) passkey over `{"action":"end_sessions"|"clear_pause_flag","person","nonce"}`, served by `.../decision-document`. The nonce is made
  by that call and spent by the action (5 minutes), so a captured assertion works once, even from a passkey whose
  counter never moves.
- After a pending passkey addition is cancelled, a new one for that person is refused for 24 hours (409
  `addition_cooldown`).
- Pushes (the personal ntfy channel of the person and of every owner): passkey addition requested, applied and
  cancelled, passkey removed, person re-keyed, invite created, sessions ended.

## 3. Sessions

1. The cookie is `aja_session`: 32 random bytes in base64url. The server keeps the SHA-256 in memory.
2. The cookie is `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`. The session lasts 8 h from sign-in (absolute) and
   ends after 1 h with no such request (idle). Only a full page load or a request that is not a `GET` restarts the idle clock (a timer-driven `GET`, such as the pause banner poll, does not); the sessions file is rewritten for it at
   most every 10 minutes. Sessions are kept in the sealed file `sessions.json`, so **a restart does not end them**
   (a restored session keeps its own times, an idle one is dropped).
3. A session ends when: the person signs out; the person uses `POST /api/me/signout-all` (every session of theirs);
   an owner uses `POST /api/people/{person}/signout` (answers `ended`); any passkey of the person is removed, by anyone;
   the person had a role or a team and a policy change leaves them neither; the 8 hours or the idle hour pass. Each
   ending by a person or an owner is audited as `sessions_ended` (`count`). A person is not suspended in 0.4.6:
   suspending is for agents.
4. Every method that uses a session and is not `GET`, `HEAD` or `OPTIONS` (`POST`, `PUT`, `PATCH`, `DELETE`) must send
   the header `X-Aja: 1`. Else the answer is 403 `csrf`. The check is in `requireSession`, so no route can forget it.
5. A session records how the person signed in (`via`: `passkey` or `oidc`). `GET /api/me` returns
   `name`, `person`, `teams`, `can_change_policy`, `role`, `is_owner`, `is_admin`,
   `can_manage_agents`, `can_approve_agents`, `policy_approver_count`, `signed_in_via`, `passkey_count`.

A session never approves anything. Every approval needs a fresh passkey assertion over the challenge.

## 4. OIDC sign-in

OIDC is optional. Without the `oidc` config block, the routes do not exist. aja supports OIDC only.
It has no SAML and no SCIM. Libraries: `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`.

Configuration: the `oidc` block of `internal/config/config.go` (for deployers, `/docs/sign-in-sso`). The server reads provider
discovery on the first sign-in, so a provider outage cannot stop the server start. The redirect URL is
`public_url` plus `/signin/oidc/callback`. The scope is `openid` only.

### Start: `GET /signin/oidc`

1. The server applies a limit of 10 starts per minute per client IP (429 with `Retry-After`).
2. It creates random `state`, `nonce`, a flow cookie value and a PKCE verifier (S256).
3. It stores the attempt under SHA-256(`state`): nonce, verifier, `next`, cookie hash. An attempt lives
   10 min. At most 1000 attempts exist; the oldest is dropped.
4. It sets the cookie `__Host-aja_oidc` (`HttpOnly`, `Secure`, `SameSite=Lax`, 600 s) and redirects to
   the provider. Query `next` must start with `/`, must not start with `//`, and must contain no control
   character or backslash (also after unescape).

### Callback: `GET /signin/oidc/callback`

The server performs these checks in order:

1. Clear the flow cookie.
2. Take the attempt by `state` (single use). Missing or expired gives 400 `oidc_state_invalid`.
3. The flow cookie must hash to the stored cookie hash. Else 400 `oidc_state_invalid`. This stops a
   captured callback URL from completing in another browser.
4. No `code` gives 400 `bad_request`. Discovery failure gives 503 `unavailable`.
5. Exchange the code with the PKCE verifier. Failure or no `id_token` gives 401 `oidc_token_invalid`.
6. Verify the ID token: algorithms RS256 and ES256 only, audience equal to `client_id`, the server clock.
7. Compare the nonce in constant time. Any failure, or an empty `sub`, gives 401 `oidc_token_invalid`.
8. Find the person in `oidc.subjects` by `sub`. Not found: audit `oidc_link_missing`, answer 403
   `unknown_entity`.
9. Start a session with `via` equal to `oidc`. Audit `signed_in` with `method` `oidc` and `sub`.

At startup the server refuses to start if a mapped person has no passkey and is in no group,
`roles.owners` or `roles.admins`.

Rules:

- Link by `sub` only. aja never uses email or group claims.
- An OIDC session can read and propose. It cannot change passkeys (`reauth_required`).
- A person with no passkey may add a first passkey from an OIDC session. Three conditions must hold:
  the person has zero passkeys, the sign-in is at most 10 min old, and the person carries no authority.
  Authority means owner, admin, member of an approver group or `settings.policy_approvers`, or
  `recovery_owner`. The exception is `bootstrap_person` while the policy has no `roles` block.
  A person with authority needs an owner invite (`needs_owner_invite`).
- Offboarding is manual: remove the passkey and the `subjects` entry.

## 5. Agent enrollment

An agent can ask to join. An owner approves with a passkey. Joining grants nothing until a policy
rule names the agent.

### Routes

| Route | Caller | Handler |
|---|---|---|
| `POST /api/agents/enroll` | Public | `handleEnroll` |
| `GET /api/agents/enroll/{id}` | The agent (`Authorization: Bearer <token>`) | `handleEnrollStatus` |
| `GET /api/agents/enrollments` | Session, admin or owner | `handleListEnrollments` |
| `GET /api/agents/enrollments/{id}/document` | Session, admin or owner | `handleEnrollmentDocument` |
| `POST /api/agents/enrollments/{id}/approve` | Session, owner, passkey | `handleApproveEnrollment` |
| `POST /api/agents/enrollments/{id}/deny` | Session, admin or owner | `handleDenyEnrollment` |

The agent sends the token and its SHA-256 over HTTPS. aja checks the hash and stores only the hash (`token_required`, `token_mismatch`). A taken name, a retired name or a taken token gives one answer, 409 `not_available`. Status polling
sends the token; a wrong token or unknown id gives 404 `not_found`.

### Enroll request validation (`handleEnroll`, `internal/server/enroll.go`)

1. Rate limit: 5 per minute per client IP, checked before reading the body (429 `rate_limited`).
2. Body is JSON (`bad_request`).
3. `name` matches the name pattern (`bad_name`).
4. `description` is printable ASCII, at most 200 characters (`bad_description`).
5. `token_sha256` is 64 lowercase hex characters (`bad_token_sha256`).
6. `approver_key`, if present, is `ssh-ed25519`, `ecdsa-sha2-nistp256` or `sk-ssh-ed25519@openssh.com`
   (`bad_approver_key`).
7. At most 20 pending enrollments (429 `too_many_pending`), then name check (409 `not_available`). The name
   must not equal (ignoring case) `bootstrap_person`, `recovery_owner`, a configured or enrolled agent, a
   person, or a pending enrollment. The token hash must not belong to a configured or enrolled agent or to a
   pending enrollment (409 `not_available`). Approval checks both again (409 `name_taken`, `token_taken`).
   The server refuses to start when a configured and an enrolled agent share a name or a token hash, or two
   enrolled agents share a token hash.
8. Answer 202 with `{"id":"enr_<26 base32>","status":"pending"}`.

`labels` (optional list) is checked before step 7: each label matches `^[a-z][a-z0-9-]{0,31}$`, at most 16, no
repeats (400 `bad_labels`). The server sorts them. The owner sees them in Waiting to join and the Inbox.

An enrollment expires after 24 h. The state is computed when read (`expired`). The status of an approved enrollment follows the
agent: `suspended` while it is suspended, `removed` once it is gone. The limiter keeps at most 1000 IPs.

### Approval

The enrollment document has the key order `id`, `name`, `description`, `token_sha256`,
`approver_key` (empty string when absent), `labels` (the sorted list, `[]` when none), `requested_at`. The server stores these bytes. The
challenge is their SHA-256. Checks in order: session and CSRF, assertion body, 404 `not_found`,
409 `not_pending`, 403 `not_an_owner`, known credential (`unknown_credential`), assertion valid,
403 `not_your_passkey`. Audit: `agent_enrolled`. Deny needs an admin and no passkey; audit
`agent_enroll_denied`. The owners get an ntfy message on their personal channels.

Approving a join with a label puts the agent under every rule that names the label, at once; under an `allow`
rule that is access without approval. So `GET /api/agents/enrollments` gives each enrollment `rules`
(`name`, `decision`, `connector`) for the rules that name any requested label. The Waiting card and the Inbox
row show them ("These labels put the agent in: allow rule ci-deploys (access without approval)"), and Approve
asks for a second click when one of them is an allow rule.

Approving the join approves exactly the signed `labels`: the server reads them out of the signed bytes, never
from a second copy. They are stored on the enrolled agent with `labels_source` `join`.

After approval, `buildCeilings` (`internal/server/policy.go`) adds the agent to the policy agent
names. An agent with an `approver_key` also becomes a possible approver agent ([approvals.md](approvals.md)).

### Lifecycle (`internal/server/agents.go`)

| Route | Who | Passkey document |
|---|---|---|
| `POST /api/agents/{name}/suspend` | admin or owner, body `{"reason"?: up to 200 bytes, no control character}` | none. With no reason, aja stores "suspended from the agent page". A bad reason gives 400 `reason`. The page asks for an optional reason. It shows on the Agents page (Inactive) and on the agent page |
| `POST /api/agents/{name}/resume` | owner | `{"action":"resume_agent","name":..,"suspended_at":N,"suspension_id":..[,"enrollment_id":..]}` |
| `POST /api/agents/{name}/remove` | admin or owner | `{"action":"remove_agent","name":..,"enrollment_id":..,"approved_at":..}` |
| `PUT /api/agents/{name}/display-name` | admin or owner | none |
| `POST /api/agents/{name}/labels` | owner | `{"action":"set_agent_labels","name":..,"enrollment_id":..,"rev":N,"labels":[..]}` |
| `GET /api/agents`, `GET /api/agents/{name}`, `GET /api/agents/decision-document`, `GET /api/agents/labels-document` | session | none |

Refusals: 409 `already_suspended`, `not_suspended`, `config_agent`; 403 `not_an_admin`, `passkey`.
Every suspension gets a random 128-bit `suspension_id` (`sus_` and 26 base32 characters), kept in the state file
(for config agents in `suspended_config_agents`). The server builds the resume document from the current
record: `suspended_at` (for display), `suspension_id` and, for an enrolled agent, `enrollment_id`. A resume
signature therefore works for one suspension only: after resume and a new suspension, even in the same second,
the old assertion gives 403 `passkey`. A suspension from an older state file has no id. It gets one at load
and the next state write stores it.
Remove works on enrolled agents only. Its document names the enrollment, so it cannot replay on a
re-enrolled agent. The body may also have `reason` (1 to 200 characters, no control character). The passkey
does not sign it. A bad reason gives 400 `reason`.

Remove keeps a tombstone in the state file (`removed_agents`): `name`, `display_name`, `description`,
`agent_inst` (`enrolled:<enrollment id>`), `joined_at`, `removed_at`, `removed_by` and `reason`. It holds no
token hash and no key. The server keeps the newest 500. The Agents page shows the agent under Inactive, and
`GET /api/agents/{name}` answers for it with the status `removed`. A name that enrols again is a new agent. The
old one has its own page: `GET /api/agents/{name}?inst=<agent_inst>`. The name is free to enrol again, as before.
Remove also drops the last-seen time of the name, so the new agent starts without it. Audit events carry the
incarnation (section 7), so the "History of this agent" link on the page of a removed agent filters by it
(`/history?agent=<name>&inst=<agent_inst>`). Events written before 0.3.12 have no incarnation and are not found
by `inst`; find them by name.

How an agent stops being active, and what the list shows:

| `cause` | `status.state` | What happened |
|---|---|---|
| `person` | `suspended` | A person suspended the agent |
| `inactivity` | `suspended` | The server suspended the agent after `policy.agent_inactive_days` without use |
| `removed` | `removed` | An admin or owner removed the enrolled agent |
| `charter_expired` | `ended` | A helper agent whose team-lead permission ran out |
| `charter_revoked` | `ended` | A helper agent whose team-lead permission was revoked |

A helper agent is `<supervisor>/<name>`. It is active while its permission is live. The list shows the
newest 200 ended helper agents. The state file does not store when a permission was revoked, so that entry has
no time. A config agent that someone deletes from the config file leaves no record and is not in the list.

Suspension cancels the pending requests of the agent (reason `agent_suspended`), cleans up
Kubernetes and AWS grants, revokes standing approvals and live charters. Issued SSH certificates
cannot be revoked; the answer reports the latest `valid_before`. Configured agents can be suspended;
the state file keeps the suspension (`suspended_config_agents`).

Dormancy (`internal/server/inactive.go`): the sweep suspends an agent unused for
`policy.agent_inactive_days` (default 90, 0 disables) with reason `inactive` and person `aja`, and
notifies the owners. An agent never seen starts its clock at the first sweep. Resume starts a new window.

Audit events: `agent_enroll_requested` (with IP and token fingerprint, the first 12 hex characters),
`agent_enrolled`, `agent_enroll_denied`, `agent_suspended`, `agent_resumed`, `agent_removed`,
`agent_renamed`, `agent_labels_changed`, `passkey_counter_replayed`, `passkey_counter_regressed`. The assertion is kept in the state file, never in the audit file.

### Agent labels (`internal/server/agent_labels.go`)

A label is a word an agent carries; a rule covers "agents labelled x" with `label:x`
([policy.md](policy.md)). The labels of an agent are, in one place (`agentLabelsLocked`):

- a config agent: `agents.<name>.labels`, checked at load; they change only in the config;
- an enrolled agent: the signed `labels` of its join request, and later changes by an owner. Each enrolled agent
  record has `labels`, `labels_rev` (the number of owner changes) and `labels_source` (`join` or `owner`).
  0.3.14 pools will set the labels of a pool at join with their own source;
- a worker: none. A worker does not take its supervisor's labels.

`POST /api/agents/{name}/labels` takes `{"labels":[..], credential_id, client_data_json, authenticator_data,
signature}`. Only an owner may change labels (403 `not_an_owner`): a label can give an agent access, like
approving its join does. The passkey signs the document `{"action":"set_agent_labels","name","enrollment_id","rev",
"labels"}`, served by `GET /api/agents/labels-document?name=..&labels=a,b` (the sorted new set, empty for none).
`enrollment_id` binds the signature to this agent, so it does not work for an agent that joined again under the same
name. `rev` is the number of changes so far, so a signature works once. Refusals: 404 `not_found`, 409
`config_agent` (change the config), 409 `no_change`, 400 `bad_labels`, 409 `paused`, 403 `passkey`.

Who has which label is shown only to admins, owners and policy approvers: `GET /api/catalog` `labels`, the
"(now: …)" part of the policy summary (also `/api/charters/{id}/rules` and `/api/policy/check`) and the proposal
`label_notes`. Everybody else gets the plain rule text. Agents cannot call these routes.

The names `labels-document` and `decision-document` are reserved: an agent cannot have them (config error at
start, 400 `bad_name` at join), because the routes of the same name win over `/api/agents/{name}`.

A change acts like a policy change for that one agent: its waiting requests are cancelled (`policy_changed`, one
`cancelled` audit event each, and their ids in `cancelled` of `agent_labels_changed`), its
standing approvals are revoked (`standing_revoked`, error `policy_changed`) and the team-lead permissions it leads
are revoked with their helper agents (`charter_revoked`, `policy_changed`). Access already issued runs until it
ends, as after a policy change. A request that is being made when the labels change is refused with 409
`policy_changed`.

Audit: `agent_labels_changed` has `labels` (the new set, `[]` when none), `labels_old` and `person`. A request
event (`requested`, `auto_approved`, `approved`, `denied`, `approve_failed`) has `labels`: the labels the agent had
when it made the request, kept on the request record. `agent_enroll_requested` and `agent_enrolled` have `labels`.

### Pause all new requests (`internal/server/pause.go`)

One site-wide switch, kept in the state file (`pause`: `by`, `since`, `reason`), so a restart keeps it.

| Route | Who | Passkey document |
|---|---|---|
| `GET /api/pause` | session | none. Answers `{paused, since, by, reason, can_resume, rev}` |
| `GET /api/pause/decision-document?action=pause&reason=..` or `?action=resume` | session (resume: admin) | none. Serves the document bytes |
| `POST /api/pause`, body `{reason, credential_id, ..}` | any signed-in person | `{"action":"pause","rev":N,"reason":".."}` |
| `POST /api/pause/resume` | admin or owner (the bootstrap person while there is no roles block) | `{"action":"resume","rev":N,"since":T}` |

`rev` counts the pauses and resumes so far. The state file keeps it (`pause_rev`), and each pause and each
resume adds 1. The server builds the document from its own current `rev` (and, for a resume, the `since` of
the pause it ends), so a signed document works for one transition only: a captured pause or resume
assertion cannot be replayed after the next change. The document endpoint serves the current bytes (a
resume document answers 409 `not_paused` while aja is not paused).

The reason has 1 to 200 characters (counted as characters, not bytes). It has no control character and no
bidirectional override or isolate (400 `reason`). Refusals: 409 `already_paused`,
`not_paused`; 403 `not_an_admin`, `passkey`. Pausing fails safe, so anybody may do it. Resuming
lets access flow, so it needs an admin.

While paused, each of these answers 409 `paused` with the message "aja is paused by a person. No new
requests are accepted. Do not retry until a person resumes it.":

- `POST /api/requests`, `/api/k8s/requests`, `/api/aws/requests` (so no allow rule and no standing
  approval can fire);
- `POST /api/charters` and `POST /api/charters/{id}/workers`;
- `POST /api/agents/enroll`;
- every approval: `POST /api/requests/{id}/approve` (a person), `/agent-decision` with `approve` (an
  approver agent, a supervisor's charter approval too), `POST /api/charters/{id}/approve` and
  `POST /api/agents/enrollments/{id}/approve`.

Each creation path checks twice: right after the caller is known, and again under `s.mu` where the
record is stored, so a pause that begins in between still wins. All approvals of a request end in
`applyDecisionLocked`, which holds the one check that cannot be skipped. Deny, cancel, revoke, suspend,
operator grants already approved, and the lifecycle and expiry of issued access are not touched. A
pending request stays pending and expires on its normal time. Policy proposals and invites are not
blocked: they give no access to a target by themselves.

The agent clients (`internal/client`, the MCP tools) surface `paused` as an answer of the server: it
is never `Transient`, so no call or wait retries it (`client.Paused(err)`).

A pause is a brake, so it takes effect even when the state file cannot be written. The answer then has
`persisted: false`, the audit event `site_paused` has the error `state_not_saved`, the server logs an
error, and the sweep writes the state again. Until it does, a restart lifts the pause. A resume that cannot
be saved fails with 500 and aja stays paused.

Audit: `site_paused` (`person`, `reason`, `rev`) and `site_resumed` (`person`, `reason`, `paused_by`, `rev`),
written under `s.mu`; each creation
refused for the pause is a `request_refused` with error `paused` (at most one a minute per agent).
Both changes send ntfy (to the personal channels of the owners)
and reach the webhooks as audit events. `site_paused` and `site_resumed` go to every webhook, even when its
`events` list does not name them.

## 6. Client address

`clientIP` uses the peer address. If the peer is in `trusted_proxies`, it walks `X-Forwarded-For` from
right to left and takes the first address that is not a trusted proxy. It never reads `X-Real-IP` or
`Forwarded`. With `proxy_hops` set to n, it takes the n-th entry from the right instead. The setting for Envoy Gateway is in the in-app config reference (`/docs/configuration`).

The address is recorded on the join event and on every agent call that creates or decides something. It is
evidence, not identity: see section 7.

## 7. Agent incarnations

A name can be used again: an agent is removed and another enrols under the name, or a config agent gets a new
token. Two agents with one name must not be one in the audit trail. What identifies an agent is its
**incarnation**, which is tied to its credential. The name is only a label.

| Agent | Incarnation (`agent_inst`) |
|---|---|
| Enrolled | `enrolled:<enrollment id>`. A new enrolment under the same name is a new incarnation |
| Config | `config:<16 hex>`: the first 16 hex characters of SHA-256 over the tag `aja-agent-incarnation-v1`, a zero byte and the agent's `token_sha256`. A new token in the config is a new incarnation. The token itself never goes into it |
| Config, in a record from before 0.3.12 | `config`. It loads and works as the current config incarnation of the name, and shows with the tag `legacy` |
| Pool agent (0.3.14) | `key:<16 hex>`: the first 16 hex characters of SHA-256 over the agent's own ed25519 public key (the one it signed its join with). A key is used for one agent only: a join with a key that a live agent or a kept tombstone has is refused (`key_taken`). The guarantee reaches as far as the tombstones do: aja keeps the newest 500, so a key of an agent removed longer ago than that can join again |
| Helper agent | `charter:<charter id>` |

The incarnation is computed in `agentIdentityLocked` (`internal/server/incarnation.go`). A request keeps the one
of its agent when it is made (`agent_inst` in the state file). A request whose agent is another incarnation now
(a removed and re-enrolled name, a replaced token) is refused, as before.

Where it shows:

- Every audit event that involves an agent has `agent_inst` (the incarnation at the time of the event). So do the
  `json` and `loki` webhook bodies. The Slack line shows the short tag: `assistant · 3f9k`. A decision by an agent
  also has `person_inst`, the incarnation of the deciding agent.
- A request summary (`GET /api/inbox`, which the request page also reads) has `agent_inst`.
- The pages show a short tag next to the agent name: the last 4 characters of the id or fingerprint, or `legacy`.
  The full value is in the title of the tag.
- To see one incarnation: `/history?agent=<name>&inst=<agent_inst>` (the Requests and the Audit tab), or
  `GET /api/audit?agent=<name>&inst=<agent_inst>` and `GET /api/inbox?agent=<name>&inst=<agent_inst>`. A filter by
  the current config incarnation also finds the records that hold the old `config`. A filter never finds events
  from before 0.3.12, which have no incarnation.

### Where the call came from

The agent calls that create or decide something record where they came from, on the request (persisted in the
state file) and on the audit event: the client IP (`ip`, section 6) and the client version (`client`). The
client version is the header `X-Aja-Client: aja/<version> (<goos>/<goarch>)` that `aja` sends on every call, also
from `aja mcp`. The server keeps printable ASCII only, at most 80 characters, or nothing when the header is
missing. The calls are: a request (SSH, K8s, AWS), a charter, a worker, an agent decision, a refusal and the join.

Both are **evidence, not identity**. Many agents can share one address (NAT, a pod network, a proxy), one agent can
change address, and a client string is only what the client says. Never use them to decide who an agent is: the
incarnation is that.

Only admins and owners get `source_ip`, `source_peer` and `client` on a request, and `ip`, `peer` and `client` on an
audit event (`GET /api/audit`, the export with its `ip`, `client` and `peer` columns, and the search `q`). A member gets
none of them (the CSV cells are empty), and cannot find an event by searching for them. `peer` is the address that
opened the connection, next to the `ip` a trusted proxy reported. Webhooks set by admins for people carry them; a
webhook with `approver_agents` does not.

The console shows them to admins only: one line on the request page ("From 192.0.2.226 (via 10.42.1.0) ·
aja/0.3.18 (linux/amd64)"; the "via" part is left out when the peer is the IP) and a Source column in the audit
log (a line on a phone). Members see neither.

### What an incarnation is bound to

A request, a standing approval and a charter belong to the incarnation that made them. A standing approval matches
only a request of the same incarnation (one from before 0.3.12 has none and matches by name). A charter stops carrying
authority when its supervisor is another incarnation. So a replaced token or a re-enrolled name inherits none of them.
At start, aja stamps the old `config` of every request and standing approval of a config agent with the agent's
current incarnation and writes the state once; after that, stored records are compared for equality. Only audit events
still treat the old `config` as any config incarnation, because they cannot be rewritten.

## 8. Agent pools (0.3.14)

The way an agent joins stays as it is: it asks, an owner approves with a passkey. A **pool** is an optional extra: an
agent that holds the pool's **fleet key** joins without a person approving that join. Code: `internal/server/pools.go`,
the shared protocol in `internal/poolproto`, the client in `internal/client/pool.go` (`aja join --pool`).

**The fleet key admits, the agent's own key identifies.** The fleet key is shared by the agents of a fleet; it is never
an identity and never a credential for anything but the join endpoint. Each agent makes its own ed25519 key pair and its
own bearer token (the same token model as an enrolled agent: it sends only the SHA-256). After the join the agent
authenticates with its token through `authenticate()` like any enrolled agent; there is no other path. The fleet key,
in any form, as a bearer token gives 401. The agent key gives the agent its incarnation (`key:<id>`, section 7), is
proof of possession at the join, and is bound into the signed join document.

### Pools and the fleet key

- A pool has a name, labels (given to every agent that joins), optional `allowed_labels` (an agent may ask for them), and
  limits: `max_agents` (default 50, at most 1000), `joins_per_hour` (default 30, at most 600), an optional
  `expires_at` (after it nobody joins), an optional agent lifetime `lifetime_hours` (the agent is removed that many hours
  after it joined, audited `agent_removed` with `reason: pool_lifetime`). The end of the lifetime is enforced at once: the first call with the agent's token after it removes the agent with everything a removal does (standing approvals, pending requests and team-lead permissions end), and the sweep catches the agents that make no call and an optional
  `inactive_days` that replaces `policy.agent_inactive_days` for the pool's agents.
- The name is 2 to 16 lower-case letters and digits (no hyphen), starting with a letter. Agents are named `<pool>-<6
  characters>` (at most 23 of the 32 characters of an agent name); the suffix is random and chosen by the server, and a name
  of a live agent, a pending join, a config agent or a kept tombstone is never reused. `document`, `challenge`, `join`,
  `pools` and `label-rules` are not pool names.
- **Name reservation, both ways.** A normal join (`POST /api/agents/enroll`, and its approval) cannot take a name that
  starts with `<pool>-` of any pool (`name_taken`). A pool cannot be made when an agent (config, enrolled, a pending
  join, a kept tombstone) has the pool's name or starts with `<pool>-` (`name_taken`). A config agent added later with such
  a name is logged at start, not refused (the config is the owner's); the log line says to rename the agent in the config.
- **Where the key is.** aja makes an ed25519 key pair when a pool is created or its key is replaced. The public key and its
  id (first 16 hex characters of its SHA-256) are in the state file; the private seed is a file
  `pool-keys/<key id>.key` next to the state file (the directory 0700, the file 0600, the directory synced after a write; at start a key file that no live generated pool uses, and a temporary `.key-*.tmp` file a crash left, is removed and logged), never in the state file, never in an API
  answer except the export, never in the audit log, a webhook or the server log. Replacing the key and revoking the pool
  delete the old file. A person may instead register the public key of a pair made elsewhere (`key: external`); aja then has
  nothing to export.
- **Export.** `POST /api/pools/{name}/export` with a passkey assertion over an export document (a new nonce for every export)
  answers with the key file as a download (`Content-Disposition: attachment`, `Cache-Control: no-store`):

  ```json
  {"format": "aja-fleet-key-v1", "pool": "ci", "pool_id": "pool_…", "key_id": "<16 hex>",
   "url": "<public_url>", "private_key": "<base64 of the 32-byte ed25519 seed>"}
  ```

  It is audited `pool_key_exported` (person, pool, key id; never the key). Treat the file as a secret: whoever holds it
  can add agents to the pool, up to its limits. `aja join` refuses a file that other users can read.
- **Rotate** (`POST /api/pools/{name}/key`, passkey, `pool_key_rotated`): a new key pair (or a new public key); the old
  key stops working for new joins at once. The agents already in the pool are not touched.
- **`agents = ["*"]` covers pool agents.** A rule that lists `*` (or has no agents list) covers every agent, and pool agents are
  agents. So an agent that joins a pool, even a pool without labels, falls under every such rule that is not a deny rule,
  and under an allow rule it gets access without anybody's approval. aja does not change what `*` means. It shows it
  instead: the pool page ("Rules that cover them"), the create form and `GET /api/pools/label-rules` list the rules that
  cover the pool's agents, the label rules and the `*` rules, each with its decision and connector, and `*` rules are marked
  `star` ("agents = * (every agent, including pool agents)"). If any listed rule is an allow rule, creating or changing the
  pool needs a second click ("This pool's agents will get access without approval under: …"). A proposal that adds a `*`
  rule that is not a deny rule, or changes one, while a pool is open gets a review note naming the pools and their agent
  counts ("agents = * also covers pool agents"), shown to the people who see label notes. A `*` allow rule is an owner
  widening already (`owner_approval_required`).
- **Who.** An admin or an owner makes, changes, rotates, exports, revokes and clears a pool, each with a passkey over a
  canonical document. A pool is an owner's to make, change, export and rotate when it gives labels (`labels` or
  `allowed_labels` not empty) **or the policy in force has a rule that is not a deny rule and has `*` in its agents**
  (checked against the policy in force at each action, not stored with the pool). The rest of this item is about labels: making it,
  changing it, exporting and rotating its key (`not_an_owner` for an admin), because its key is a way to give access without
  a person approving. An admin may revoke any pool and remove its agents. The page shows the rules that cover the labels
  (an allow rule means access without approval) and asks a second click for an allow rule.
- **Documents.** `GET /api/pools/document?action=create|update|rotate|export|revoke|remove_agents&name=…` serves the exact
  bytes to sign: `{"action":"pool_<action>","pool","pool_id","rev","key_id","key","labels","allowed_labels","max_agents",
  "joins_per_hour","expires_at","lifetime_hours","inactive_days","nonce"}`. The nonce is single use (spent by the first
  request that presents it, also when the passkey fails), five minutes, and issued to one person and one action. `rev`
  counts the changes of the pool. The request is rebuilt on the server from its body and the assertion verified over those
  bytes, so a changed field is a different document (`403 passkey`; `document_expired` for a spent nonce).
- **Remove all** answers `removed` and `failed`; when `failed` is not 0 the status is 500 `remove_failed` and the page says how many agents are left.
- **Revoke** (`pool_revoked`): no new joins, for good (the name stays reserved). **Remove all agents**
  (`pool_agents_removed`): every agent of the pool is removed with the tombstone reason `pool_revoked`, and an
  `agent_removed` event each. Suspend and Remove of a single pool agent work as for any enrolled agent.
- **Delete** (`pool_deleted`): only a revoked pool with no agents (live or suspended) can be deleted; an admin may, like
  revoke. `POST /api/pools/{name}/delete` is confirmed over the document `pool_delete` (the same fields and nonce rules as
  the other pool documents, bound to the pool name, `pool_id` and `rev`). The pool leaves the state, `GET /api/pools` and
  the page; its key file in `pool-keys/` is removed. A tombstone (`deleted_pools` in the state file: name, `pool_id`,
  created, revoked and deleted by and when; no key) keeps the name reserved for ever: a new pool of that name, and an agent
  named `<pool>` or `<pool>-…`, get `name_taken`. Refusals: `409 pool_not_revoked`, `409 pool_has_agents` with `count`.
  Events written earlier keep the pool name and `/history?pool=<name>` still answers. `GET /api/pools/{name}` of a deleted
  pool is `410 pool_deleted`. The tombstones are kept for ever and are not bounded (a reserved name must stay reserved;
  each is a few lines). Downgrading aja to a version before 0.3.21 forgets the deleted pools and frees their names.
- **Joining from MCP.** The MCP tool `aja_join_pool` (input: the path of the key file, optional labels) calls the same
  `client.PoolJoin` as `aja join --fleet-key`, so the same checks apply (mode 0600, pool and server from the file). It
  returns the agent name, pool, labels and token file path only. The key and the token never pass through a tool argument
  or result; the server reads the token back from the token file. An `aja mcp` started without a token (it requires `--server`; a key file never chooses the server, and a key file for
  another origin is refused) offers just this tool and `aja_help` until a join succeeds, then uses the new token (all three
  clients switch together), offers the rest and withdraws the join tool: one join per session. A server started with a
  token never offers it. If the server accepted the join but the credential could not be stored, the tool reports the agent
  name and says not to join again.
- Labels given by a pool are copied to the agent at the join (`labels_source: "pool:<name>"`); a later change of the pool's
  labels applies to agents that join afterwards. An owner can still change one agent's labels (source `owner`).

### The join (public)

1. `GET /api/pools/challenge?pool=NAME` answers `{"nonce","expires_in"}`: a single-use nonce (two minutes). An address holds at most 5
   unspent nonces, and its whole /24 (IPv4) or /48 (IPv6) at most 50 (the oldest is dropped for a new one). An IPv6 /64 counts as one address (a host holds a whole /64), so it holds at most 5 too; the map holds at most
   65536. When it is full, an address with no nonce of its own gets `429 rate_limited` and nobody else's nonce is evicted. Many agents
   behind one address (a NAT) therefore join one after the other or in small groups: a nonce is spent by the join that uses it and
   lives two minutes, so a fleet that asks for a nonce, then joins at once, never meets the cap; one that asks for a hundred
   nonces first loses the oldest. It answers for any well-formed pool name, so it tells nothing about which pools exist.
2. The agent makes its key pair and a token, and sends `POST /api/pools/join`:
   `{"pool","nonce","fleet_key_id","agent_key" (base64 public key),"token_sha256","description","labels","url","fleet_sig","agent_sig"}`.
3. Both signatures are ed25519 over the same canonical document, with a role tag. The document is
   `{"domain":"aja-pool-join-v1","url","pool","fleet_key_id","nonce","agent_key","token_sha256","description","labels"}`
   (compact JSON, that key order, labels sorted); the message is `aja-pool-join-v1 \0 <role> \0 <document>` with the role
   `fleet` for the fleet key and `agent` for the agent's key, so one signature cannot stand in for the other. The server
   rebuilds the document from the fields.
4. Order of the checks: the per-IP limit (20 requests a minute for the pool endpoints, its own map; `429 rate_limited`);
   the shape of the body; **the nonce is spent**, before anything is verified (`403 bad_nonce`: unknown, spent, expired or
   of another pool); both signatures against the pool's current public key and the key id in the document (`403
   bad_signature`, the same answer for an unknown pool and a wrong key). Only then the caller, who holds the pool's key,
   learns more: `wrong_server` (the `url` is not this server's `public_url`), `409 paused` (a pause blocks pool joins like
   any join), `pool_revoked`, `pool_expired`, `label_not_allowed` (a requested label that is neither in `labels` nor in
   `allowed_labels`), `409 pool_full`, `429 pool_rate_limited`, `409 token_taken`, `409 key_taken`. The signatures are verified outside the server lock, and the key id is checked again under it, so a rotation in between refuses the join.
5. The server makes the agent: a name `<pool>-<suffix>`, the incarnation `key:<id>`, the labels of the pool (and the allowed
   ones it asked for), `approved_by: "pool:<name>"`, its token hash, and its lifetime. The answer is `{"name","agent_inst",
   "pool","labels","expires_at"}`. Nothing is granted by the join itself: only the rules that cover the agent's labels.
6. Audit: `agent_enrolled` with `via: "pool"`, `pool`, `fleet_key` (the key id), `agent_inst`, `ip`, `peer`, `client`, `labels`.
   The owners get a notification of a join (at most one a minute per pool; joins in between are counted in the next one).

### Pool on every audit event

`pool` is on every audit event of a pool agent and on the events of the pool itself. The audit writer fills it from the
event's `agent_inst` (a map from incarnation to pool, rebuilt at start and after every removal from the live agents and the kept tombstones, so it is as bounded as they are; an agent whose tombstone was dropped has no pool on events written after that), so no event
writer can forget it. `GET /api/audit?pool=NAME` filters by it (also `/api/audit/export`), and the History page takes
`?pool=NAME`. The Agents list and the agent page show `joined via pool <name>` (`pool`, `joined_via: "pool"`).

### Not built: workload attestation

A pool may later require a workload token (a Kubernetes service account token reviewed with TokenReview, or an OIDC token
from a configured issuer) next to the fleet key. The hook is the join handler: after both signatures verify, before the
agent is made. It is not built in 0.3.14.

