# Adding a connector

This checklist is for a developer who adds a new backend (a connector) to aja. It comes from the AWS
connector, which is the model to copy. Replace `<kind>` with the connector name. Background:
[../connectors.md](../connectors.md).

## 1. Decide first

Write the decisions in the pull request. Each one changes later steps.

- [ ] Approval: can an agent approve it (`aja_decide`)? AWS: no (`aws_needs_passkey`).
- [ ] Allow rules and standing approvals: can they approve it? AWS: no.
- [ ] Revocation: can access end before expiry? AWS cannot, so it audits `revoke_unsupported`.
- [ ] Risk level: a function of the request only (`awsRisk` in `internal/server/aws.go`). Never low when
      revocation is impossible.
- [ ] Ceiling: the hard limit that the operator sets for each target (AWS: allowed actions, resources, regions
      and maximum TTL for each role).
- [ ] Secrets: what the connector holds, what aja seals to the agent key, what aja never logs or audits.
- [ ] Health: how aja knows that the backend works. AWS shows the SAML mode and the expiry of
      the signing certificate, and makes no STS call.
- [ ] Identity: does the backend need its own identity (AWS: none; aja signs a SAML assertion)? Document
      the options.

## 2. Package and registry

- [ ] `internal/connector/<kind>/`: `<kind>.go` (`Prepare`, `Issue`, `Cleanup`, `Revoke`, `Health`, and the rest
      of the `connector.Connector` interface), `ceiling.go`, `settings.go`, `errors.go`, tests.
- [ ] In `init()`, call `connector.Register(Kind<Kind>, factory)`, as `internal/connector/aws/aws.go` does.
- [ ] `internal/connector/kind.go`: the `Kind<Kind>` constant.
- [ ] `internal/connector/scope.go` and `scope_<kind>.go`: the scope type and its fields (like `scope_aws.go`).
- [ ] `internal/connector/plan.go`: the plan digest. Include everything the approver sees and the backend
      enforces (target, actions, resources, regions, TTL, resolved identity such as account id and role ARN).
      Exclude anything that changes between approval and issue (time stamps, random ids, credentials).
- [ ] `internal/server/connector.go`: build the connector from configuration (`buildConnectors`).
- [ ] `internal/config/config.go`: the configuration section and its validation. Reject bad ids, bad ARNs,
      empty ceilings and denied actions. Test in `internal/config/<kind>_test.go`.
- [ ] Validate every string from the agent (alphabet, length, control characters).

## 3. Policy language

- [ ] `internal/policy/<kind>.go`: the block, its schema, compile errors, ceiling check and evaluation.
- [ ] `internal/policy/schema.go`: add a `compile<Kind>` function and a case in the `compileRule` switch.
- [ ] `internal/policy/policy.go`, `eval.go`: wire the block into the model and `Evaluate`.
- [ ] `internal/policy/summary.go`: the sentence that a person reads.
- [ ] `internal/policy/format.go`: the formatter. A round trip must lose nothing. Extend
      `internal/policy/model1_test.go`.
- [ ] `internal/policy/owner.go`: `sameRule` and `sameScope`, so the owner rule sees changes in the new block.
- [ ] `internal/policy/fuzz_parse_test.go`: generator and seed corpus entries.
- [ ] `cmd/aja/policy.go`: pass the connector ceilings to the policy compiler.

## 4. Grant, server and audit

- [ ] `internal/grant/<kind>.go`: the grant document and its digest. The passkey challenge is this digest.
      Include the resolved identity, so aja can detect drift.
- [ ] `internal/server/<kind>.go`: create handler, validation, refusal codes, notification, issue, failure,
      expiry sweep, revoke path.
- [ ] `internal/server/api.go`, `server.go`, `state.go`: routes, request state, stored fields.
- [ ] At issue time, compare the identity with the current configuration. If it changed, fail with a generic code.
- [ ] Seal credentials to the agent key (`sealToRecipient`). Zero plaintext buffers. Keep only the sealed value
      in state, and drop it at expiry.
- [ ] `internal/server/audit.go`: audit fields for the kind. No secrets. Key ids and expiry only.
- [ ] Refusal codes: one code for each class of refusal. Do not use a code for each cause when that lets an
      agent enumerate the configuration. Pass messages and hints through the sanitizer.
- [ ] Pass `reason_pattern` and `reason_hint` through. Honor `reason_format` refusals.
- [ ] `internal/server/agents.go`, `standing.go`: exclude the kind if agents may not approve it.
- [ ] `internal/server/policy.go`, `webhooks.go`, `worker.go`: catalogue entries, webhook payload, sweeper.

## 5. Web UI

- [ ] `internal/server/static/request.js`: scope rows, risk badge, passkey-only wording.
- [ ] `static/access.js`: rule form option and fields.
- [ ] `static/inbox.js`, `history.js`, `audit.js`, `app.js`: labels for the kind and its events.
- [ ] `static/app.css`: styles. Use tokens only ([../web-ui-and-deploy.md](../web-ui-and-deploy.md)).
- [ ] `internal/server/ui_templates.html`: markup that the scripts need.
- [ ] If the docs page uses new CSS classes, add them to the class list in `internal/server/docs_look_test.go`.
- [ ] `internal/server/uiruleform_test.go`: rule form test.

## 6. Clients

- [ ] `internal/<kind>client/`: request, wait, open the sealed value.
- [ ] `cmd/aja/main.go`: CLI command, usage text, output formats.
- [ ] `internal/mcp/mcp.go`: request and wait tools, offered only when the kind is configured. Tests in
      `internal/mcp/<kind>_test.go`.
- [ ] `internal/server/skills/aja.md`: the agent skill page.

## 7. Documentation and deployment

- [ ] `internal/server/docs_templates.html` and `docs.go`: an operator page and its `docPages` entry. Update
      `docs_test.go` and add `docs_<kind>_test.go`.
- [ ] `deploy/helm/aja-server/`: `values.yaml`, `values.schema.json`, `templates/configmap.yaml`,
      `templates/deployment.yaml`, `README.md`, `ci/values-<kind>.yaml`.
- [ ] `.github/workflows/ci.yml`: add the new values file to the `for v in minimal full aws` loop in the `chart`
      job, and update [../ci.md](../ci.md).
- [ ] If the backend needs setup, add Terraform and CloudFormation under `deploy/<backend>/`, with an
      `embed.go` package, show them on the docs page, and validate them in the `iac` job (see `deploy/aws/`).
- [ ] Add a section for the kind to [../connectors.md](../connectors.md), with the decisions of section 1.
- [ ] `README.md` and `CHANGELOG.md`.

## 8. Verification

- [ ] Unit tests for every refusal code, every ceiling edge, and the issue, failure and expiry paths
      (`internal/server/<kind>_test.go`).
- [ ] Property and fuzz tests for policy parsing and the formatter round trip.
- [ ] A fake backend for tests and for the browser check (AWS used a fake STS), so the whole flow runs
      without the real service.
- [ ] A security review in three passes: connector core, then integration (server, clients, UI), then a check
      of the fixes.
- [ ] A browser check of the approval page, rule form, inbox, history and audit on the fake backend.
- [ ] The full suite: `go vet ./... && go test ./...`.
- [ ] Release as a tagged version ([../releasing.md](../releasing.md)).

## Lessons from the AWS review

- Agent approval loophole: an approver agent could decide an AWS request. Every approve path (API, MCP,
  charter, standing approval, allow rule) must check the kind. AWS answers `aws_needs_passkey`.
- Identity drift: the person approved one account id and role ARN, and the configuration changed before issue.
  Store the identity in the grant and compare it at issue time.
- Enumeration: separate codes for "unknown role" and "action not allowed" let an agent map the configuration.
  Use one refusal class. Put the detail only in the audit log.
- Control characters: ESC, CR, C1 controls and bidirectional overrides in reasons, hints, names or backend
  errors reach terminals and logs. Validate on input and sanitize on output.
- Secrets: do not rely on redaction. Never put a secret in a struct that code logs. Zero buffers after sealing.
- A session policy only narrows a role. Refuse actions that escalate privilege (`sts`, `iam`,
  `organizations`), whatever the ceiling says.
