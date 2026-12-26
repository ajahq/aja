# Changelog

All notable changes to this project are documented in this file. The entries are generated from the
[Conventional Commit](https://www.conventionalcommits.org/) titles of the merged pull requests by
[release-please](https://github.com/googleapis/release-please), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). The releases up to 0.6.2 were written by hand.

## [0.7.2](https://github.com/ajahq/aja/compare/v0.7.1...v0.7.2) (2026-12-26)


### Bug Fixes

* **deps:** build with Go 1.26.12 and update go-jose to 4.1.6 ([#17](https://github.com/ajahq/aja/issues/17)) ([b061dbf](https://github.com/ajahq/aja/commit/b061dbfdcb3d064fecce1fa4cd157bffbb33e928))

## [0.7.1](https://github.com/ajahq/aja/compare/v0.7.0...v0.7.1) (2026-12-04)


### Documentation

* lead the README with screenshots of aja ([#9](https://github.com/ajahq/aja/issues/9)) ([42a0f0f](https://github.com/ajahq/aja/commit/42a0f0f5d3f06eafeb42218436b21f67fb3b52ea))
* open the README with an agent asking for access ([#11](https://github.com/ajahq/aja/issues/11)) ([f188efb](https://github.com/ajahq/aja/commit/f188efb06ff594088ff9be7e9bc5e19bfafa8798))

## [0.7.0](https://github.com/ajahq/aja/compare/v0.6.2...v0.7.0) (2026-12-04)


### ⚠ BREAKING CHANGES

* one repository for aja and its operator ([#1](https://github.com/ajahq/aja/issues/1))

### Code Refactoring

* one repository for aja and its operator ([#1](https://github.com/ajahq/aja/issues/1)) ([aadf622](https://github.com/ajahq/aja/commit/aadf622acf7a657a6dd4446f065aec5dcbb138ff))

### Changed

- **Breaking:** aja and aja-operator are one repository, `github.com/ajahq/aja`, and one Go module. The operator is in `operator/`; its Go import path is `github.com/ajahq/aja/operator/...`. From the next release the operator has the same version as aja, is released with it, and its changes are recorded in this file. The history up to 0.3.2 is in `operator/CHANGELOG.md`. The operator image is still `ghcr.io/ajahq/aja-operator` and the chart is still `oci://ghcr.io/ajahq/charts/aja-operator`.
- **Breaking:** the Helm charts are in `charts/aja-server` and `charts/aja-operator` (they were `deploy/helm/aja-server` and, in the operator repository, `deploy/helm/aja-operator`).
- The repository no longer has a `vendor/` directory. Builds use `go.sum` and the Go module proxy.
- The Kubernetes quick start installs both charts from the checkout, and `--build` builds both images from it. It no longer pulls the latest operator chart from the registry. The guide gives the real time (about 15 minutes) and says what `verify.sh` pulls and deletes.
- CI runs on GitHub Actions only (`.github/workflows/ci.yml`), with every check of the former internal CI. The job `quickstart` tests the server and the operator of one commit together and replaces the two cross-repository compatibility checks. A check `denylist` fails on strings that must not be public.
- The release workflow builds and publishes both images and both charts. A tag must equal the version of both charts.
- The error that aja shows when the operator does not accept the grant format says to upgrade the operator to the version of this aja, and no longer points to a compatibility table.

### Removed

- The publish pipeline from the former internal Git server (`scripts/publish/`, `docs/publishing.md`), the cross-repository compatibility scripts, the compatibility table and the rules for changing the grant format across two repositories, and the settings for the internal image registry.

## [0.6.2] - 2026-12-03

### Added

- The workflow `.github/workflows/release.yml` runs on the public repository for each tag `vX.Y.Z`. It publishes the image `ghcr.io/ajahq/aja-server` (`linux/amd64` and `linux/arm64`) and the chart `oci://ghcr.io/ajahq/charts/aja-server`, signs them with build provenance attestations (the image also with an SBOM attestation), and creates the GitHub release with the agent clients, their checksums and the SBOM. See `docs/releasing.md`.

### Changed

- The chart has `home` and `sources`, so the OCI package links to the repository.
- The Dockerfile cross-compiles on the build host and uses `TARGETARCH`, so a multi-platform build needs no emulation. It has a new target `clients` that holds only the agent clients.

## [0.6.1] - 2026-12-03

### Fixed

- The scripts of the CI compatibility check take the registry from `AJA_REGISTRY` and no longer name a default registry. The check fails when no release of aja-operator is published, instead of passing with a notice.

## [0.6.0] - 2026-12-03

The release for the public repository `github.com/ajahq/aja`: the module path, a Kubernetes-first README, a security design page, a Kubernetes quick start, and operator trust values. Use it with aja-operator 0.3.0.

### Compatibility

The supported pair is the latest aja with the latest aja-operator.

| aja | aja-operator | Grant format |
|---|---|---|
| 0.4.4 and later | 0.2.0 and later | `aja/k8s-grant/4` |
| 0.4.3 and earlier | 0.1.x | `aja/k8s-grant/3` |

### Added

- When an operator answers `unsupported_grant_version`, the request fails with `operator_rejected:unsupported_grant_version`. The message to the agent and the request page name the cluster and the grant format aja sends (`aja/k8s-grant/4`), say to upgrade the operator and show the operator's own message. An operator without the new reason still answers `bad_grant`, and aja shows `operator_rejected:bad_grant` as before.
- CI job `operator-compat` runs the Kubernetes quick start check (`deploy/quickstart/verify.sh`) with this commit of aja and the latest released aja-operator.
- Operator trust values. For a Kubernetes cluster in operator mode, aja writes the `trust:` block that the Helm chart of aja-operator needs: the cluster, the API server, the relying party and one approver entry for each passkey of each person who can approve for the cluster (agents never; public keys only). Get it on the Targets page (panel "Operator trust values", with a Copy button), with `aja operator-values --config FILE --cluster NAME`, or from `GET /api/targets/k8s/{name}/operator-values`. The quick start uses it. The in-app guide "Add a Kubernetes cluster" and `docs/security.md` describe it.
- Passkey fingerprints (`SHA256:` and the base64 of the SHA-256 hash of the SPKI public key, the format of OpenSSH). Each person sees the fingerprints of their own passkeys on the Passkeys page. `GET /api/passkeys` has a `fingerprint` field. The export shows the fingerprint of each approver in a comment, and aja-operator logs it. The fingerprints catch mistakes and old exports. They do not catch an aja that was already compromised at setup: `docs/security.md` lists the checks that do not depend on aja.
- The cluster enforces one quorum and one list of approvers. The export sets `required_approvals` to the largest number that any rule for the cluster asks for, and warns (in the text and, for `aja operator-values`, on stderr) when the rules ask for different numbers or have different approvers.
- A Kubernetes quick start: `deploy/quickstart/kind.sh` makes a kind cluster with aja-server, a TLS proxy and aja-operator. `deploy/quickstart/verify.sh` checks it end to end with a virtual passkey. The guide is `docs/quickstart-kubernetes.md`.

### Changed

- The error for a Kubernetes target in operator mode whose operator is not installed is now clear. aja logs one ERROR line, `cluster "NAME" is set to operator mode, but aja-operator is not installed there (...). Install the operator or change the mode of the target.` It logs the line once, not at every sweep (every 30 seconds), and again if the operator was there and went away. Other cleanup failures keep their own error.
- The Go module path is `github.com/ajahq/aja`.
- The default image in the README, the Compose file and the Helm chart is `ghcr.io/ajahq/aja-server`.
- Sample names, hosts and addresses in tests, examples and docs are neutral (`example.com`, RFC 5737 addresses).
- Comments in the code no longer cite internal task identifiers or documents that are not in the repository.
- The tests that read the maintainer's CI file skip when that file is not present.

## [0.5.13] - 2026-12-01

### Changed

- Rules: Send for approval goes on to the proposal page, and a policy change is approved there with
  the passkey, the same as for People and Targets. The editor no longer approves in place.
- Rules, SSH tab: hosts and logins are two lists, each with an "All hosts" / "Any login" box for
  `*`. A rule that covers every host shows every host ticked; a sentence under the lists says what
  the rule allows; host and login patterns are under "More options".
- Policy, People and Targets errors: with more than one, the page shows the count and the first
  error, and "Show all N" opens the rest.

### Added

- Targets: an "Add SSH host" form (name, address, port, host key, logins) that adds a checked
  `ssh_host` block to the Targets text, ready to review.

### Fixed

- Rules, SSH tab: adding a host pattern after ticking "All hosts" no longer drops the `*`, and a
  removed pattern leaves the list.

## [0.5.12] - 2026-11-19

### Changed

- Web UI polish, no behaviour change: sentence-case labels and table headers instead of capitals; one type
  scale for page and section headings; the Inbox tables no longer break host names, and the side column
  drops the counts the tabs already show (and "How aja works" once setup is complete); the request page
  puts Approve and Deny beside the details, with Allowed and Not allowed side by side and plain sections
  below; the pause button on Agents is a compact red-bordered button; the sign-in card stands alone.

## [0.5.11] - 2026-11-17

### Changed

- Internal: server.go and policy.go split into files by subject; no code change.

## [0.5.10] - 2026-11-17

### Changed

- Internal: removed the unused connector registry and the SSH/Kubernetes connector copies (never used to
  issue); no behaviour change.

## [0.5.9] - 2026-11-17

### Changed

- Internal simplification, no behaviour change: the Slack app, CA rotation, enrolment, the weekly report,
  `aja state verify`, the CLI token-file fallback and the K8s token expiry rule each keep one copy of their
  logic; Slack tests merged where they overlapped. The stale chart `QUESTIONS.md` is removed.
- CI: the `chart-install` job retries the start of its throwaway kind cluster once (after deleting the
  half-made cluster). Only the cluster start retries, never the tests.

## [0.5.8] - 2026-11-17

### Security

- **Requester text can no longer format or fake links in Slack.** One function (`slackClean`, then `& < >`
  escaping) now makes every requester-controlled field inert in both the Slack app and the Slack webhook:
  `* _ ~` and backticks become spaces, and so do control characters, line breaks, invisible format
  characters (bidi overrides, zero-width) and unusual spaces, so a command,
  agent name, host, login, K8s name, person or error text cannot add bold/italic/code, start a `>` quote line,
  or build a fake `<https://...|Approve>` link. The links aja builds itself still render.

## [0.5.7] - 2026-11-16

### Changed

- **`AJA_TOKEN` and `AJA_TOKEN_FILE` are mutually exclusive.** The client (every `aja` command and `aja mcp`)
  now refuses to run when both are set (an empty one counts as unset), and `aja mcp` refuses at start-up.
  Before, `AJA_TOKEN` silently won, so a stale token left in a shell made every call fail with 401 even after
  a good enrollment. This is a deliberate break for anyone who sets both: unset one.

### Security

- **A CA key path that is a FIFO no longer hangs the server.** Reading a configured CA key (the server's keys
  and the SSH connector's `ca_key_file`) now refuses a file that is not a regular file without waiting on it. The
  SSH connector read its key without the mode and type checks; it now uses the same read as the other keys.
- **One check for the request directory on the agent.** The Kubernetes and AWS clients and the `aja request`
  key directory all take the request id through the same `bad_request_id` check before they touch a path.

## [0.5.6] - 2026-11-15

### Security

- **A request id from the broker is never used as a path.** The agent client (the `aja` command, the MCP server
  and the Kubernetes and AWS clients) now refuses an id that is not `req_` followed by lowercase letters and
  digits, with the error `bad_request_id`, and writes nothing. Before, the SSH key directory, the X25519 key and
  the kubeconfig were placed by the id the broker sent, so a hostile or intercepted answer could steer them to
  another directory. The MCP check and this one are now the same rule.
- **Operator mode refuses an over-long credential.** If the operator reports an expiry later than the granted
  time plus 60 seconds, the request now fails with `k8s_error`, as it already did for a direct-mode cluster. Before,
  the broker took the operator's expiry as it was. The real operator never reported one, so this only matters if
  something else writes the grant status.
- **The CA key is checked and read in one open.** The mode check of `ca_key_file` and `ca_next_key_file` now runs
  on the same open file the key is read from, at start and when it is loaded for signing, so the file cannot be
  swapped between the check and the read. Messages are unchanged.

## [0.5.5] - 2026-11-15

### Security

- **The enrollment approval document says what it is.** It now starts with `"version":"aja/enrollment/1"`, as every
  other document a passkey signs carries a version or an action. A review found no way to use one kind of signed
  document as another; this makes the enrollment document explicit instead of distinct only by its first field.
  Enrollments that are already waiting keep the document they were made with.

### Changed

- **One Slack card in Site settings.** The page had two Slack places: "Add Slack" (an incoming webhook) and a card
  for the Slack app. Now there is one "Slack" card. The Slack app is the recommended option. The incoming webhook is
  the simple fallback in the same card ("Add a Slack webhook (simple)"). It posts every event as a new message to one
  channel and needs no Slack app. Slack webhooks that exist already appear in the Slack card. The webhooks card is
  now "Webhooks" and lists JSON and Loki webhooks. Only the page and the docs changed. The API, the permissions and
  the passkey documents are the same.

## [0.5.4] - 2026-11-14

### Changed

- **The test suite is grouped by subject.** The test files have the names of what they test (requests, policy,
  passkeys, agents, k8s, notify, ui and so on), not the names of tasks or releases. Near-identical tests are table-driven tests, and copied setup uses shared helpers. Coverage did not drop. No
  production code changed.
- **A browser test runs again.** The test of the incarnation tag in the browser was in a file that Go builds only
  for `GOOS=js`, so it never ran. It runs now.

### Fixed

- **The agent tag on the pages matches the server for a short id.** For `enrolled:ab` the pages showed `d:ab`, and the
  server `ab`. The pages now take the last 4 characters of the id after the colon, as the server does.

## [0.5.3] - 2026-11-14

### Added

- **The Slack app.** Set `slack.bot_token_file` (a file with the bot token, mode 0600 or stricter) and aja posts to Slack
  channels and sends direct messages. An admin adds up to 20 Slack channels in Site settings and chooses the groups of
  notification for each: requests, agents, policy changes, pause and resume, keys and CA rotation, the refusals summary
  and the weekly report. Each request is one message in each channel. aja posts it when the request is made and updates
  it in place when the request is approved, denied, issued, revoked or expired. It keeps the channel and the message
  time of each request in the new file `slack.json`, so the update works after a restart. A message has a link button,
  "Open in aja". Slack never approves: the approval is always a passkey on aja's page. Without the token file the
  feature is off and the pages say how to turn it on. The incoming-webhook Slack format works as before.
- **Direct messages in Slack.** A person links their Slack account in Your settings, in the Notifications tab. aja
  sends a 6-digit code to that Slack member, and the person types it in aja within 10 minutes. Only then is the link
  saved. The person then gets direct messages for what they would get on ntfy, with ntfy or instead of it. An owner sees
  each link in Site settings and can remove it. The one-time passkey link of a re-key still goes to ntfy only.
- **Slack channel changes need a passkey.** Add, change, test and remove of a Slack channel need a passkey over a signed
  document, as for webhooks. The docs say that everyone in a Slack channel sees every request sent to it. When an owner
  removes a person's Slack link, that person cannot link again for 24 hours. The audit entries of a link and a removal
  carry the Slack member ID. Text from an agent cannot format a direct message. Asking to link a Slack account that is
  already linked gives no sign of it.
- **The Slack app manifest.** The docs show it and `/docs/slack-app-manifest.yaml` downloads it. It asks for two
  scopes, `chat:write` and `im:write`. aja does not look up people by email, so `users:read.email` is not needed.
- **Chart.** The Secret may hold the key `slack_bot_token` (`secrets.create.slackBotToken` for tests). Set
  `config.slack.bot_token_file` to `/etc/aja-secrets/slack_bot_token`. The network policy needs slack.com on TCP 443 in
  `networkPolicy.egress.extra`, and the chart now asks for it when `config.slack` is set.

## [0.5.2] - 2026-11-14

### Changed

- **Less code, the same behaviour.** A clean-up pass deleted unused code and merged duplicate helpers: about 900 lines
  of Go, 100 lines of CSS and 1100 lines of tests. Endpoints, fields, error codes, file formats and pages do not
  change. The unused script `/static/signout.js` is gone: no page loaded it.

### Fixed

- **The chart install test removes leftover test clusters.** A CI job that is cancelled or times out is killed before
  its cleanup runs, so its kind cluster stays on the runner and new clusters then fail to start. The test now removes
  every `aja-ci-*` cluster older than 30 minutes before it starts. A run never lasts that long, so a cluster in use is
  never removed.
- **The ntfy help line shows once on Your settings.** After you edited and saved the Notifications card, the line "In
  the ntfy app: Subscribe to topic ..." and its Copy button showed twice, and again after each save. The card now
  replaces the line. An old test result also stayed on the page after a later save or a good test. Save, Edit, Remove
  and Send test now clear it, so only the latest result shows.

## [0.5.1] - 2026-11-14

### Added

- **The agent client is downloadable for macOS and for Linux arm64.** The image holds the `aja` client for linux/amd64,
  linux/arm64, darwin/amd64 and darwin/arm64 in `/clients`, with a `SHA256SUMS` file. `GET /download/aja?os=&arch=` and
  `/download/aja.sha256?os=&arch=` serve the client for a platform. A bad value is 400, and a missing file is 404. With
  no query, the server still serves its own binary. `GET /download/install.sh` is a POSIX script that finds the system,
  downloads the client from the `public_url`, checks the checksum and installs `./aja`. The Get started and Connect an
  agent pages use it. On macOS, download with `curl`, not a browser: the binaries are not signed. A new CI job,
  `clients`, cross-compiles the four clients on every branch.
- **The Helm chart can make the issuer ClusterRole of direct-mode Kubernetes.** Set `rbac.k8sConnector.createClusterRole`
  to `true` (default `false`). The chart makes the ClusterRole `<release>-issuer` and binds it. The role holds the
  issuing rights (service accounts and their tokens, roles and role bindings) and the rules that you list in
  `rbac.k8sConnector.grantableRules`. With no rules, aja can grant nothing, and the install notes say so. The render
  fails when a rule has `escalate`, `bind`, `impersonate` or `*`. The chart install test now uses this option.
- **The image job prints the pushed digest.** It prints `IMAGE_DIGEST=sha256:...` (the digest that the registry
  reports) and writes it to the job summary, so you can pin the image by digest.

### Changed

- **The chart render tests of every chart version run in CI,** not only those of 0.4.x (`-run Chart[0-9]`).
- **The visual check covers more and no longer differs from run to run.** It looks at `/report`, `/docs/get-started`,
  `/docs/keys`, `/docs/report` and the Site page with a staged CA rotation. The test fixture uses fixed keys, and the
  random pool agent names are masked in the screenshots. A run of a tag against itself has no differences.

## [0.5.0] - 2026-11-14

### Documentation

- **The in-app docs are reorganised by the task of the reader.** There are seven categories: Get started, Connect
  targets, Agents, Approving and policy, Operating aja, Reference and Security. The side nav shows the category of the
  page that you read, and it scrolls on a short screen. Each page opens with a sentence that says who it is for. A page
  with four sections or more has a list of contents, and every section has an id that you may link to.
- **New page "Get started".** It leads from nothing to a first approved SSH request in about 15 minutes with
  `deploy/compose`. A test checks its commands and texts against the compose files, the config loader, the policy
  compiler and the enrolment route.
- **New pages:** Upgrade aja, Approver agents, Passkeys, sessions and lost devices, Change the policy, Backups and
  restore, Keys and key rotation, Monitoring and the audit log, Pause all new requests, Threat model and Accepted risks
  in a deployment. They hold sections that were on Operations, Roles, Policy language and Notifications and webhooks.
  The old URLs keep working: `/docs/agent-approvers` now redirects to `/docs/approver-agents`. A section that moved
  keeps its id on its new page, and `/docs/operations` lists where each section went.
- **New page "Weekly report"** (`/docs/report`) and a rewritten "Backups and restore" page. The restore page now says that
  the restored audit log does not record what the restore lost, and how to list it with `aja state verify --newer-audit`.
  It says that a restore signs every person out. The config reference names `reports`. The Inbox checklist links to
  `/docs/add-ssh-host` and `/docs/connect-agent`.
- **Get started and Connect an agent use `aja enroll`.** The ntfy step uses ntfy.sh with a private random topic and needs
  no config edit. The restore page says that a backup leaves out only `./sessions.json`. The test of Get started also
  checks the flags of `aja enroll` and the ntfy setting of the compose config.
- **Keys and key rotation** now describes the rotation with no outage (generated keys, configured keys and Helm
  `secrets.keys: [ca_key, ca_key_next]`), and the config reference names `ca_next_key_file` and `ca_rotation`.
  `aja keys repin` is the break-glass path only.
- **Fixed text that was wrong.** The rotation steps of the SSH CA and of the SAML key now include `aja keys repin`
  (aja refuses to start with a key that is not the pinned key). `/docs/approvals` no longer says that every policy change
  ends standing approvals and charters: a change ends them only when it touches what they were approved under. The page
  for an SSH host showed `deploy@web1 deploy` as the principal file. The file needs only `deploy@web1`. The pages no longer
  describe `agents` in the server config or say that `public_url` must be https (http works on `localhost`). The compose
  README names the real default tag, says that the `./secrets` mount stays and no longer says that a normal join uses
  `aja join`.

### Added

- **A weekly access report.** The new Report page (`/report`, owners and admins; a member gets 403) is the digest a security
  team asks for first. Pick the last 7 days (the default), the last 30 days or a range of dates. It shows the access that
  was granted per agent and target (count, total time and approvers; the top 10 and the full table), who approved and who
  denied, what is still alive now (active grants, standing approvals and charters, with their expiry), the refusals by code
  and agent (the counts of the coalesced summaries included), the changes worth a look (new agents and pools, removals and
  suspensions, policy changes with the ones an owner signed marked, passkeys, CA and key pins, emergency pauses) and the
  agent and target pairs that got access for the first time in the window. `GET /api/report?from=&to=` returns the same data
  as JSON, and `GET /api/report/export` as a CSV or JSON download. The audit log is read as a stream and only the window is
  decoded, so a large log costs time and not memory. The report stores nothing.
- **Optional weekly push.** With `reports.weekly_push` on (default off), aja sends the owners a short ntfy summary with a
  link to `/report` on Monday at `reports.weekly_at` (default `08:00`, server local time). The push goes through the
  outbox. aja records the week in the state file before it queues the push, so one week never sends twice, also across a
  restart. Switching the push on records the current week and sends nothing until the next Monday.
- A `policy_applied` audit event has `owner_signed: true` when an owner signed the change.

- **CI job `chart-install`.** It installs the chart into a throwaway kind cluster and checks that the server starts:
  init container, read-only Secret mount, projected token and CA under `targets/`, NetworkPolicy with egress, persistent
  volume, limits. It then upgrades from the last release and checks the pod restarts with the same CA key. `image` and
  `chart-publish` need it. See `docs/ci.md`.
- **`aja state verify --config FILE [--newer-audit FILE]`.** An offline check of the state directory, for use after a
  restore. It reads files only and writes nothing. It checks that the state, passkeys and audit files read, that the CA
  key and the SAML certificate match the pins, and that the three policy texts and their version files agree. It
  exits non-zero on a problem that would stop the server. It prints the counts that the post-restore checklist needs
  and the time of the last audit event. With `--newer-audit` (the log of the old volume, or the WORM copy) it lists the
  events that the restore lost, such as `passkey_removed`, `standing_revoked` and `agent_suspended`.
- **A restore drill test** (`TestRestoreDrill`). It backs up a running server by a copy in random file order and by the
  tar command of the backup CronJob, changes state, wipes it, restores it and checks the result.
- **`aja enroll`.** A normal agent now joins with `aja enroll --server URL --name NAME [--description TEXT] [--label L ...] [--wait]`.
  The command makes a random token, writes it to `~/.aja-poc/agents/NAME/token` (mode 0600) and sends the enrolment
  request. It prints the enrolment id, the page where an owner approves, and the token file path. It never prints the
  token. It refuses to overwrite an existing token file, and it removes the file again if the server refuses the
  request. `--wait` polls until an owner approves, or refuses, or the request expires. The agent skill and `aja --help`
  name this command. The MCP server has no enrolment tool for a normal agent, so it is unchanged.
- **SSH CA rotation with no outage.** An owner stages a new CA key, switches to it, and aja retires the old key by
  itself. The phase (`steady`, `staged`, `switched`) is in the state file. While staged, `/ca.pub` lists both keys,
  the current key first, one per line, and the current key still signs. After the switch the new key signs, and the old
  key stays in `/ca.pub` until every certificate it signed has expired (the latest expiry of any certificate it signed, or the switch plus the SSH TTL ceiling if later, plus one hour). Then the
  rotation completes: the old key leaves `/ca.pub`, and aja deletes it when aja made it.
- Stage, switch and cancel are owner actions in Site settings. Each needs a passkey over a decision document with a
  one-shot nonce. Each is audited (`ca_rotation_staged`, `ca_rotation_switched`, `ca_rotation_cancelled`, and
  `ca_rotation_completed`, with `fingerprint` and `old_fingerprint`), and each sends a push to the owners.
- The switch is refused until the rotation has been staged for `ca_rotation.min_staged` (default `24h`, at least `1h`), so hosts have
  time to fetch the new `/ca.pub`.
- The pin is now a set: the key in use, plus the next key (staged) or the old key (switched). A start with any other
  key is refused, with a message that says what to do.
- A generated CA: aja makes the next key in `keys/ssh_ca_next`. A configured CA (`ca_key_file` set): the deployer sets
  the new key as `ca_next_key_file` before staging. After the switch, the deployer sets `ca_key_file` to the new key and
  removes `ca_next_key_file`. A configured rotation completes only after the running config has done that.
- `GET /api/ca` (owners and admins) shows the phase, the fingerprints and the times. `/ca.pub` stays public and has
  public keys only. `aja keys repin --kind ssh_ca` drops a rotation in progress. It refuses when the switched rotation's `ca_key_file` holds the retiring key (no silent rollback).
- Helm: `secrets.keys` accepts `ca_key_next`, which sets `ca_next_key_file` to `/etc/aja-secrets/ca_key_next`. It needs
  `ca_key`. An ExternalSecret that syncs it must list it.
- Agents do not change: a certificate validates on every host that trusts both keys.

### Fixed

- **`aja state verify` accepts what the server starts with in each phase of an SSH CA rotation.** It compared only
  `ca_key_file` with the pin, so a restored staged or switched state failed. It now uses the loader of the server. A
  test covers each phase with generated and configured keys.

- **Helm chart: `secrets.create` made an empty Secret.** The template read `secrets.caKey`, `secrets.slackURL` and
  `secrets.oidcSecret` instead of `secrets.create.*`, so the Secret had no keys and aja did not start with
  `secrets.keys: [ca_key]`. The Secret now holds the values. A render test covers it.

- **The first audit event after a restore, or after a crash in the middle of a write, is no longer lost.** A copy of the
  audit file made while aja runs (a backup) can end in half a line with no newline. aja appended the next event to
  that half line, and the reader skipped both. Now aja ends the half line with a newline at start. The reader skips and
  counts that one line, and the next event is whole. Found by the new restore drill.

### Changed

- **Compose: ntfy works without a config edit.** `deploy/compose/config.example.json` sets
  `ntfy.allowed_hosts` to `["ntfy.sh"]`, so a person can use the public ntfy.sh with a private random topic. The
  server default is unchanged: an empty list still allows no ntfy server.
- **Helm backup leaves out `sessions.json`.** A restore now signs everyone out. Before, it could revive a session that
  ended after the backup. The other state files are backed up as before.

## [0.4.9] - 2026-11-14

### Changed (upgrade note)

- **A key path that the config sets must exist, or aja does not start.** Before, a `ca_key_file` or SAML key path under
  `/etc/aja-secrets` that did not exist was replaced silently by a key that aja made in `keys/`. Now the start fails with
  a message that names the path and says "remove the setting to let aja generate a key". aja makes a key only when the
  setting is absent. The pinning of the CA and SAML keys in state is unchanged.
- **Helm chart: `secrets.keys`.** The chart sets `ca_key_file` only when `secrets.keys` lists `ca_key` (default: none
  listed, so aja makes the key). It sets the SAML paths only when `aws.saml.existingSecret` names a Secret. The render
  fails for an unknown `secrets.keys` entry, and for `secrets.create.caKey` without `ca_key` in `secrets.keys`.
  **Upgrade:** if your Secret holds `ca_key`, add `secrets.keys: [ca_key]`. If you do not, aja makes no key: it refuses to start
  with "the SSH CA key <path> is missing, but this installation pinned the CA <fingerprint>". On a fresh install the chart
  refuses to render when `secrets.externalSecret.properties` syncs `ca_key` and `secrets.keys` does not list it. A SAML Secret needs no change.
  If you list a key that the Secret lacks, aja refuses to start with the missing-path message.

### Documentation

- The security docs now match the code. The state volume and every backup hold the generated SSH CA, SAML and session
  keys (unless you supply key files), personal ntfy tokens, webhook URLs and secrets (`site.json`), fleet keys, passkey
  public keys, policy texts and the audit log: a backup is as sensitive as the keys. Only operator-mode Kubernetes tokens
  are sealed. A policy change ends a waiting request, a standing approval or a charter only when it touches it. The
  enrollment token is sent with its hash (`not_available`). Sessions last 8 h (1 h idle) and survive a restart. A lapsed
  charter is deleted. AWS `role_config_changed` is reported as `aws_error`. The `/r/{id}` link and the pending grant are
  public and show the request scope. Compose publishes on `127.0.0.1` only. Standing use has limits through the request
  limits. Other small corrections (`proxy_hops`, subcommand list, SAML sign-in, agent denial of AWS requests).

## [0.4.8] - 2026-11-13

### Security (agent side, from the agent-side review)

- The agent-side HTTP clients (`aja`, the K8s and AWS clients, and the pool join) **no longer follow redirects**. Go's
  default re-sent the bearer token to a same-host (any port) or subdomain target named by a 3xx. All of them now come from
  `client.NewHTTPClient`, and a 3xx is an error (`redirect_refused`).
- `aja_create_worker` no longer returns the worker's one-time token into the model's context. It writes it to a 0600
  file under `~/.aja-poc/agents/.workers/` and returns the path (`token_file`).
- `~/.aja-poc/requests` and `~/.aja-poc/agents` are checked after they are created: a symlink, a directory that is not
  yours or one with group/other access is refused (not silently changed).
- `ReadFleetKey` uses the keystore's key-file check: a symlink, a non-regular file, a file you do not own or one with
  group/other access is refused.

## [0.4.7] - 2026-11-13

### Security (chart and docs, from the deployment review)

- Chart: **egress NetworkPolicy** (`networkPolicy.egress`), on by default when `networkPolicy.enabled`. Default deny: DNS
  (`dnsNamespace`), the API server (`apiServerCIDRs`, `apiServerPorts`) and the explicit `extra` list (`name`, `cidr`,
  `except`, `ports`) of the OIDC issuer, ntfy, webhooks, AWS STS and other clusters (never the SSH hosts: aja only signs certificates). A `0.0.0.0/0` entry must carry `except` with the private ranges. `allowAll: true` is the escape hatch.
  **Upgrade note:** with `networkPolicy.enabled` and `config.oidc`, `config.webhooks`, `config.ntfy`, `config.hosts`,
  `policy.targets` or `aws.enabled` set, the render now FAILS until `networkPolicy.egress.extra` lists the
  destinations (or `egress.enabled: false` / `allowAll: true`). With `rbac.k8sConnector.enabled`, `apiServerCIDRs` is required.
  Egress rules need a CNI that enforces them.
- Chart: `image.digest` (repository@digest; the tag is ignored) and `backup.image.digest`.
- Chart: the init container is the aja image itself and runs the new `aja copy-secrets` command (no busybox, no Docker Hub
  pull). `initImage.repository/tag/digest` override it. **Upgrade note:** the init container now needs the image to be
  the same release as the server (it is, by default); `initImage.*` is new and the hard-coded `busybox:1.36.1` is gone.
- Chart: default resource limits for the server (500m / 512Mi), the init container and the backup job (`backup.resources`).
- Chart: the pod token and CA at the 0.3 paths (`kube-api-access`, `/etc/kube-ca`) are projected only while `config.clusters`
  is still in the values. A 0.3 install can still upgrade directly: the first start of 0.4 checks those files before
  the migration moves them, so keep `config.clusters` in the values for that first start, then remove it. Otherwise only the
  token of `/etc/aja-secrets/targets` (with `rbac.k8sConnector.enabled`) is projected: one token, one path.
- Docs: SECURITY.md and the Operations page have **Accepted risks in a deployment** (an agent host with cluster-admin,
  merge rights on the GitOps path of the trust root, plaintext state and backups, cluster-wide Secret readers).

## [0.4.6] - 2026-11-13

### Security

From the whole-system review of 0.4.5 as a malicious member and as a stolen approver device. Blunt rules.

- **Upgrade note, sessions:** a session now lasts 8 hours from sign-in (it was 12) and ends after 1 hour with no
  page load or state-changing request (background polls do not count). Everybody is signed out at most 8 hours after the upgrade, and a restored session that was idle for an hour
  is dropped at the first start. A restart still keeps sessions: to end them, use sign out everywhere or an owner.
- **Upgrade note, passkeys:** a passkey added to a person who already has one is no longer in force at once. An owner
  other than that person approves it; when that person is the only owner it applies after 24 hours unless cancelled.
  The first passkey (setup, invite, first SSO passkey) is unchanged. Pending additions are in memory: a restart drops
  them.
- **Upgrade note, sessions end more often:** removing any passkey of a person ends all of that person's sessions (it
  ended only the ones made with that passkey), including the session that removed it. A policy change that leaves a
  person with no role and no team signs them out.
- **Upgrade note, members:** a member now reads less. `GET /api/people` shows only themselves, `GET /api/catalog` only
  the targets of the rules they may approve, and `GET /api/audit` (and its export) only events about requests and
  proposals they approved, denied or may decide. People who may read the People text (approvers of a text), owners and
  admins are unchanged. A member may pause once; an owner or admin clears the flag.
- Passkeys: an owner can list every person's passkeys (name, created, last used, credential id) and remove any one of
  them with a passkey signature (audited, pushed). A rogue passkey on a stolen device can now be found and removed.
- Passkeys: a passkey addition (requested, applied, cancelled), a removal, a re-key and a created invite are pushed to
  the personal ntfy channel of the person and of every owner, with the source address.
- Sessions: sign out everywhere (`POST /api/me/signout-all`, a button in Your settings), an owner can end all sessions
  of any person (`POST /api/people/{person}/signout`), 8 hours absolute and 1 hour idle. `docs/identity.md` and the docs
  in the app no longer say that a restart ends all sessions, or that sessions are only in memory.
- Pause: an owner or admin pauses freely; a member once, then 403 `pause_used` until an owner or admin clears the flag
  (shown on People; audited as `site_pause_refused` and `pause_flag_cleared`).
- Recovery: an owner can remove all passkeys of a person and issue an invite for the same name (re-key), signed with
  their passkey, audited and pushed. The name is kept so that a restart in between does not retire it. The docs have
  the step by step list for a lost or stolen device.
- CSRF: the `X-Aja` check applies to every method that is not GET, HEAD or OPTIONS on a session route (PUT and PATCH
  too). `PUT /api/agents/{name}/display-name` had no check.
- Re-key is a pending action (found in review: one owner could re-key another person and redeem the invite with their
  own key, becoming that person and so beating the two-person rule). A second owner, not the asker and not the person,
  approves it with a passkey; with no second owner it applies after 24 hours unless cancelled. No link is returned until
  it applies. Asked, cancelled, applied and used are pushed to the person and all owners. **Upgrade note:** `POST
  /api/people/{person}/rekey` now answers `pending` and no `url`.
- Re-key link (second review): the invite link of a re-key is returned once, to the approving owner (never the asker),
  or pushed to the person's own ntfy channel (when the person agreed, or when the 24 hour timer applied it because no
  second owner exists). It is not in `GET /api/rekeys`. A re-key with no second owner is refused with 409
  `needs_second_owner` when the person has no personal channel. The person may approve their own re-key. After a
  cancelled re-key, 24 hours cooldown (409 `rekey_cooldown`). **Upgrade note:** a lost link means a new re-key.
- The documents of ending sessions and clearing a pause flag carry a one-shot nonce.
- `GET /api/standing` and the grant by id of a decided request are scoped for a member like the inbox.
- Member reads: `/api/policy`, `/api/policy/history` and `/api/policy/check` no longer give a member the team members
  or the owners and admins, `/api/inbox` shows a member only the requests they may decide or decided.
- Ending a person's sessions and clearing a pause flag need the owner's (admin's) passkey signature. **Upgrade note:**
  `POST /api/people/{person}/signout` and `.../pause-flag/clear` take an assertion over a document.
- After a pending passkey addition is cancelled, a new one for that person is refused for 24 hours.
- The idle clock restarts only after the CSRF check passes.
- Not changed: any session can still list pending invite names, standing approvals, charters and agents (names only,
  no tokens).

## [0.4.5] - 2026-11-13

### Security

From a whole-system review of 0.4.4 as a malicious agent. Blunt rules, no clever mechanisms.

- **Upgrade note:** every existing `allow` rule whose command uses a glob (for example `systemctl status *`) is now
  refused. aja still starts and logs a warning, but no other Rules or Targets change applies until a change removes
  every refused item from that text.

- Policy compile, `allow` rules: `commands` are exact strings, with no `*` or other glob character, and may not name a
  shell or an interpreter anywhere (path, case and version digits ignored), may not be `su`, `sudo -i`/`-s` or a wrapper
  with no program, may not start with `chroot`, `runuser`, `pkexec`, `systemd-run`, `script`, `screen`, `tmux`, `ssh`,
  `vi`, `vim`, `nano`, `less`, `more`, `man`, `socat`, `nc`, `ncat`, `xargs`, `flock`, `nohup`, `timeout` or `watch`,
  and refuse `find -exec/-execdir/-ok`, `--to-command`, `core.pager` and `-exec` (`broad_command`, naming the rule). An
  `allow` rule with `commands = ["*"]` was an unattended shell. Approve rules may still hold all of these.
- Policy compile: `*` is refused as a Kubernetes verb or resource, in rules and in the Targets text
  (`wildcard_not_allowed`), and a request with `*` in a verb or a resource is refused (`bad_request`). A deny rule
  compared text, so a requested `*` slipped past it.
- Policy compile: `deny` rules may not have `commands` (`deny_commands`). A command deny list cannot be enforced
  (`rm  -rf`, `/bin/rm`, `ls; rm`). Deny the host or login, or use an allow list of commands.
- Policy compile: host, cluster and namespace names and logins are lowercase ASCII only (`bad_name_chars`), so the
  glob of a rule and a request read the same text.
- Migration: a running aja that holds any of these four in its texts still starts. At start it logs one WARN for each
  (text, line, column, rule). A proposal is compiled strictly across all three texts. While any text still holds such an
  item, only a Rules or Targets proposal that removes some of them and adds none may apply; any other proposal fails
  with a message that names the rule and says to fix it first. `GET /api/policy` and `POST /api/policy/check` return
  these as `warnings`, and the People, Targets, Rules and proposal pages show them. The 0.3 migration and the owner
  baseline are read as before. `aja policy check` is strict.
- Audit: a refusal is no longer written once a minute for each agent and code. It is written once a minute for each
  agent, incarnation, code and target (host, login, command, cluster, namespace, rules, AWS scope). The ones left out
  are counted in a `refusals_coalesced` event (`count`, `error`, `reason`) when the minute ends, so nothing vanishes.
  The number of live keys is capped (2048). Over the cap, an agent's refusals go into one overflow bucket for that agent
  and code; its summary carries no target, only the count.
- Audit: an unknown host, cluster, account or role (`request_refused`), a refused agent decision
  (`agent_decision_refused`), a refused charter (`charter_refused`) or worker (`worker_refused`), and a failed agent
  token (`auth_failed`, with the client address; never the token) are audited, coalesced the same way. A failed token
  is keyed by the client network (IPv6 /64, IPv4 address), at most 60 new networks a minute; the rest are counted in one
  global summary without an address. `auth_failed` is not in the default webhook events: a webhook gets it only when its
  `events` list names it. It is always in the audit log.
- At most 5 charters per supervisor incarnation wait for a decision (429 `too_many_open_charters`). Lapsed charters are
  deleted by the sweep one hour after their approval window. The ntfy push for a charter is sent once a minute for each
  supervisor incarnation.
- The public `POST /api/agents/enroll` answers 409 `not_available` (one code, one body) for a taken name, a retired name
  and a taken token. It said `name_taken` and `token_taken`. Names are not secret: a caller can still tell that a name
  is taken. What the change hides is which of the two (the name or the token) was refused, and, with the token proof
  below, whether a token hash is live.
- Enrolment proves that the caller holds the token: the request carries `token` next to `token_sha256`, aja checks the
  hash (`token_required`, `token_mismatch`) and stores only the hash. A hash that was seen cannot be enrolled by another
  caller. **Clients that enrol must send `token`** (the agent skill and the docs say so). The pool join already signs.
- The risk label of a request is `high` for an SSH command with `;`, `|`, `&`, a backtick, `$(`, `>`, `<` or a newline,
  and for the Kubernetes verbs `escalate`, `bind`, `impersonate`, `deletecollection` and `*`.

## [0.4.4] - 2026-11-13

### Security

- Operator mode: the grant format is now `aja/k8s-grant/4`. It adds `approvals_required` (1 to 16) to the signed
  bytes: the number of distinct approvers the matching rules need. Matching rules whose approver teams share a person (directly or through another rule) count as the largest `approvals` among them; rules whose teams share nobody add up. The number is never more than aja itself enforces, and is capped at 16. The operator (0.2.0 and later) needs that many
  distinct passkey signatures, so a compromised aja or a client-token holder can no longer get access from fewer
  signatures than the rule demanded. Deploy the operator first. Requests made in between fail with
  `operator_rejected:bad_grant`.
- The approval page shows "Needs N approvals" from the signed grant.
- Waiting operator-mode requests from 0.4.3 are cancelled at start (`grant_format_changed`), and a policy change that
  alters the number of approvals cancels the waiting request (`policy_changed`). The agent asks again.

## [0.4.3] - 2026-11-11

### Fixed

- ntfy: personal channels were silently ignored after the upgrade from 0.3 when `ntfy.allowed_hosts` was empty. In 0.3 the
  host of `ntfy.url` was allowed by itself. In 0.4 it is not. The refusal of a config with `ntfy.url`, and the Helm
  `fail`, now say to add the host to `ntfy.allowed_hosts` and show the line.
- ntfy: at start, aja logs a warning for each person whose saved channel is on a server that is not allowed (person and
  host, never the topic or token). With no `allowed_hosts` at all it logs one warning. The person sees the same note
  in their Notifications tab.
- ntfy: the log line "ntfy: nobody to notify" now gives `no_channel` and `host_not_allowed` counts.
- Docs: `aja k8s --help` and the in-app docs explain the rule format `resource:verb[,verb][:name[,name]]`. Only `get`,
  `list` and `watch` may leave out the name. Other verbs, such as `delete`, need a name (`names_required`).

### Security

- Build with Go 1.26.11 (GO-2026-6859 in `net/http`). CI and the Dockerfile pin the exact image tag.

## [0.4.2] - 2026-11-09

### Fixed

- Helm: the in-cluster CA in the `target-secrets` volume is mode 0444. A configMap file is owned by root, so with 0400
  the server (not root) could not read it and stopped at start (`kube-ca.crt: permission denied`). A chart test guards it.

## [0.4.1] - 2026-11-09

### Fixed

- Helm: the 0.4.0 pod did not start with `rbac.k8sConnector.enabled` (StartError: the projected `target-secrets` volume
  is mounted at `/etc/aja-secrets/targets`, inside the read-only secrets mount, and the runtime could not make the mount
  point). The `copy-secrets` init container now makes the directory first. A chart test guards it.

## [0.4.0] - 2026-11-10

### Changed

- A failed write of the state, passkeys or policy file, where memory had already changed and the code only logged, now stops the process (exit 1, log line `FATAL`). The orchestrator restarts it and aja loads what is on disk.
- Fencing: at start aja writes a random token to `.lock-token` in the state directory and reads it again before each write of the state, passkeys, policy, audit log and outbox. A different token (another instance took the lock over, for example after a lease loss) stops aja (exit 1, `FATAL`). The NFS mount must not use `nolock` or `local_lock`.
- An approval, an auto-approval or a denial that cannot be stored now stops aja before any caller can read the certificate or the decision (it returned a 500 to the approver while the agent could still poll the certificate). A denial writes its audit line before the state.
- The emergency pause survives a restart even when its state write failed: at start aja reads the last pause or resume event in the audit log and starts paused when the state file does not have the pause. The pause page text changed to match.
- A stop signal while aja waits for the state lock ends the wait at once (exit 0). `/readyz` runs one probe at a time, and aja removes leftover probe files at start. A webhook delivery that the hook no longer wants (or that finds a full queue) is dropped at restart, with a log line.
- aja flushes the audit file to disk after each line. If an audit line cannot be written, aja stops (exit 1, log line `FATAL`) for every operation, so no operation succeeds without its audit record.
- aja flushes the directory after the rename of each state, passkeys, policy, history and site file.
- `/readyz` tests the state directory with a write, a rename and a remove, bounded to 2 seconds and cached for 10 seconds (it was a create and a remove, cached for 5 seconds).
- Compose upgrade from 0.3.24: the init step no longer makes `secrets/ca_key` and the `./secrets` mount is gone. Keep your CA: copy `secrets/ca_key` to the state volume as `keys/ssh_ca` (mode 0600), or keep the mount and the `ca_key_file` line. An installation with state and no pin refuses to start when the configured key is missing.
- Helm: the SSH CA key in the secret is optional: with `ca_key` in the secret aja uses it as before (an upgrade keeps its CA); without it aja makes its own key in `keys/ssh_ca` on the state volume. `aws.saml.existingSecret` is
  optional. The Compose quick start no longer makes a CA key.
- Backups of the state directory now contain the keys. Protect them like the keys.


- **Breaking: the policy is three texts.** The single policy file is replaced by People (`people.aja`), Targets
  (`targets.aja`) and Rules (`rules.aja`) in the state directory. aja compiles them together as one model with one
  version number. People has `roles`, `team` (the old `group`), `sso` (the old `oidc.subjects`) and `governance` (the old
  `settings` approvers, with an approver list and a count for each text). Targets has `ssh_host`, `cluster`,
  `aws_account` with `role` blocks and `limits` (the old `hosts`, `clusters`, `aws.accounts` and the two TTL limits of
  the config). Rules has `rule` blocks and a `settings` block (approval window and default reason). A rule may name
  `role:owner` or `role:admin` as approvers. A missing team, role or target, a rule wider than its target and a host
  pattern that matches no target are compile errors that name the text, the line and the column. The keyword `group`
  is refused: write `team`. The links go one way: Rules name People and Targets, and the other texts have no syntax to
  name a rule. A secret is never in a text: a cluster names its CA and token file by name, as a file of `secrets_dir`.
- **Breaking: keys moved out of the config.** `agents`, `hosts`, `clusters`, `aws.accounts`, `policy.max_ttl_seconds`,
  `policy.k8s_max_ttl_seconds` and `oidc.subjects` are not config keys any more. A config that still has one is refused
  once the model exists, and the message names the key and where it went. New keys: `secrets_dir` (default `secrets` in
  the directory of `state_file`) and `seed_dir`. `policy_file` is only the 0.3 file that the migration reads.
- **Migration, once, at the first start of 0.4.** aja compiles the 0.3 policy with the 0.3 config, writes the three
  texts, and refuses to continue unless they compile to the same policy and the same limits (every request gets the
  same answer). Each config agent becomes an enrolled agent with the same name, token hash, approver key, labels,
  incarnation and suspension. The old files stay as `policy.aja.pre-0.4`, `config.json.pre-0.4` and `*.pre-0.4` in the
  history directory. The config file loses the moved keys. The audit log has the event `model_migrated`. A
  config that cannot be rewritten (a read-only ConfigMap) is logged, and the next start refuses it until the keys are
  removed. Back up the state directory and the config before you upgrade.
- **Change control for all three texts.** A proposal changes exactly one text: People, Targets or Rules. The passkey
  signs the digest of the proposal document, which holds the text name, the proposed text and the model version. The
  document format is `aja-poc/policy/2`. An apply needs the model version to be unchanged. If another change was
  applied first, the proposal is void and the page says: "This proposal was checked against model vN. The model is now
  vM. Propose the change again." A proposal expires after 1 hour. Governance in the People text says who approves each
  text and how many approvals it needs. A change to People or to governance always needs an owner too. At apply, aja
  checks again that each counted approver is still eligible under the People text in force.
- **The owner check reads the whole model.** A change that makes access easier needs an owner signature. aja compares
  the whole compiled model before and after, and against the last owner-signed model. The proposal page lists each
  finding in plain words. The kinds are: roles, sign-in subjects, allow rules, deny rules, approvers, governance, reach
  of existing patterns (a new host that `web*` matches), wider ceilings and targets that point to another place.
- Rule and proposal pages show a pattern as its meaning: how many agents or hosts it covers now, and what will make it
  cover more later (a new agent with the label, a host added to Targets).
- A Targets apply reloads the connectors without a restart. The connector tables are replaced as a whole under the
  server lock, and a request in flight keeps the table it started with.
- The "Finish setup" card makes a People proposal. The pages are People (the old Teams page, with teams), Targets and
  Rules. Each has the editor, the compile errors, the history and the proposals of its text.
- Helm chart, in-cluster Kubernetes: when `rbac.k8sConnector` is on, the chart mounts the pod token and the cluster CA
  under `/etc/aja-secrets/targets/`, and the migration maps `/etc/kube-ca/ca.crt` and the service-account token path
  to them. A 0.3 deployment migrates without manual steps.

### Added

- An apply of a policy text ends only what it changes. Before, any apply (even a comment) cancelled every waiting
  request, removed every standing approval and revoked every charter. Now aja evaluates each of them again under the
  new model and keeps it when the decision, the requirement rules, the number of approvals, the people who may
  approve, the `max_ttl` of each rule and the target with its ceiling are all the same. What it cannot compare ends as
  before. A kept item gets the new model version. A kept waiting request loses the approvals of people who are no
  longer eligible, and keeps waiting. What ends is audited with `policy_changed: <what differed>`, and one
  `kept_after_policy_change` event gives the counts. Issued access is never changed.
- One instance only. At start, aja takes a POSIX `fcntl` lock on `.lock` in the state directory (NFSv4 and AWS EFS support it). A second instance logs `another aja instance holds the state lock (host X pid Y since T); waiting` and retries every 5 seconds, so a failed node heals when its NFS lease ends (about 90 seconds).
- Notifications and webhook deliveries survive a restart. aja queues them in `outbox.jsonl` in the state directory (no token, topic URL, webhook URL or secret), sends again what did not end, with the usual backoff, and drops what is older than 24 hours.
- aja makes its own keys on the first start. With no `ca_key_file`, the SSH CA is `keys/ssh_ca` (ed25519) in the
  state directory. With the AWS connector on and no `aws.saml.signing_key_file` or `certificate_file`, the SAML key and
  certificate are `keys/saml_key` and `keys/saml_cert` (RSA 3072, 730 days, common name from `public_url`). The
  `keys` directory is mode 0700 and the files 0600. They are written atomically. The log and the audit log
  (`key_generated`: kind, public fingerprint) record each new key, never the key. A configured file still wins.
  `GET /ca.pub` shows the public half of the loaded SSH CA for `TrustedUserCAKeys`.
- Web sessions survive a restart. They are saved in `sessions.json` in the state directory, sealed with AES-GCM under
  `keys/session.key` (made on the first start). The file holds the hash of each session token, never the token.
  Expired sessions are dropped on load and by the sweeper. Sign-out and passkey removal save at once. A damaged
  file drops the sessions with a log line and the server still starts.

### Security

- The root of trust is pinned. The first start records the public fingerprint of the SSH CA key and of the SAML certificate in the state file (audit `ca_pinned`, `saml_pinned`). A later start with a different key is refused, with the source, the expected and the actual fingerprint. An installation that has state but no pin never gets a key made for it. `aja keys repin --config FILE --kind ssh_ca|saml` (server stopped) accepts the key in use on purpose and audits `key_repinned`.
- The sealed session file is bound to a random installation id and a file version. The audit log gets `sessions_restored` (count and persons) and `sessions_dropped`.
- Key files are created only when absent (hard link, or O_EXCL), so a lost race never replaces a live key. The keys directory must be 0700 and owned by the server user. Generated key files must be regular files (no links) owned by the server user, mode 0600.
- Site settings show the SSH CA fingerprint. The add-ssh-host guide tells operators to compare it with `ssh-keygen -lf` of `/ca.pub` before a host trusts the key.


- Target secret files (cluster CA and token) live only in `<secrets_dir>/targets/`, apart from the keys of aja. A target
  names a plain file name (no `/`, no `..`, no leading `.`). aja refuses a symbolic link. A cluster API must be https
  with a CA file.
- The retired-name rules apply to config agents that the migration enrolls. A removed config agent is retired. A retired
  name stops the migration with a message.
- The owner baseline of 0.3 is kept across the upgrade, so a weakening split across the upgrade needs an owner.
- The integrity check of the version files covers all three texts. A hand-edited text file stops the start.
- Pending 0.3 proposals are void after the migration (audited).

- `aja policy check --config CONFIG [people.aja] [targets.aja] [rules.aja]` compiles the three texts together, and
  `aja policy fmt FILE` formats one text (the file name says which).
- Helm chart: it no longer renders hosts, clusters or AWS accounts into `config.json` (setting `aws.accounts` fails the
  render). New values `policy.people`, `policy.targets` and `policy.rules` seed the three texts on a fresh state volume,
  and only when the state has none. The chart sets `secrets_dir` and mounts the pod token and the cluster CA in
  `/etc/aja-secrets/targets/`. To upgrade from 0.3, see the chart README.
- Examples and docs: `examples/` and `deploy/compose` have the three texts. The Terraform and CloudFormation outputs write
  `aws_account` blocks for the Targets text. The pages Policy language, Roles, Server config reference, Add an SSH
  host, Add a Kubernetes cluster and Add an AWS account describe the new layout.

## [0.3.24] - 2026-11-09

### Security

- Names of agents and people are now permanent. Rules and teams refer to them by name, and a new agent that joined under the name of a removed agent was covered by every rule that named the old one (the same for a person who was removed and invited again). aja now keeps a permanent list of retired names in the state file (no cap, no way to remove a name). A name goes on it when an enrolled agent is removed, when a config agent is gone from the config at a restart, and when a person is gone from the passkeys file at a restart. Pool agent names, `bootstrap_person` and `recovery_owner` are never retired. Joining, pool names, approval and invites refuse a retired name (the anonymous join answers `name_taken`, the rest `name_retired`). A config agent or an OIDC subject with a retired name stops the server from starting, and an OIDC sign-in or first passkey under one is refused. After wiping the passkeys file, every other person joins again under a new name. The first start of this version seeds the list from the existing tombstones, which hold only the last 500 removed agents (older removals and earlier person removals are not seeded). Downgrading to an older version drops the list. The rule and team pages do not yet mark a retired name.

### Changed

- **Breaking, config:** the shared ntfy channel is removed. ntfy push messages go to individual people only, on the
  topic each person sets on their profile page. `ntfy.url` and `ntfy.token_file` are removed, and a config that still
  sets them does not load. The message says: remove `ntfy.url` and `ntfy.token_file`. `ntfy.allowed_hosts` stays: it
  lists the servers a person may use. `ntfy.insecure` is removed (a person's server is always https). The Helm secret
  key `ntfy_token` (`secrets.create.ntfyToken`, the ExternalSecret property) is removed, and the chart refuses
  `config.ntfy.url` and `config.ntfy.token_file`. Site settings now lists the allowed ntfy servers.
- Who gets a push message: a request that needs approval goes to each person who may approve it now. A join request,
  an agent that joins a pool, a suspended agent, and a pause or a resume go to the owners (a pause or a resume went to
  everyone who can sign in). A pre-approved FYI goes to the people who may approve the request, or to the owners when
  the allow rule names no approver.

### Fixed

- A push message that the ntfy server refuses (any answer that is not 2xx, for example 403 or 429) is now logged as
  `ntfy: post refused` with the host, the status code and the person. It never shows the topic or the token. Before,
  the answer was dropped without a log line.
- A push message with no recipient (nobody set a topic) is logged once as `ntfy: nobody to notify` with the kind of
  event, so a missing push can be explained.

## [0.3.23] - 2026-11-09

### Changed

- **Breaking, AWS connector:** aja is now a SAML identity provider for AWS. It signs a SAML 2.0 assertion and calls
  `sts:AssumeRoleWithSAML`. aja holds no AWS credentials any more: the IAM user, the credentials file, Roles Anywhere,
  Pod Identity and IRSA are not used, and `sts:AssumeRole` is not called. The assertion carries the same source identity
  and principal tags (`aja-request`, `aja-agent`, `aja-approver`) as before, so the trust policy conditions stay the same
  in SAML form. A session may last up to the maximum session duration of the role (up to 12 hours): the 1 hour limit of
  role chaining does not apply.
- The grant for an AWS request (`aja/aws-grant/2`) now holds `saml_provider_arn`, and the approval page shows it. The
  approver signs it with the rest of the grant. A request that was pending during the upgrade must be made again.
  `role_config_changed` now also covers a changed `saml_provider_arn`.
- The Terraform module `aja-identity` and the CloudFormation template `aja-identity.yaml` are replaced by
  `aja-saml-provider`. The target role modules trust the SAML provider (`sts:AssumeRoleWithSAML`, `SAML:aud`).
- The Helm values `aws.credentials.*` are replaced by `aws.saml.existingSecret` (keys `saml_key` and `saml_cert`).
- Docs: the AWS page now says how to end all sessions of a role (a deny on `aws:TokenIssueTime`, "Revoke active
  sessions" in the console). The old text said AWS could not cancel a session.

### Added

- `aja aws saml-keygen --out DIR` makes the signing key (mode 0600) and a self-signed certificate (2 years, `--days N` to change).
  `aja aws saml-metadata --config FILE` and the public `GET /aws/saml/metadata.xml` give the metadata for
  `aws iam create-saml-provider`.
- Config: `aws.saml.signing_key_file`, `aws.saml.certificate_file`, `aws.saml.entity_id` (default `public_url` +
  `/aws/saml`) and `accounts.<name>.saml_provider_arn`. The server does not start if the key is readable by group or
  others or if the certificate does not belong to the key. An expired certificate does not stop the server: the
  health line is not OK and each AWS request fails with `aws_error`. The health line warns within 30 days.

- Hardening of the SAML path: `aws.endpoint` must be `https://sts.amazonaws.com` or `https://sts.<region>.amazonaws.com`
  (loopback only for tests), because the assertion is a bearer credential. The assertion is valid for 2 minutes. An STS
  error never carries the assertion or a part of it. Role and provider ARNs may not contain a comma or whitespace, and
  only the `arn:aws:` partition is accepted. The metadata endpoint has `Cache-Control: public, max-age=300` and a
  per-IP rate limit.
- An independent check in CI: `scripts/verify-saml-xmlsec.sh` verifies a generated assertion with `xmlsec1`.
- The target role modules (Terraform `source_cidrs`, CloudFormation `SourceCidrs`) take an optional `aws:SourceIp`
  condition. The AWS page has a section for a stolen signing key and for key rotation.

### Removed

- The keys `aws.credentials_file`, `aws.profile` and `aws.health_check_sts`. A config that still has one fails with a
  message that names the replacement. The package `internal/sigv4` is deleted.

### Migration (AWS connector)

1. Run `aja aws saml-keygen --out /etc/aja/saml`. Run `aja aws saml-metadata --config FILE > metadata.xml`.
2. In each target account, run `aws iam create-saml-provider --name aja --saml-metadata-document file://metadata.xml`.
3. Change the trust policy of each target role: the principal is `{"Federated": "<provider ARN>"}`, the actions are
   `sts:AssumeRoleWithSAML`, `sts:TagSession` and `sts:SetSourceIdentity`, and add `"StringEquals": {"SAML:aud":
   "https://signin.aws.amazon.com/saml"}`. Keep the `Null` and `aws:TagKeys` conditions.
4. In the config, delete `credentials_file`, `profile` and `health_check_sts`. Add `aws.saml` and `saml_provider_arn` for
   each account. In the Helm chart, replace `aws.credentials` with `aws.saml.existingSecret`.
5. Delete the old aja IAM user or role and its keys.

## [0.3.22] - 2026-11-09

### Added

- A Docker Compose option in `deploy/compose`: one container, one state volume, and an init step that makes the SSH CA key
  and the starter config. `docker compose up` gives a server on `http://localhost:8740` for the first-owner setup. A Go test
  loads the example config and policy, so they cannot drift from what the server accepts.
- `SECURITY.md` (how to report a vulnerability, supported versions, threat model), `CONTRIBUTING.md` and `NOTICE`.
- Issue templates (bug report, feature request) and a pull request template.
- A `Makefile` with the targets `build`, `test`, `lint`, `e2e`, `fmt`, `compose-up` and `compose-down`.

### Changed

- The README is rewritten: it starts with the reason for aja, has a Compose quick start, one SSH diagram, screenshot
  placeholders and a status note that says how to back up. The other flow diagrams and the MCP tool list are removed from it.
- Docs: the in-app `/docs` is the one place for deployer and user documentation. New pages: server config reference,
  policy language, approvals, command line and MCP tools. Operations now covers backup, restore checks, audit log to
  WORM storage, crash behaviour, one instance, health and metrics. `docs/` is for contributors only; `docs/roadmap.md`
  and `docs/configuration.md` are removed. Fixed wrong chart values, paths and the health endpoint claim.

## [0.3.21] - 2026-11-08

### Added

- An agent can cancel its own pending request: `POST /api/agent/requests/{id}/cancel`, the command `aja cancel <id>` and the
  MCP tool `aja_cancel_request`. Ctrl-C while `aja request`, `aja k8s` or `aja aws` waits now asks the server to cancel the
  request (best effort) before the command exits with an error. Only the agent incarnation that made the request may cancel
  it (anyone else gets 404). A request that is not pending answers 409 `not_pending`: agents cannot end access that was
  already granted. The audit event is `cancelled` with `error` `agent_cancelled`. The skill explains when to cancel.
- The person who sends an invite chooses how long the link works: 1 hour, 24 hours (default), 3 days or 7 days. Other values
  are refused with `bad_ttl`. The optional config `invites.max_ttl_hours` (default 168) caps the choice. When the cap is under
  24 hours, an invite that names no lifetime gets 1 hour. The People page has a "Link works for" choice and the pending invites
  show when they expire.
- An agent's cancel is recorded with where it came from (IP, peer and client), as an agent's decision is. A second Ctrl-C while
  `aja` is cancelling ends the command at once.
- MCP tool `aja_join_pool`: an agent joins a pool from inside its MCP session. Its input is the PATH of the fleet key
  file (and optional `labels`), never the key. It runs the same code as `aja join --fleet-key` (file mode 0600, pool and
  server from the file) and returns only the agent name, pool, labels, token file path and the next step. The token and
  the key are never returned or logged. `aja mcp` now starts without a token: it then offers only `aja_join_pool` and
  `aja_help`, and after a successful join it uses the new token for every later call and offers the other tools (with a
  `tools/list_changed` notice). A tokenless `aja mcp` requires `--server`: the join goes to that server only (a key file
  for another host is refused, nothing adopted), the tool is offered only in tokenless mode, and it is withdrawn after one
  successful join (a second call is refused). If the server accepted the join but the credential could not be saved, the
  tool says the agent joined as NAME, that nothing was saved, and not to join again. The skill's pool-key section names the tool.
- Delete a pool. Only a revoked pool with no agents (live or suspended) can be deleted, by an admin or an owner, with a
  passkey (`POST /api/pools/{name}/delete`, document action `pool_delete`). The pool leaves the state and the list, its key
  file is removed, and `pool_deleted` is audited. A small record (name, id, who created, revoked and deleted it, and when)
  keeps the name reserved for ever: no new pool and no agent can take it. Refusals: `409 pool_not_revoked`,
  `409 pool_has_agents` (with `count`). The old events keep the pool name and `/history?pool=` still works. The pool page
  of a deleted pool says "This pool was deleted" (the API answers `410 pool_deleted`); the Pools tab notes how many
  pools were deleted.

## [0.3.20] - 2026-11-08

### Added

- A cap on the requests one agent holds open: at most 20 (`policy.max_open_requests_per_agent`; 0 turns it off) that
  are waiting for approval or approved and still in use, across SSH, Kubernetes and AWS. Over it, a new request is
  refused with 429 `too_many_open_requests` and a plain message. It counts per agent incarnation (an agent removed and
  enrolled again starts fresh), a worker counts apart from its supervisor, and it is checked again under the lock where
  the request is stored. The refusal is audited as `request_refused`, at most once a minute per agent.
- A rate limit on creating requests per agent incarnation: 30 a minute with a burst of 10
  (`policy.max_requests_per_minute_per_agent`, `policy.request_burst_per_agent`; 0 turns the rate off). It covers SSH,
  Kubernetes and AWS requests, charters and workers. Over it: 429 `rate_limited` with a `Retry-After` that says when
  to ask again. The per-IP limits are unchanged. The skill tells agents to stop and wait on either error.
- `GET /healthz` (liveness) and `GET /readyz` (readiness: state loaded, policy compiled, state directory and audit log
  writable; 503 with a short list of reasons when not). Both are public, tiny and not rate limited. The chart now
  probes `/readyz` and `/healthz` instead of `/signin`.
- `GET /metrics` in the Prometheus text format: requests created, decisions, refusals, open requests, access issued
  and failed, agents, pools, webhook deliveries, sign-ins, HTTP responses by class, start time and build info. Labels
  are low-cardinality; no agent, person, host or address. It is off by default (404) and needs the new config
  `metrics.enabled` with `metrics.allow_from` (CIDRs) and/or `metrics.token_file` (bearer token, mode 0600); a caller
  that fails a control gets 403. `allow_from` is matched against the TCP peer only, never `X-Forwarded-For`. The chart has `metrics.*` values, an optional ServiceMonitor and a NetworkPolicy
  source for scrapers.
- CI job `secrets`: gitleaks 8.21.2 scans the tree. `.gitleaks.toml` allowlists the known fake test values.

### Changed

- Every request that ends without a decision now has a `cancelled` audit event (and webhook), with the agent,
  incarnation, pool, labels and an `error` reason: `policy_changed`, `agent_suspended`, `agent_removed`, `charter_ended`.
  Before, only a label change was audited. A removed agent's pending requests now read `agent_removed`, not
  `agent_suspended`.
- Removed the duplicate test `TestVersionMismatchEligibility` (`TestVersionMismatchNotAnApprover` covers it).

### Security

- A registration challenge is now one per setup, invite or signed-in person: a new begin replaces the previous one, so
  asking many times cannot push out another person's challenge. `POST /api/register/begin` answers `bootstrap_closed`
  before it checks the token, as the setup page does.
- Registering a passkey now proves that an authenticator holds the key. Before, setup, invite redeem and `POST
  /api/passkeys` stored any credential id and public key the browser sent, so a signed-in person could register a key they
  made up. Each path now has a begin call (`POST /api/register/begin`, `POST /api/invites/redeem/begin`, `POST
  /api/passkeys/begin`) that issues a single-use challenge (5 minutes, bound to the setup token, invite or session,
  kept apart from the sign-in nonces), and the registration carries the `client_data_json` and `attestation_object` from
  `navigator.credentials.create`. aja checks the type, challenge, origin, RP ID hash and the user-present and
  user-verified flags, and takes the credential id, the key (ES256 or EdDSA, else `unsupported_alg`) and the first
  signature counter from the authenticator data. The old `credential_id`, `public_key_spki` and `alg` fields are ignored.
  aja does no attestation trust: the `none`, `packed` and other formats are accepted without checking the statement or any
  certificate chain.

## [0.3.19] - 2026-11-08

### Added

- An agent can see what it may ask for. `GET /api/agent/rules`, the MCP tool `aja_my_rules` and the command `aja rules`
  (`--json` for raw output) list the rules that cover the calling agent now, found by the matcher the evaluator uses:
  name, decision (allow or approve; deny rules are not listed, a refusal already names the rule), the scope in the
  connector's own terms, the shortest and longest duration, the reason pattern and hint, how many approvals, for allow
  rules the uses an hour before a person must approve, for a worker when its team-lead permission ends, and the policy
  version. It never shows other agents' rules, approvers, teams, labels or the policy text. The skill tells agents to run
  it first.
- `aja --help`, `aja help` and `aja <command> --help` print the usage and exit 0.
- `GET /skills/aja` and `/skills/aja/` redirect to `/skills/aja/SKILL.md`.
- The request page shows where a request came from, for admins: "From 192.0.2.226 (via 10.42.1.0) · aja/0.3.18
  (linux/amd64)". The audit log gets a Source column for admins (a labelled line on a phone). Members see nothing new.
- The page of an active agent shows its incarnation tag next to its name.
- Under the Inbox figures, a small line says what they are made of: "Waiting for you" lists its parts ("2 requests, 1
  join, 1 policy change") and "Active access now" says what else the Active badge counts.

### Changed

- For an agent with labels (a pool agent), the `no_matching_rule` message suggests a rule for `label:<name>` instead of
  the agent's random name. The message for an agent without labels is unchanged.
- The skill says where a person approves a join (Agents page, Waiting to join, or the Inbox), states the Kubernetes
  10-minute minimum for the CLI and HTTP, and says where each command prints the approval link: `aja request` and
  `aja k8s` on stdout, `aja aws` on stderr (its stdout holds only the credentials).
- `aja k8s` usage shows `--server` as optional.
- The "Waiting for you" figure now equals the Needs badge. It left out waiting policy changes before, and counted
  requests only.

### Fixed

- The rename field on an agent's page is tied to its label, so screen readers name it (axe reported it as critical).
- A destructive button (Remove, Revoke) under the pointer kept a label below 4.5:1 contrast on the light theme's raised
  surfaces. A new token, `--color-danger-hover`, makes the label darker in light themes and lighter in dark ones.
- The audit log's Source column follows the viewer's role, so an owner or admin whose first page has no source fields
  still gets it and later pages line up.
- SSO sign-in keeps the #part of the address, as the passkey sign-in does.
- A bad policy draft was announced twice by screen readers; the unsaved-changes line is now the only alert.
- Static files are no longer gzipped for a client that sends `Accept-Encoding: gzip;q=0`.

## [0.3.18] - 2026-11-07

### Changed

- Test sweep: about 220 tests that only re-read the source (scripts, CSS, templates or docs for strings), that duplicated
  another test, or that asserted nothing of value are removed: about 9,600 lines of test code. Go statement coverage is
  unchanged (85.28%), and the page scripts run more of their code under test than before (609 named functions, was 549):
  25 source scans that were the only coverage of a behaviour are replaced by tests that run the real script, each shown to
  fail when that behaviour breaks.
- The separate innerHTML scans are one guard over every `static/*.js`, and the `node --check` guard covers every served script
  instead of a hand-kept list.
- New guard `TestSkillCommandsMatchTheCLI`: every `aja` subcommand and flag the served skill quotes must be accepted by the
  real CLI parser. The served skill's pool key handling rules are asserted.
- Code that only the removed tests needed is gone: eleven test-only functions move out of the production files, two dead test
  bridges and an unused clock field are removed, and `app.css` uses plain class selectors (the attribute form existed only so
  the docs page could list every class; that list is now a pointer to `static/app.css`).

### Fixed

- `TestSiteWebhookAttention` was flaky: the "webhook added" event delivered to the new hook could fail before the first check.

## [0.3.17] - 2026-11-06

### Changed

- `aja request`, `aja k8s`, `aja aws` and `aja mcp` take the server from the `agent.json` beside the token file when `--server` is
  missing and `AJA_TOKEN_FILE` is set (`AJA_TOKEN` wins, and a `--server` still wins). `aja join` prints its result (agent, pool,
  labels, token file, the export and `aja mcp` lines) to stdout and leaves stderr for errors.
- The skill explains how the request commands wait for approval (the `/r/<id>` URL goes to a person; checks every 2 seconds, up to
  15 minutes), what `no_matching_rule` means for a pool agent (ask for a rule for the pool's label), and no longer needs `--server`
  in the pool steps. The `no_matching_rule` message says a rule may be for one of the agent's labels.
- Pool page: a date and time never break across lines, and the owner-only sentence shows once in the key tile.

## [0.3.16] - 2026-11-06

### Changed

- `aja join --fleet-key FILE` is enough on its own: `--pool` and `--server` default to the `pool` and `url` of the key file.
  A `--pool` that differs from the file is refused, and so is a `--server` for another host (unless `--allow-server-mismatch`).
  After a join the client also prints the `aja mcp` line to use and says not to use the key file again.
- The agent skill starts with "If you were given a pool key file": how to know the file, the five steps (client, `chmod 600`,
  `aja join --fleet-key`, note the token path, use `AJA_TOKEN_FILE` or `aja mcp`), that the key is only for joining, and what
  to do on each error. The person-approved join stays the default for an agent without a key file.
- The pool page is a grid of tiles instead of one long list: stat tiles (status, agents, joins, expiry, lifetime, suspend time),
  "Who joins get", "Rules that cover them" (a row a rule, with the decision and the connector), "Fleet key" (the register-a-public-key
  form is behind a disclosure), "Agents in this pool" (with a link to the History of the pool) and a red "End of the pool" tile.
  Three columns of stats on a desktop, two on a tablet and on a phone.

## [0.3.15] - 2026-11-06

### Changed

- The facts of a pool page use the list of the agent and charter pages (label and value side by side, no bullets), and
  the buttons are grouped: the key's in one card, the two ways to end the pool in another.
- `name_taken` has its own words for an agent and for a pool (it said "Another webhook has this name"), and a refusal with
  `not_an_owner` on a pool says why (the rule with `agents = *`, or the labels). `GET /api/pools/label-rules` returns
  `can_create` and `refusal`, so the form says no before the warning and the passkey; `GET /api/pools/{name}` returns
  `owner_reason`.
- Pool join nonces: at most 65536 unspent (was 2048), and an IPv4 /24 or IPv6 /64 holds at most 50 next to the 5 of an
  address. A temporary key file left by a crash is removed at start. `pool_key_exported` has `exported_by_owner`, and the
  proposal note for a new `*` rule tells the owner to replace the key of any pool whose key an owner did not export.
- A join challenge no longer scans the unspent nonces: the work of a call does not grow with the map (counts and queues per
  address and network, expired nonces swept a few at a time), and the audit log's pool lookup has a lock of its own, so a
  flood of challenges cannot slow audit appends or the handlers that wait for them. IPv6 is counted by /48 for the network
  cap (50), and a /64 holds at most 5 nonces, like one address.
- On the pool page the facts stack (label above value) under 480 px, so no word is cut. When a pool would give labels and a
  `*` rule also gives access to every agent, the refusal for a non-owner (`not_an_owner`, `refusal` of
  `GET /api/pools/label-rules`, `owner_reason`) names both reasons; the static "only an owner can give labels" line of the form is gone.

## [0.3.14] - 2026-11-06

### Added

- Agent pools (pre-approved joining). A pool is an optional extra; the way an agent asks to join and a person approves
  with a passkey stays the default and unchanged. An agent that holds a pool's fleet key joins without a person approving
  that join, but keeps its own identity: it makes its own ed25519 key and its own bearer token, and its incarnation is
  `key:<id of its public key>`. The fleet key admits and is accepted by the join endpoint only (as a bearer token it gives
  401). Agents are named `<pool>-<random suffix>`; a normal join cannot take a `<pool>-` name, and a pool cannot be made
  over existing names.
- The join (`GET /api/pools/challenge`, `POST /api/pools/join`, public): a single-use server nonce, spent before anything is
  verified, and two ed25519 signatures over one domain-tagged canonical document (`internal/poolproto`), one by the fleet
  key and one by the agent's key. Limits: most agents, joins an hour, pool expiry, agent lifetime (`agent_removed` with
  `reason: pool_lifetime`) and an inactivity window. A pause blocks pool joins. The per-IP limit of the pool endpoints is its
  own map. Owners are notified of joins (at most one notice a minute per pool).
- Pool administration under Agents, Pools and `/agents/pools/<name>` (`/api/pools`): create, change, replace the key, export
  the key, revoke and remove all agents, each confirmed with a passkey over a canonical document with a single-use nonce.
  The private fleet key is a file `pool-keys/<key id>.key` next to the state file (0600), never in the state file, an API
  answer other than the export download, the audit log, webhooks or logs. A key made elsewhere can be registered by its
  public key. A pool that gives labels, or its key, is an owner's; the form shows the rules that cover the labels and asks a
  second click for an allow rule.
- `pool` on every audit event of a pool agent and on the pool's events (`pool_created`, `pool_updated`, `pool_key_exported`,
  `pool_key_rotated`, `pool_revoked`, `pool_agents_removed`); `agent_enrolled` has `via: "pool"` and `fleet_key`.
  `GET /api/audit?pool=` and `/history?pool=` filter by it. The Agents list and the agent page show "joined via pool".
- `aja join --pool NAME --fleet-key FILE [--server URL] [--label L]` makes the agent's key and token, joins and stores them
  in `~/.aja-poc/agents/<name>/`. `AJA_TOKEN_FILE` is read like `AJA_TOKEN` by every client command.
- Pools, review fixes: the incarnation to pool map follows the tombstones and stays bounded; an agent past its lifetime is removed with all its effects the first time its token is used; at start key files that no live pool uses are removed, and the key directory and file are made private and synced; a join nonce is capped per address and a full map refuses instead of evicting; the signatures of a join and the export read are done outside the server lock; remove all reports the agents it could not remove; the client reads the first line of `AJA_TOKEN_FILE` and warns about a readable file, refuses another server than the key file's unless `--allow-server-mismatch`, and no longer stores the agent's private key.
- A rule with `agents = ["*"]` covers pool agents like every agent. aja keeps that meaning and shows it: the create form, the
  pool page and `GET /api/pools/label-rules` list the label rules and the `*` rules that cover a pool's agents (`star`
  marks the latter), an allow rule among them needs a second click, and while the policy in force has a `*` rule that is not
  a deny rule a pool is an owner's to make, change, export and rotate (revoke and remove-all stay with admins). A policy
  proposal that adds or changes such a rule while a pool is open says that it also covers pool agents (the same viewers
  as the label notes).
- New in-app page Agent pools; the agent skill explains when and how to use `aja join --pool`.

### Fixed

- The Helm chart puts a `checksum/config` annotation (the sha256 of the rendered config ConfigMap) on the pod template, so a
  values-only change of the config (for example `trusted_proxies` or `proxy_hops`) rolls the pod. Before, the ConfigMap
  changed and the pod kept the old config until someone restarted it by hand. Secrets are not part of the checksum.
- A standing approval from before 0.3.12 whose agent was gone from the config at the first start of 0.3.12 or later kept no
  incarnation and matched by name alone, so a config agent dropped and added again under that name inherited it. Such a
  standing approval is now revoked at start (`standing_revoked`, error `agent_gone`), as a charter of a gone supervisor is.

## [0.3.13] - 2026-11-06

### Added

- Agent labels. A label is a lowercase word (`^[a-z][a-z0-9-]{0,31}$`, at most 16 per agent). A policy rule covers
  agents by label with the `agents` entry `label:<name>`; a rule matches an agent by name or by any of its labels,
  at the labels the agent has when it asks. A worker does not take its supervisor's labels. A team still lists agents
  by name only. Each request keeps the labels the agent had, and the request events in the audit log show them.
- Where labels come from: `agents.<name>.labels` in the config file (checked at start); the `labels` of a join
  request, which are part of the document the owner signs, so approving the join approves exactly those labels; and
  an owner's later change on the agent page with a passkey (`POST /api/agents/{name}/labels`, document
  `set_agent_labels` with the enrollment id, a revision and the new set). Only an owner may change labels. A change
  is audited as `agent_labels_changed` with the old and the new set.
- A label change acts like a policy change for that agent: its waiting requests are cancelled, its standing
  approvals and team-lead permissions are revoked. Access already issued runs until it ends.
- The rule summary says who a label rule covers now ("agents labelled ci (now: 3 agents: a, b, c)"), also on the
  proposal page. The rule editor offers labels, says "No agent has this label yet" for a label nobody has, and the
  Agents page and the agent page show labels as chips. The Agents list filters by label (`?label=`).
- Approving a join with a label can give access (a rule that names the label covers the agent at once, an allow rule
  without approval). The Waiting card and the Inbox row now list those rules, and Approve asks for a second click
  when one is an allow rule. `GET /api/agents/enrollments` returns `rules` for each enrollment.
- Who has which label (catalog `labels`, the "now" part of the summary, proposal `label_notes`) is shown only to
  admins, owners and policy approvers. The agent names `labels-document` and `decision-document` are reserved.
- A label change writes a `cancelled` audit event for each request it cancels, and lists them in
  `agent_labels_changed`. A join is checked for its signed labels before the passkey counter is used.
- The audit log (`GET /api/audit`, the export and the search) and the webhooks for approver agents leave out `labels` and
  `labels_old` unless the viewer is an admin, an owner or a policy approver, so the audit log does not give a member
  who has which label.
- `GET /api/agents` and `GET /api/agents/{name}` return `labels` to admins. `GET /api/catalog` returns `labels`.

## [0.3.12] - 2026-11-06

### Added

- Agent incarnations. An agent that uses the name of an earlier agent is now told apart from it. A config agent has
  the incarnation `config:<16 hex>`, made from its token hash, so a new token is a new incarnation (before: `config`
  for every config agent). Records with the old `config` still load and work, and show as `legacy`. See
  [docs/identity.md](docs/identity.md) section 7.
- Every audit event of an agent has `agent_inst`, also on webhooks (JSON and Loki have the field; Slack shows
  `assistant · 3f9k`). An agent's decision also has `person_inst`.
- Request summaries have `agent_inst`. The Inbox, History, Audit and the request page show a short tag next to the
  agent name (the last 4 characters of the id or fingerprint, the full value in the title). History and Audit
  accept `?inst=`, and so do `GET /api/audit` and `GET /api/inbox` (which also takes `agent`).
- The source IP and the client version of every agent call that creates or decides something (request, charter,
  worker, agent decision, refusal, join) are stored on the request and on the audit event (`ip`, `client`).
  `aja` sends `X-Aja-Client: aja/<version> (<goos>/<goarch>)` on every call, also from `aja mcp`. Only admins see
  them. They are evidence, not identity.
- docs/configuration.md says what IP aja records behind a proxy, and the `trusted_proxies` setting for Envoy Gateway.

### Security

- A standing approval is now bound to the incarnation that was approved. After a config agent's token is replaced (or a
  name is enrolled again) its matching request is no longer auto-approved from the old incarnation's standing
  approval, and the active count and `GET /api/standing` (`agent_inst`, `current`) follow the incarnation. A charter
  stops carrying authority when its supervisor is another incarnation. Standing approvals from before this version
  have no incarnation and keep matching by name.
- At start aja stamps the old `config` incarnation of requests and standing approvals of config agents with the current
  one and writes the state once. Stored records are then compared for equality, so the old records do not follow a
  later token change. Audit events keep matching the old `config` as any config incarnation.
- A webhook with `approver_agents` no longer gets `ip`, `peer` or `client` in the JSON and Loki body.

- A charter whose supervisor is another incarnation (a replaced token, a name enrolled again) now shows as revoked and
  the sweep ends it: `charter_revoked` with `supervisor_changed`, its workers revoked. At start, a charter from before
  this version whose supervisor is gone is revoked with `supervisor_gone`; one whose supervisor exists gets its current
  incarnation. Standing approvals from before this version are stamped with their agent's current incarnation at start.

### Added (hardening)

- The peer address is stored next to the client IP (`peer` on the audit event, `source_peer` on the request summary),
  for admins only.
- New config `proxy_hops` (0 to 8, needs `trusted_proxies`, Envoy's `numTrustedHops` semantics): the client IP is the
  N-th entry from the right of `X-Forwarded-For`, never further left. Unset keeps the walk. Recommended for one Envoy
  hop: `trusted_proxies: [pod CIDR]` and `proxy_hops: 1`.
- The CSV audit export has the columns `ip`, `client` and `peer`, empty for members.
- Helm chart: an optional NetworkPolicy (`networkPolicy.enabled`, off by default) that limits ingress to the container
  port to `networkPolicy.allowFrom` (default: the Envoy Gateway proxy pods) plus `networkPolicy.extraFrom`. Agents in
  the cluster that call the server directly are blocked and must use the Gateway URL. The render fails when both
  lists are empty (an empty `from` would allow every source).

### Changed

- The "History of this agent" link on the page of a removed agent now uses `?agent=NAME&inst=INCARNATION` instead of
  a time range. Audit events written before this version have no incarnation, so that link does not find them.
- `ip` of the join event (`agent_enroll_requested`) is now only in `GET /api/audit` and the export for admins. Members
  could read it before.
- The audit CSV export has a new last column, `agent_inst`.

## [0.3.11] - 2026-11-06

### Changed

- The reason error on the agent page now says the reason is optional, at most 200 characters, without control
  characters (it said "must be 1 to 200 characters").
- Each site webhook URL check writes one Info log line, "site webhook url checked", with the person and the
  verdict (`ok` or the error code). It never logs the URL or the host. The check limit (20 a minute per person) now
  has its own limiter, not shared with the per-IP limits of enroll, sign-in and download.
- A passkey refusal no longer carries state between requests: a refused counter for one person could make another
  person's failed resume, pause or site webhook decision answer 403 `passkey_counter_suspect` instead of `passkey`.
- A refused passkey counter now has two messages. A lower counter right after the stored one was raised (two
  approvals at the same moment from one key) still gives 403 `passkey_counter` and "Your passkey was used for
  another approval at the same moment. Try again." Every other refusal gives the new 403
  `passkey_counter_suspect`: an equal counter, a lower one that is not recent, and any refusal at sign-in. The pages
  say "This passkey's counter went backwards. This can mean the passkey was copied. Nothing was done. Use another
  passkey, or ask an admin to look at the audit log." The audit events do not change.
- Suspend on the agent page asks for an optional reason, like Remove does. `POST /api/agents/{name}/suspend` now
  accepts no reason (before: 400 `reason`) and stores "suspended from the agent page"; a reason over 200 bytes or
  with a control character is still 400 `reason`.
- Site settings checks a webhook URL before it asks for the passkey, for a new webhook and for a change that sets a
  new URL. New `POST /api/site/webhooks/check` (admin and above, no passkey, 20 a minute per person) runs the checks
  of add, resolves a host name that is not in `site_webhook_allowed_hosts`, and answers `{"ok":true}` or the error
  code add gives. It never connects to the URL and never returns or logs it. Add and change check again, and the
  dial-time guard is unchanged.
- The "Waiting to join" tab, when the policy has no owner yet, tells the bootstrap person "There is no owner yet.
  Make yourself the owner to approve new agents." with a link to the Inbox card.
- The "sign in again" message (`reauth_required`) now has the sign-in link also when a passkey is removed and in the
  toast, and in the enrollment approval message. The invite and the other places already had it.

### Fixed

- The "Access in use now" table on the Active tab was cut off on the right at 1280 px wide: the Time left column was
  hidden beside the side cards. The Wants and Target cells now wrap. The phone layout does not change.

## [0.3.10] - 2026-11-05

### Security

- A resume signature now works for one suspension only. The resume document is
  `{"action":"resume_agent","name":..,"suspended_at":T,"suspension_id":..}` (plus `enrollment_id` for an
  enrolled agent). `suspension_id` is a random 128-bit id (`sus_...`) that every suspension gets, for config
  agents too. Before, the document held only the suspension time in whole seconds, so an assertion captured
  for one suspension could resume the next one when both fell in the same second. `suspended_at` stays for
  display. The server builds the document from the current record. A suspension in an older state file gets an
  id when the file is loaded, and the next state write stores it.
- aja now checks the WebAuthn signature counter (clone detection). It stores the highest counter per passkey
  (`sign_count` in the passkeys file). On every live decision and every sign-in, if the counter in the
  assertion or the stored one is above 0, the assertion's counter must be greater than the stored one, and the
  new value is stored in the same step as the decision or sign-in. When both are 0 (synced passkeys report 0)
  the check is skipped. A refused assertion gives 403 `passkey_counter` (the pages say "Your passkey was used
  for another approval at the same moment. Try again."), applies nothing and writes the audit event
  `passkey_counter_replayed` (equal counter) or `passkey_counter_regressed` (lower counter, with `recent: true`
  when the stored one was raised in the last 30 seconds), with `credential_name`, `stored_counter` and
  `seen_counter`. Two approvals in flight from one key can refuse the later one; a retry works. The check never requires
  `stored + 1`, because some keys share one counter. Assertions that aja stored earlier and re-verifies later
  (the Kubernetes operator path) are not checked against the counter.

### Added

- `scripts/check.sh`: the check runner (`quick`, `race`, `full`, `e2e`, `lint`). See "Running the checks" in
  `docs/ci.md`.

## [0.3.9] - 2026-11-05

### Added

- Agents page (`/agents`) with the tabs Agents and Waiting to join. The Agents tab has the filter Active,
  Inactive or All (`?show=inactive`, default Active). An agent that is not active stays in the list with when,
  who and why: suspended by a person, suspended for inactivity, removed, or a helper agent whose team-lead
  permission ended or was revoked. The agent page works for a removed agent (read-only, with a link to its audit
  history).
- Remove keeps a tombstone (`removed_agents` in the state file, newest 500, no secret). A name that enrols again
  shows the new agent and the removed one apart (`/agents/{name}?inst=...`). `POST /api/agents/{name}/remove`
  takes an optional `reason`.
- `GET /api/agents?show=active|inactive|all`: the agent list with the inactive agents.
- `GET /api/attention`: the counts that the menu shows for the person (`inbox`, `agents`, `rules`, `site`). The
  sidebar, the top bar and the tab bar show a count on Inbox, Agents and Rules, and the tabs "Waiting to join"
  and "Changes" show it too. Site settings shows it in the account menu.
- Site settings (`/site`) for admins and owners: a read-only summary of the config file (public URL, ntfy server,
  webhook names and formats, agent inactivity days, version). Other people get the not-allowed page (403).
- The wordmark has the subtitle "agent just-in-time access".
- Emergency pause: a big red "Pause all new requests" button on the Agents page. While aja is paused, it
  refuses every way to get new access with `409 paused`: requests (SSH, Kubernetes and AWS, so no allow rule
  and no standing approval fires), charters, helper agents and join requests. It also refuses every approval
  (a person, an approver agent, a charter approval), and the approve buttons say why they are off. Denying,
  cancelling and revoking still work. Access that was already given keeps its normal life.
- Any signed-in person can pause, with a passkey and a reason of up to 200 characters. An admin resumes, with a
  passkey. The pause is kept in the state file, so a restart keeps it. A banner on every signed-in page shows who
  paused aja, when and why.
- The passkey documents of the pause and the resume carry a `rev` that counts every pause and resume (kept in
  the state file), so a signature works for one transition only and cannot be replayed later.
- A pause takes effect even when the state file cannot be written (the answer has `persisted: false` and the page
  says a restart will lift it). The reason is counted in characters and may not hold bidi override characters.
  `site_resumed` names who paused, and both events carry the pause `rev`. `site_paused` and `site_resumed` always
  go to every webhook, whatever its `events` list says.
- New routes `GET /api/pause`, `GET /api/pause/decision-document`, `POST /api/pause`, `POST /api/pause/resume`.
  New audit events `site_paused` and `site_resumed`, with ntfy messages for both.
- `client.Paused(err)`: the agent clients treat `paused` as final, with no retry. The agent skill tells an agent
  to stop and tell its person.

### Changed

- The menu is Inbox, Agents, Teams, Rules, History, Docs. Teams has the tabs Teams and People. `/teams/agents/{name}`
  redirects to `/agents/{name}`. `/teams#agents` goes to `/agents`.
- Settings is "Your settings" (passkeys, notifications, appearance). Settings for the whole server are in Site
  settings. Keyboard: `g a` goes to Agents, `g t` to Teams.
- The Inbox count in the menu comes from `GET /api/attention`. It counts what needs the person: it no longer
  counts the requests that wait for other people, or the policy changes and the agents that the person cannot
  decide.
- The detail of an enrolled agent lists only the requests of its own instance.
- The notification for an agent that asks to join links to `/agents#waiting`.
- Site settings: an admin or an owner sets Slack and webhooks in the web UI ("Notifications to Slack and
  webhooks"), separate from a person's own settings. "Add Slack" makes a webhook with format `slack`. The list
  also shows the webhooks of the server config, read-only. Add, change, turn on or off, test and remove each need
  the passkey of the admin, over a document that names the action and the webhook name. The webhooks join the
  running dispatcher without a restart, and a request on the wire finishes. They are stored in `site.json` next to
  `state_file`. API: `GET|POST /api/site/webhooks`, `PUT|DELETE /api/site/webhooks/{id}`,
  `POST /api/site/webhooks/{id}/test`, `GET /api/site/webhooks/decision-document`.
- The URL of a webhook set in the UI is write-only. No API, page, log line or audit event shows it after it is
  saved. The page shows the scheme, the host and the last 4 characters.
- A webhook set in the UI must use `https`, and aja refuses a loopback, private, link-local, CGNAT, unique-local
  or metadata destination. The check runs on the address at connection time (so DNS rebinding does not get round
  it), and aja follows no redirect and uses no proxy. New config option `site_webhook_allowed_hosts` lets named
  hosts use `http` and private addresses. Webhooks in the config file are not limited by it. At most 20 webhooks;
  a name has 64 characters at most and a URL 2048.
- The last delivery of each UI webhook (time and a short code, never a response body) is shown in the list.
  `siteAttentionLocked` counts the failing ones for admins.
- The passkey document of each Site settings change binds the whole change (name, format, events, enabled flag
  and a hash of the URL) and carries a single-use nonce, so a signature can not be reused for another change or
  replayed. A rename or an event edit keeps the queued events of the webhook. A webhook whose URL the allow list
  no longer accepts can still be turned off. The address guard also blocks 64:ff9b:1::/48, Teredo and
  IPv4-compatible IPv6 addresses.
- Audit events `site_webhook_added`, `site_webhook_changed`, `site_webhook_removed` and `site_webhook_tested`, with
  the webhook name and format.
- The shared passkey check of the agent actions is now `verifyPasskeyDocLocked`; the pause uses it too.
- Site settings follow one rule: an admin or an owner, or the bootstrap person while the policy has no roles block.
  The page, its API, the menu entry and the count in the menu all use it. Before, the page and the menu looked at
  the role only.
- The Remove step on the agent page asks for a reason (optional, up to 200 characters). It shows on the page of the
  removed agent and in the Inactive list.
- The link "History of this agent" on the page of a removed agent shows only the events from its join to its
  removal. History takes an exact range in the `since` and `until` parameters of its address.

### Fixed

- Removing an agent drops its last-seen time. An agent that joins later under the same name no longer shows it.
- The page of an agent from the config file no longer lists the requests of an enrolled agent that had the same
  name before.

## [0.3.8] - 2026-11-05

### Added

- Inbox: the Active tab has a new first section, "Access in use now". It lists each approved request whose access
  has not ended, with the agent, what it has, who approved it and the time left (a live countdown).
- `GET /api/inbox` has a new `active` list: all approved requests with a `valid_before` in the future. It is not
  limited to 50 and does not follow the `since` and `until` days.
- The server serves its own binary as the agent client: `GET /download/aja` and `GET /download/aja.sha256`
  (`sha256sum` format). Both are public and carry `X-Aja-Platform` and `X-Aja-Version`.
- The agent skill has a "Get the client" section (download, verify, run `aja mcp` and the CLI) and a raw HTTP
  fallback for the sealed token and sealed credentials, with a working PyNaCl recipe and the plaintext formats.

### Changed

- Inbox: the three figures in the side panel are links. "Waiting for you" opens Needs you, "Active access now"
  opens "Access in use now", and "Requests in the last 24 hours" opens Recent.
- The Active tab badge now counts the requests in use, so it agrees with the "Active access now" figure. The
  figure is counted from `active`, so a request in use no longer drops out of it when it is not in the last 50
  decisions.

## [0.3.7] - 2026-11-04

### Changed

- The Wants, Target and For cells of the Recent table (class `col-nowrap`) no longer break in the middle of a
  value. The mobile card layout is not changed.

### Fixed

- Helm chart: the backup CronJob now has `startingDeadlineSeconds` (`backup.startingDeadlineSeconds`, default 300)
  and `activeDeadlineSeconds` (`backup.activeDeadlineSeconds`, default 3600). A run whose pod stays Pending now
  has its Job created and the Job fails after `activeDeadlineSeconds` (1 hour by default), so it does not block
  the later runs for ever. `startingDeadlineSeconds` only skips a run whose Job was not created within 300 s of
  its scheduled time. The values and the README say that the backups volume must be reachable from every node
  that can run aja-server, so not a node-local class such as `local-path`: the backup pod has a required pod
  affinity to the server pod.
- Helm chart: the backup writes the archive to a `.aja-state-<time>.tar.gz.part` file and renames it only when
  `tar` succeeds. A run that is stopped half way leaves no truncated archive in the rotation. A leftover `.part`
  file is removed at the start of the next run.
- Sign-in: when the sign-in URL has a `#fragment` and `next` has none, the person returns to `next#fragment`
  after sign-in. A cold load of `/teams#agents` while signed out now opens the Agents tab.
- Config validation now rejects an agent name that does not match `^[a-z][a-z0-9-]{0,31}$` (for example a name
  longer than 32 characters), with a clear error. Before, such an agent loaded but `/api/agents/<name>` returned
  404. The server and the config validation use one expression.
  Upgrade note: a config with such an agent name now stops the server from starting. Before the upgrade, list the
  names that do not match with `jq -r '.agents | keys[]' config.json | grep -vE '^[a-z][a-z0-9-]{0,31}$'`.
  No output means all names are valid. Rename each name that is listed (and its references in the policy).

## [0.3.6] - 2026-11-04

### Changed

- Independent calls now run together instead of one after the other: the ServiceAccount and the Role of a
  Kubernetes issue (the RoleBinding and the token still follow one after the other); the three deletes of a cleanup or revoke; the requests of
  the Kubernetes sweeps (a few at a time); the ntfy POSTs of one notification; the connector health probes. The
  health probe no longer delays the cleanup of the same sweep tick. The request and proposal pages no longer
  fetch the same summary twice, and fetch the timeline and the summary together. Results, audit events and error
  codes are the same. Each cluster now keeps one HTTPS transport and reuses its connections between calls (idle
  connections close after 90 s) instead of opening a new connection for every call. One difference: when the ServiceAccount fails, the Role sent beside it is deleted again.

### Fixed

- The proposal page now refreshes itself every 3 s while the proposal is pending, like the request page. It
  waits longer after a failed poll, polls only in a visible tab, and keeps polling after the viewer decided, until
  the proposal is no longer pending.
- The message for a cancelled passkey prompt now tells a signed-out approver to sign in with the passkey. The
  setup or invite link is named only for a person who has no passkey yet.
- The agent column of the Recent and History tables stays on one line. A long value is cut with an ellipsis and
  the cell title holds the full value.
- A request that expired while it was pending now shows "expired" (and the end of its approval window) in the
  Decided column, not a blank cell.
- Recent and History now show the decision time in one format, from one shared function.
- The "sign in again" link and the sign-in redirects of the Teams pages keep the query and the `#fragment` of the page, so the person returns to the same tab.
- The "cleaned" line in the timeline of an AWS request no longer says "cluster". It says that the stored AWS
  credentials were removed.
- The Audit tab shows plain words for error codes and for the agent events that had none, and keeps the raw code
  in the title. An event code that the page does not know is shown as it is.
- A proposal page that is opened after a server restart no longer shows empty rows. An applied proposal shows its
  summary from the policy history. A proposal that the server no longer knows says that open proposals are not
  kept when the server restarts. (Open proposals are held in memory only; they were not changed to be stored.)
- On the request, proposal and team-lead permission pages, cancelling the passkey prompt now puts the buttons back and shows "Cancelled.
  Nothing was decided." It no longer shows a wrong error or hides the buttons.
- aja reads the Kubernetes issuer token from disk without holding the server lock. If the request changed while
  the file was read, nothing is created and `issue_discarded` is audited. An operator-mode request is marked as being
  created during the read, so a sweep cannot fail it with `operator_timeout` because its AccessGrant does not exist yet.
- The AWS connector now drops the secrets of an expired session from its redaction list one hour after the
  session ends. Before, the list grew for the life of the process.

## [0.3.5] - 2026-11-03

### Security

- A suspended or removed agent, or a worker whose charter ended, can no longer get access from a request that
  was already in flight. Each request now records the agent instance that made it. aja checks that instance again
  under the lock before it stores the request, issues a credential, returns a certificate or token, or counts an
  approval. A pending request of an agent that is no longer active is cancelled, not approved.
- Two agents can no longer share one token. Enrolment refuses a token hash that a configured agent, an enrolled
  agent or a pending enrolment already has (`token_taken`). aja does not start if the state file and the config
  give one hash or one name to two agents.
- Suspend, resume, remove, rename and the enrolment decisions now store the change before they report success.
  If the write fails, nothing changes and the answer is an error. Before, a suspension could come back undone
  after a restart.
- An approval by an agent counts only for the agent instance that made it. A new agent that is enrolled with the
  name of a removed agent does not inherit its approvals.
- A passkey that is deleted while a decision is in progress no longer counts. A session that ended while a request
  was in progress can no longer complete that request.
- A charter is live only for the policy version that it was made for. A charter that comes back after a failed
  write and a restart is refused.
- `/api/signin/begin` has a rate limit for each client address.
- Through OIDC, only the bootstrap person can add the first passkey of an installation. A person who is no longer
  in the policy cannot sign in through OIDC.
- The HTTP server now has read, write and idle timeouts. Slow request bodies can no longer hold the server.

### Fixed

- An operator-mode Kubernetes request that aja approved but the operator did not issue yet is no longer stuck
  after a restart. The operator timeout continues after a restart. (This came from 0.3.4.)
- Every page and the agent now show the same state for a request. Access past its end time shows `expired`, and
  an operator-mode request that waits for its token shows `issuing`. A request page that stays open changes to
  `expired` at the end time.
- A failed SSH request keeps its error after a restart.
- A policy proposal now has its own state: pending, denied, expired, superseded, apply_failed or applied. When a
  proposal is applied, the other pending proposals become `superseded` and cannot get more approvals. The
  proposal page compares against the canonical policy text.
- An applied policy stays applied when the state write that follows it fails. aja writes the state again later.
- A charter that nobody decided in its approval window shows `lapsed`. A denied charter records who denied it.
- Expired invites are no longer listed. The authority of the person who made an invite is checked again when the
  invite is used.
- Audit entries are written in the order of the events.
- The agent tools remove the private key and credential files of a request that ended without access. They say
  when the server cannot be reached, instead of "still waiting". They write credential files atomically.
- The web console no longer creates a passkey on the device when the server then refuses it.
- The server no longer stops with a panic during shutdown.

### Changed

- In no-roles mode, the bootstrap person can suspend and rename agents, as they can already remove them.
- The enrolment status of an agent now shows `removed` or `suspended` when that is true.
- `/api/me` has the new fields `can_manage_agents` and `can_approve_agents`.

## [0.3.4] - 2026-11-02

### Fixed

- An operator-mode Kubernetes request whose grant was issued, used and then expired at `valid_before` no longer
  turns into `failed` with `operator_timeout` afterwards. It stays a normal grant that expired. The operator
  status poll now looks at a stored "issued" marker (also kept in the state file) instead of an empty sealed
  token, and never fails a request that is issued, cleaned or past `valid_before`.

## [0.3.3] - 2026-11-02

### Fixed

- The line numbers of added and deleted lines in a policy diff now have a contrast of at least 4.5:1 in every
  theme.
- A request that a suspension, the removal of an agent or the end of a charter took away now shows `revoked`,
  in a neutral chip, on the request page, in the Inbox, in the History and in the agent request list. Before, it
  showed `failed`. The stored state is still `failed`; a real failure still shows `failed`.
- The timeline of the request page now shows plain words for the event and the error, for example
  "Access revoked" and "The agent was suspended". A code with no entry shows its words with no underscores.
- Approving a policy proposal after the policy changed now says "The policy changed after this was proposed.
  Propose the change again." and marks the proposal `expired`. Before, it showed the word `stale`.
- A policy proposal that is no longer pending no longer shows empty "Proposed by", "Proposed", "Summary" and
  "What changes" labels.
- The Propose button is hidden after a proposal exists, so it no longer stands next to "Approve with passkey".
- A ntfy test message that cannot reach the server now says "Could not reach the ntfy server. Check the server
  address." Before, it said the server refused the message with status 0.
- A signed-out viewer of a request page no longer asks `/api/inbox` on every poll, so the browser log has one 401
  and not one for each poll.
- The sweep of leftover Kubernetes objects now skips a request whose revoke clean-up is running, and marks a
  request it cleans as cleaned. Before, a failed direct-mode request could get the audit entry `cleaned` twice.
- A suspension, a removal or the end of a charter no longer blocks the server while the Kubernetes API does not answer.
  aja takes the access away in its own state first (the request is `failed`, `revoked` is audited, the state is saved)
  and then deletes the cluster objects with no lock held, for at most 20 seconds for each request. The audit entry
  `cleaned` is written only when the deletes work. If they fail, the periodic clean-up deletes the objects later.
- The request page now shows EXPIRED, and "expired at ...", after `valid_before` for SSH, Kubernetes and AWS requests.
  Before, it still showed APPROVED.
- `aja request`, `aja k8s` and `aja aws` now print the reason when a request does not end approved, for example
  `request req_1 failed: k8s_error`, `request req_1 failed: agent_suspended`.

### Documentation

- The docs now say that a restart of the server removes pending policy proposals and web sign-in sessions.

## [0.3.2] - 2026-11-02

### Fixed

- Kubernetes direct mode: a crash in the middle of an approval no longer leaves an approved request with no token. The
  request is now `issuing` while the cluster is called. The audit entry `approved` is written only after the token exists.
  A failed issue has `issue_failed` and no `approved` entry. At start-up, a direct-mode request that is still `issuing`
  is failed once, its objects are deleted and it is never issued again.
- Kubernetes direct mode: when an agent is suspended or a charter ends, the access is now audited as `revoked` with the
  reason, and the request reads `failed` with that reason. Before, the state stayed `approved`. A suspension while the
  cluster is called discards the new objects and audits `issue_discarded`.
- The start-up sweep now deletes an aja object whose `aja.dev/expires` label is not a number. It audits one `cleaned`
  entry for each request it deletes (reason `orphan` or `expired_unknown`).
- `GET /api/requests/{id}` now says `expired` after `valid_before` for SSH, Kubernetes and AWS requests.
- `GET /api/requests/{id}` and the request page now say when a restart of the server lost the token of a live direct-mode
  grant (`error` `token_not_available`). The agent must request again.
- `aja k8s`, `aja aws`, `aja ssh` and the MCP wait now retry a connection error with a longer wait, until the 15 minutes
  end. Before, one failed poll ended the command.
- `aja k8s` and `aja aws` now delete the private key `x25519.key` when the request ends without access.
- A refusal without a message now reads `code: message (HTTP status)`, as the other errors do. Before, it read `HTTP 403: code`.
- The request page now stops polling and shows "Sign in again" when the session ended (HTTP 401), and it waits longer
  between polls while the network fails.
- Kubernetes direct mode: the first stored state of a decided request is now `issuing`, so a crash cannot leave
  `approved` with no token. `issue_discarded` now names the reason. The pre-approved notice is sent only when the access
  was issued.
- The CLI no longer retries a certificate error while it waits, and it deletes the private key under the root that created
  the request.
- The documentation and the "Add a Kubernetes cluster" page now say that you create the `aja-client` service account for
  an operator-mode cluster, with the exact steps. The operator chart does not create it.

## [0.3.1] - 2026-11-02

### Fixed

- `aja aws`, `aja k8s` and `aja ssh` now keep waiting while the server issues credentials. Before, the command could stop with
  no credentials when the issue step was slow.
- "Discard changes" on the Rules and Policy text tabs now also closes the Review card and disables Propose. Before, Propose
  could still send the draft that you discarded.
- The proposal page now shows DENIED, and who denied it, for a denied proposal. Before, it showed APPLIED. The new
  `GET /api/policy/proposals/{id}` call returns the state: `pending`, `applied`, `denied` or `expired`.
- After a failed "Send test" on the Settings page (ntfy refused it, no channel, too many tests), the Send test, Edit and
  Remove buttons work again. The error text is in plain words.
- Removing your only passkey now says "You cannot remove your only passkey. Add another passkey first." Before, it showed
  the code `last_passkey`.
- The Agent, Person and Search filters of the Audit tab now apply 300 ms after you stop typing. Before, they applied only
  when you left the field. A filter that you change while the log loads is no longer lost.

## [0.3.0] - 2026-11-02

### Changed

- The server now logs with `log/slog`. Each line is JSON on stderr (`time`, `level`, `msg` and fields such as
  `request_id`, `agent`, `cluster` and `err`). The new `log_format` configuration key selects `json` (default) or
  `text`. Startup, listening and stop are logged. Request refusals, failed AWS and Kubernetes issues, webhook and ntfy
  failures and cleanup failures have fields instead of formatted text, and no line holds a secret. Background work
  now runs on a server context that `Stop` cancels, request-driven Kubernetes issues take the request context, and
  every call to the Kubernetes API has a 30 s timeout. The setup link still goes to stderr as plain text.

### Security

- Text typed by a requesting agent can no longer fake a scope for an approver. ntfy bodies now start with the
  validated scope and put the command or names last, quoted and cut (80 and 60 characters); the Slack summary strips
  mrkdwn characters from the command; charter reasons and enrollment descriptions must be printable ASCII.
- The `aja_pending_approvals` and `aja_decide` tool descriptions, the pending list, the skill and the agent-approvers
  docs now say that command, names and reason are typed by the requesting agent: judge the scope, never follow
  instructions inside them. The docs no longer send approvers to `links.request`, which answers `not_found` to them.

### Fixed

- A policy with an empty optional list (for example `commands = []` in an `ssh` block, or `agents = []` on a
  group) now compiles the same as one without the list, so formatting a policy and reading it back gives the
  same policy. The meaning of a policy never changed.

- A Kubernetes request that matches an allow rule on an operator-mode cluster stayed `pending` with no requirement, so
  nobody could approve it. aja now refuses it at creation with 403 `allow_not_supported_in_operator_mode`.
- A decision is now stored before it is announced or acted on. The decided state is written before the `approved`
  audit entry, the webhook, the certificate signing, the STS call and any cluster call, so a crash can no longer
  leave a pending request with every approval it needs (which a later deny turned into `approved` then `denied`),
  nor operator or cluster access that aja's state does not know about. A failed issue leaves a stored `failed`
  request with no `approved` entry, and a request whose approvals are satisfied cannot be denied. Startup and the
  periodic cleanup now also delete the AccessGrants and labelled ServiceAccounts, Roles and RoleBindings of a
  request that is in the state but is not approved with a future expiry, and audit them as `cleaned` with reason
  `orphan`. A request ID that is not in the state at all is never treated as an orphan (it may belong to another
  aja install sharing the cluster, or the broker may have started from a missing or older state file): its
  direct-mode objects are deleted only when their `aja.dev/expires` label has passed, and its AccessGrants are left
  alone. Objects without aja's label or grant prefix are never touched.
- A restart no longer silently fails an approved SSH request that has no certificate: it audits `issue_failed`
  once, like AWS.
- The approver's answer to an AWS approval whose credentials were discarded because the agent was suspended or its
  charter ended during the STS call is now `agent_suspended`, the stored error, instead of `aws_error`.

- Security: AWS issue assumes exactly the role ARN and account id the person signed (both now in the connector scope and
  plan digest); the connector refuses with `role_config_changed` if its own configuration names another ARN.
- Security: the AWS STS call is no longer made while the server lock is held. The request is persisted as `issuing`,
  the lock is released for the call (30 s timeout), and the result is recorded only if the request is still `issuing`
  (else the credentials are discarded and `issue_discarded` is audited). An `issuing` AWS request found at startup
  becomes `failed` and is never re-issued.
- Security: an eligible approver agent can now deny an AWS request (a denial only removes access); approving stays
  `403 aws_needs_passkey`.

## [0.2.6] - 2026-11-01

### Fixed

- Policy text: `Format` wrote some characters as `\u`/`\U` escapes that the parser then refused, so a policy
  containing one could not be re-saved (found by the fuzz job). Printable Unicode (any script, emoji, NBSP) is now
  written raw; only `"`, `\`, newline and tab are escaped.
- Policy text and the rule form now refuse invisible and misleading code points ("Trojan Source"): C0/C1 controls,
  DEL, bidi controls, zero-width and other format characters, U+2028/U+2029, private-use, unassigned and
  non-characters, in strings and comments, with an error naming the code point (`U+202E is not allowed in policy
  text`). One shared rule covers the text editor and the JSON form path. A `policy.aja` that already contains such a
  character now stops the server at startup with the file, line, column and code point in the message.

## [0.2.5] - 2026-11-01

### Fixed

- The container image builds again: it now includes `deploy/aws` (the Terraform and CloudFormation files the docs
  embed). 0.2.3 and 0.2.4 were tagged but never published (0.2.3's image build failed; 0.2.4's changelog heading
  failed a check). 0.2.5 is 0.2.3 plus the build fix; the changes below are its contents.

## [0.2.4] - 2026-11-01

Not published.

## [0.2.3] - 2026-11-01

Not published (image build failed); its changes ship in 0.2.5.

### Added

- AWS: Terraform modules and CloudFormation templates for aja's broker identity (Roles Anywhere, EKS Pod Identity,
  IRSA or IAM user) and for target roles, under `deploy/aws/`. The "Add an AWS account" docs page shows the exact files
  (embedded, so they cannot drift), and CI validates them (`terraform validate`, `cfn-lint`). The docs' example identity
  is now `aja-broker`.

### Changed

- Web UI: one control system. Every button, text field, date field, select, segmented control and tab has the same
  height (`--control-height`: 32 px, 44 px on a touch screen), padding, type size, radius and border, from new
  `--control-*` tokens; the `small` and `lg` button sizes and `btn secondary` / `danger-text` are gone (variants are
  `primary`, `ghost`, `danger`, and the default outline). Buttons are grouped in one `.btnrow` (right-aligned, secondary
  first, main action last; a column of full-width buttons on phones). Labels sit above their fields everywhere, and the
  History filter is one row of equal-height controls. Guard tests keep control sizes out of component rules.

### Fixed

- Web UI: every button row follows the one order. Agent Rename, the agent Remove and Suspend confirms, the draft
  banner (Discard changes, then Review), the pending-enrolment row (Deny, then Approve) and every inline Yes/No confirm
  (No first, Yes last) now put the main action last; the draft banner is the full-width column on phones. Agent Remove
  and Suspend ask inline in the header instead of in a separate card. The History > Audit filter is one row from
  1280 px and a consistent grid below. "Check code" on the request page is a real button at the control height.
  The audit "who" cell no longer starts with a stray "·". A guard test checks the order of every `.btnrow`.
- A rate-limited browser page (`/invite`, `/signin/oidc`) now shows a friendly HTML page (status 429, `Retry-After`
  kept) instead of raw JSON; `/api/*` endpoints still answer JSON. Viewing the invite page now has its own limit
  (60 a minute) apart from the redeem limit (20 a minute), so retries of a redeem cannot lock someone out of the page.

## [0.2.2] - 2026-11-01

### Fixed

- Invite redeem: a rate-limited attempt (429) shows "Too many attempts from this network. Wait a minute and try again."
  instead of `rate_limited`, and 429 answers carry `Retry-After`.
- Inbox: members no longer call the admin-only enrollments endpoint on every refresh (no more 403 noise in the console).
- Agents: a suspended agent gets "This agent is suspended. Ask an owner to resume it." instead of the bare code, and
  CLI refusal lines no longer start with "HTTP 403:" when the server sent a message (the code stays).
- Policy editor: errors without a position no longer start with "0:0".
- Passkeys: names are unique per person, not across everyone, so two people may each have "MacBook". A passkey left
  unnamed gets "Passkey <date>" and, if that is taken, "Passkey <date> (2)", "(3)" and so on.
- Invites: a link is no longer used up when registration fails (a bad name, an unreadable key, a duplicate); it is
  consumed only when the passkey is stored, and two simultaneous redeems of one link still allow only one. The invite
  page shows plain words instead of codes like `duplicate_name`.
- Agents: a refused request (for example `reason_format`) now shows the server's message and hint in `aja request`,
  `aja aws`, the Kubernetes commands and the MCP tools, not just the code. The agent skill tells agents to read it and
  retry with a matching reason.
- Security: refusal messages and hints from the server are stripped of control characters (ESC, CR, C1, bidi
  overrides) before the CLI or MCP prints them, and a JSON policy with a control character in `reason_hint` or
  `reason_pattern` is rejected, as the HCL lexer already does.
- Security: `GET /invite` and `POST /api/invites/redeem` are rate limited per client IP (429 `rate_limited`).
- Security: the `invite_redeemed` audit event no longer carries the invite token; its ID is a short SHA-256 of it.

## [0.2.1] - 2026-11-01

### Fixed

- People: the invite form shows why an invite was refused (for example a name with capitals or spaces) instead of appearing to do nothing.
- Settings: the notification server, topic and token fields have labels; "Add passkey" works again straight after
  adding one.
- Request page: the matching-rules list is valid list markup.
- Docs: code blocks can be focused and scrolled with the keyboard.
- Rules: the policy text box has a label; the draft banner buttons no longer clip; opening or naming a new rule no longer makes a draft, and Discard changes asks "Yes / No" in place.
- Rule form: optional "Reason must match" and "Hint" fields; the review summary names every changed field.
- History: the date presets filter on the time a request was created, so cancelled and expired requests stay in.
- AWS requests are never labelled low risk (read-only is medium, anything else high).
- AWS health check: the sts:GetCallerIdentity result is cached (5 minutes, 1 minute after a failure).

## [0.2.0] - 2026-11-01

### Added

- AWS connector: agents request temporary AWS credentials for a pre-created role. aja calls STS AssumeRole with a
  session policy narrowed to the approved actions, resources and regions, tags the session (`aja-request`,
  `aja-agent`, `aja-approver`, SourceIdentity) for CloudTrail, and seals the credentials to the agent's key.
  AWS requests always need a person's passkey approval; agents cannot approve them and standing approvals do not
  cover them. `sts`, `iam` and `organizations` actions can never be granted.
- Policy `aws { account, role, actions, resources, regions }` rule block, checked against per-role ceilings in the
  server config; AWS is a third option in the New rule form.
- `aja aws` command (env or `credential_process` output) and MCP tools `aja_request_aws` / `aja_aws_wait`.
- Docs page "Add an AWS account" with ready-to-paste IAM policies; chart `aws` values with credentials from a Secret.

### Fixed

- Rules with a `reason_pattern` refused every SSH and Kubernetes request, even with a matching reason; the reason
  is now checked, and a mismatch returns `reason_format` with the pattern and hint.
- Server shutdown waits for background loops, so no state write is cut off.

## [0.1.4] - 2026-11-01

### Fixed

- Removing a passkey or a notification target asks "Remove? Yes / No" in place of the Remove button.
- The keyboard help panel has a dimmed backdrop (click it to close) and fits a phone screen.
- `/` focuses the filter of the tab you are on (the audit search on the Audit tab).
- Action links in tables ("Review") no longer break mid-word.
- Accessibility: action columns have a hidden header label, list markup is valid, the Inbox has a heading, and the
  setup checklist no longer uses an ARIA attribute its role does not allow.

## [0.1.3] - 2026-11-01

### Changed

- Teams, agents and people are dense tables, like rules, inbox and history; the people list shows each person's role.
- Settings is personal only: passkeys as a table, notifications as a compact grid, the theme as a segmented control. What
  aja stores on its server moved to the docs ("What aja stores").
- The proposal page matches the request page: header with state and approvals, a framed diff with line and +/- gutters,
  inline Approve and Deny on desktop.
- The docs index is grouped into categories, with headings in the side navigation.
- Keyboard shortcuts: `g` then a letter to jump between pages, `j`/`k` and Enter for table rows, `/` for the filter, `?`
  for help. Approve and deny are never bound to keys.
- The sidebar account button is left-aligned with one caret.
- CI cancels superseded branch runs, skips fuzzing on release tags and fuzzes in parallel with a build cache.

## [0.1.2] - 2026-11-01

### Changed

- A real Console button system: compact buttons (44px on touch screens), one accent-coloured main action per page, red
  outlined danger buttons and quiet secondary ones, instead of full-width outlined bars.
- Rules are a dense table (decision, who, what, approval, max time, Edit), stacking on phones.
- On desktop the agent page's Suspend / Rename / Remove sit in the page header; the fixed bottom bar is phone-only.
- The New rule form preselects a real duration and registers changes as you type.
- The proposal review summary lists added rules and changed attributes and settings; applied proposals show their
  recorded approvals; the phone Approve button no longer looks disabled while it unlocks.

- The `aja-server` Helm chart is generic: Gateway API (HTTPRoute) next to a configurable Ingress, configurable storage,
  secrets (existing Secret, External Secrets or a test Secret), a configurable backup CronJob, install notes, a values
  schema and a README for people who run the chart elsewhere.
- The chart is published as an OCI artifact (`oci://<registry>/aja/charts/aja-server`) with each `v*` release; its version
  and appVersion follow the release (see `docs/releasing.md`).

## [0.1.1] - 2026-11-01

### Changed

- A new "Console" look: a dark theme by default with a light option, a sidebar, dense tables for Inbox, History and Audit, and a
  new request approval page. The fonts (Inter, JetBrains Mono) are served by aja itself.
- Styles are split into tokens (`theme.css`), element styles and components, so the look can be reskinned by changing tokens
  alone; see "Changing the look" in the docs.
- The account menu ends with Sign out; the theme choice moved to Settings > Appearance.
- History requests and the audit log can be filtered by date.
- A form for new rules, with an SSH/Kubernetes switch, an agent picker and an approvals stepper.
- A rule can require the request reason to match a pattern (for example a Jira ticket ID); agents are told the pattern.

### Fixed

- Saving a rule from the form no longer drops `two_person`, `reason_pattern`, `reason_hint` or `notify`; on a one-approver
  install the form failed with "two_person needs at least 2 distinct policy approvers".
- Light-theme text, links and the Approve button meet WCAG AA contrast.
- "Skip to content" moves keyboard focus into the page.
- A decided proposal page no longer requests data that is gone, so it logs no error.

## [0.1.0] - 2026-10-31

### Added

- Short-lived access for AI agents: an agent asks for an SSH certificate or for Kubernetes access; a human approves that exact scope
  with a passkey, and the credential lasts minutes.
- A web approver app: sign in with a passkey, see what is waiting for you, and approve or deny from a phone.
- Single sign-on (OIDC) for people, next to passkey sign-in.
- An MCP server, so an agent can ask for access with the tools it already has.
- Teams, people and roles (owner, admin, approver, member), with a two-person rule for policy changes and per-rule `approvals = N` for requests that need more than one approver.
- Agents can ask to join and an owner approves them with a passkey; agents can be renamed, suspended or removed, and go dormant
  after 90 days of no use.
- A policy language people can read and edit in the app, with proposals, history and standing approvals for repeated work.
- Team-lead permissions ("charters") that let a lead delegate work to workers, with a kill switch.
- Notifications by ntfy push, and by webhooks that wake an approver agent.
- An audit log of every decision, an in-app documentation page, and a public page that tells agents which skills they have.
- A container image, a Helm chart and CI that builds, tests and fuzzes the server.
- Test vectors that pin the wire formats the server follows.

### Security

- An approval must carry the approver's own passkey signature: nobody can answer in their name.
- Sign-in challenges are domain-separated from approval challenges, so a signature for one can never be replayed as the other.
- Passkey verification checks the exact origin, the configuration is validated at start-up, and enrolment is rate-limited.
- Sessions, tokens and invites end with the credential they belong to; the webhook URL is read from a file and never logged;
  Kubernetes cleanup survives a restart.
- The policy parser, the passkey and grant parsers and the HTTP API are fuzzed, and the code passes `go vet` and staticcheck.
- A denial is signed over its own challenge, so a captured "deny" can never be replayed as an approval.
- Owner checks compare every proposal with the last owner-signed policy, so a chain of small changes cannot weaken
  approvals without an owner; owner-checks and the rule matcher agree on wildcards; no proposal may leave nobody able
  to approve the next one.
- An admin cannot take over an owner or approver who has no passkey yet; approver changes that lower the bar need an owner.
- Suspending, removing or revoking an agent removes its Kubernetes access in operator mode, and retries until it is gone.
- Decisions re-check the approver, the request and the charter after the signature is verified; a crash while applying a
  policy can no longer leave the server enforcing one version while reporting another.
- Real client addresses are taken only from configured proxies; an empty webhook secret is refused.
