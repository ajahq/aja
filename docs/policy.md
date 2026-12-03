# Policy: code map and implementation notes

The policy language, the rules and the roles are described for deployers in the in-app docs (`/docs/policy`,
`/docs/roles`, `/docs/approvals`; source `internal/server/docs_templates.html`). This page does not repeat
them. It has the code map and the implementation detail that only contributors need. When this page and the code
disagree, the code is correct. Examples: `examples/people.aja`, `examples/targets.aja`, `examples/rules.aja`.

## The model of 0.4: three texts

The access model is three texts: People (`people.aja`), Targets (`targets.aja`) and Rules (`rules.aja`), in the
directory of `state_file`. `policy.CompileModel` parses and compiles them together and reports each error with the
name of the text, the line and the column (`policy.TextError`). It compiles Targets and People first. A Rules text is
not checked while one of those has an error. The compiler enforces the graph by syntax: Rules name People and
Targets, People name agents, Targets name nothing. There is no syntax for the other directions.

| File in `internal/policy` | Content |
|---|---|
| `model.go` | `CompileModel`, `Model`, `TextError`, the Rules settings block, `FormatRules` |
| `model_people.go` | `CompilePeople`, `FormatPeople`: `roles`, `team`, `sso`, `governance`; `ApproverSet` (teams and `role:` entries) |
| `model_targets.go` | `CompileTargets`, `FormatTargets`: `ssh_host`, `cluster`, `aws_account`, `limits`; `TargetsDoc.Ceilings` |
| `model_migrate.go` | `SplitLegacy`, `EquivalentPolicies`, `EquivalentCeilings`: the 0.3 to 0.4 migration |

`Model.Policy` is the composite `Policy` that the evaluator reads: the teams, roles and governance of People (the rules
approvers become `Settings.PolicyApprovers`), the settings and rules of Rules. `Evaluate` and the owner comparators did
not change. `model_equiv_test.go` compiles a 0.3 policy and config, and the three texts the migration writes for them,
and compares `Evaluate` over about 19000 requests.

The old single-file compiler (`Compile`, `CompileWithOptions`, `Format`) stays: the migration reads the 0.3 file with
it. Nothing else uses it.

In the server, `internal/server/model.go` has `ensureModel` (the one place that decides between a start with texts, a
migration and a seed), `migrateToModel`, `seedModel`. At start the server clears the moved keys in the config object (`StripMoved`) and fills them from the
Targets text (`ApplyTargets`): the hosts, clusters, accounts and TTL limits go to `Hosts`, `Clusters`, `AWS.Accounts` and
`Policy`, where the connectors read them, and `Migrated` is set. `internal/config/moved.go` has the moved keys
(`MovedKeys`, `MovedKeysError`, `RewriteWithoutMoved`) and `LegacyTargets`.

### Migration

At the first start of 0.4 (no text in the state directory, and the 0.3 policy file exists) `migrateToModel`:

1. compiles the 0.3 policy with the 0.3 config and refuses to go on when it does not compile;
2. builds the three texts (`SplitLegacy`) and proves that they compile to the same policy and the same ceilings;
3. copies `policy.aja` to `policy.aja.pre-0.4`;
4. enrolls each config agent (same name, token hash, approver key, labels, incarnation and suspension; `approved_by` is
   `migration`) and saves the state, with the model version (the policy version of 0.3);
5. keeps `history.json` and the version files of the version in force and of the owner baseline (the last version an owner
   signed) as `*.pre-0.4`, and writes both as the three texts. The model version does not change, and the owner baseline is kept;
6. writes `people.aja`, `targets.aja` and `rules.aja` (Rules last: it is the commit), removes `policy.aja`, and writes the
   audit event `model_migrated`;
7. rewrites the config without the moved keys (the old file is `config.json.pre-0.4`). A config that cannot be rewritten is
   logged, and the next start refuses it.

The secret files of the clusters live in one directory, `<secrets dir>/targets`, and nowhere else. The directory holds no key
of aja, so no name in a Targets text can reach `ca_key` or another key. A target names a plain file: no `/`, no `..`, no
leading dot, 64 characters or fewer. The file must be a regular file; a link is accepted only when it stays inside the
directory (a Kubernetes projected volume). The migration copies the files that the old clusters named into the directory, as
`<cluster>-ca.crt` and `<cluster>-token`. The copy does not follow the original: when a token rotates, replace the copy. It does not copy the in-cluster files of the Helm chart: it maps them to `kube-ca.crt`
and `kube-token`, which the chart projects. A cluster needs an `https` API address and a CA file. There is no `insecure` option.

The migration refuses a config agent whose name is retired, and retires a config agent that was removed before the upgrade
(names are permanent). It audits one `model_migrated` event (with the counts, the secrets directory and the SHA-256 of each
text and of the old policy file) and one `agent_migrated` event for each agent.

A crash before step 6 ends leaves no texts, so the next start migrates again (an enrolled agent with the same token is
left alone). After step 6 a config that still has a moved key is refused with a message that names the key.

`seed_dir` (config) holds `people.aja`, `targets.aja` and `rules.aja` for a fresh install. The server copies them only when
the state directory has no text. The Helm chart renders them from `policy.people`, `policy.targets` and `policy.rules`.

| File in `internal/policy` | Content |
|---|---|
| `lex.go`, `parse.go` | Lexer and parser. Input is UTF-8, at most 262144 bytes. The parser stops at the first error. It does not check types |
| `schema.go`, `aws.go`, `roles.go` | `Compile` and `CompileWithOptions`; the per-block compile functions (`compileSSH`, `compileK8s`, `compileAWS`). The compiler collects all errors and sorts them by line and column |
| `policy.go` | Model types, `PolicyFromAST` |
| `eval.go` | `Evaluate`, `matchRules`, reason patterns |
| `glob.go`, `globmatch.go` | Glob matching (`MatchCommand`, `MatchName`) |
| `format.go`, `summary.go`, `explain.go` | Formatter; plain-English summary; refusal explanation |
| `owner.go`, `twoperson.go` | Owner-gate comparators; two-person check |

The server glue is in `internal/server/policy.go`, `change.go` (proposals and apply for the three texts),
`owner_approval.go`, `roles.go` and `meaning.go`. `internal/policy/widen.go` holds the whole-model owner check. `roleOf` in
`internal/server/roles.go` computes the role of a person. `bootstrap_person` acts as owner for the first proposal only.
The server adds the `unsatisfiable` error when `two_person` is on and there are fewer than `policy_approvals + 1` distinct
policy approvers (`policy.GovernanceShortfall`, called from `checkRoles`). It checks `unknown_person` and `no_owner` on every proposal and on
`POST /api/policy/check` (`checkRoles`).

## Refusals at compile time (0.4.5)

Four rules are blunt on purpose. The compiler refuses the text and names the rule. Approve rules are not
affected by the first one: a person sees the command.

- `broad_command`: the `commands` of an `allow` rule are exact strings: no `*`, `?`, `[`, `]`, `{` or `}`. An entry
  may not name a shell or an interpreter anywhere (path, case and version digits ignored: `sh`, `bash`, `perl5.36.0`,
  `python3.12`, `node18`, `env`, ...), may not be `su`, `sudo -i`/`-s`/`--login` or a wrapper with no program, and may
  not start with `chroot`, `runuser`, `pkexec`, `systemd-run`, `script`, `screen`, `tmux`, `ssh`, `vi`, `vim`, `nano`,
  `less`, `more`, `man`, `socat`, `nc`, `ncat`, `xargs`, `flock`, `nohup`, `timeout` or `watch`. `find` with `-exec`,
  `-execdir` or `-ok`, and any `--to-command`, `core.pager` or `-exec`, are refused. Approve rules may hold all of
  these. The code is `BroadCommand` in `internal/policy/harden.go`.
- `deny_commands`: a `deny` rule may not have `commands`. A command deny list cannot be enforced. Deny the host or the
  login, or use an allow list of commands.
- `wildcard_not_allowed`: `*` is not a Kubernetes verb or resource, in a rule (approve, allow, deny) or in the
  Targets text. A request with `*` in a verb or a resource is refused with `bad_request`. Kept on purpose, because
  the `*` has a documented meaning there: SSH `hosts`, `logins` and Kubernetes `names` globs (they match text that
  the request already holds in full, so a deny sees every name; `*` matches lowercase letters, digits, `. _ -`), and AWS `actions` (`s3:Get*`, the service part is
  never `*`) and `resources` (`*` or an ARN glob, compared as two globs in a deny).
- `bad_name_chars`: the name of a host, a cluster or a namespace, and a login of a host, use lowercase ASCII
  letters, digits and `. _ -` only (a login starts with a letter, a digit or `_`; at most 64 characters), so that
  the glob of a rule and a request read the same text.

A running aja that holds one of these in its texts still starts. The compile treats them as warnings at start (one
`model: this is refused in a new proposal ...` WARN for each, naming the text, line, column and rule) and the rule
works as before. A proposal is compiled strictly across all three texts. While any text still holds such an item, only
a Rules or Targets proposal that removes some of them and adds none may apply; any other proposal fails with a message
that names the rule and says to fix it first. `GET /api/policy` and `POST /api/policy/check` list the items as
`warnings`. The `aja policy check` command is strict.

## Evaluation

`Evaluate(p, req)` in `internal/policy/eval.go` is a pure function. It uses no clock and no I/O. It
returns `*EvaluationError{Code, Rule}` on refusal.

1. The kind must be `ssh`, `k8s` or `aws` (`bad_request`). An AWS request must name an account, a role, at
   least one action and one resource, and no `sts`, `iam` or `organizations` action.
2. Visit the rules in file order. Skip a rule when its `agents` do not match: `*` matches non-worker agents
   (and workers in deny rules only); `<sup>/*` matches workers of `<sup>`; a name matches that agent only;
   `label:<x>` matches a non-worker agent whose labels (`Request.Labels`) include `x`.
3. Match the connector block.
   - ssh, approve and allow: host and login match; with a command, `commands` is empty or a glob matches;
     without a command (full shell), `full_shell` must be true.
   - ssh, deny: omitted fields match anything. `full_shell` is ignored.
   - k8s, approve and allow: same cluster; namespace in the list; each requested rule has its resource in
     `resources`, all verbs in `verbs`; with `names`, the request has at least one name and every name matches.
   - k8s, deny: cluster and namespace are checked when set. One requested rule that shares a resource and a
     verb is enough. Omitted lists match anything.
   - aws, approve: account and role equal; every action and resource covered; requested regions are a subset
     of the rule regions (a rule with regions does not match a request without regions).
   - aws, deny: any action and any resource overlap. Omitted fields match anything.
4. Classify an applying rule.
   - `deny`: collect it.
   - `allow`: ignore it when the TTL is above its `max_ttl` or the agent used allow rules 20 times or more in the
     last hour. If the reason does not match the effective pattern, remember the rule as reason-blocked.
     Else collect it.
   - `approve`: if the reason does not match, remember it as reason-blocked. Else collect it.
   - The effective reason pattern is the rule pattern, else `settings.reason_pattern`. A bad expression never
     matches. Deny rules ignore the reason.
5. If a deny rule applies, refuse with `denied_by_policy` (403) and the first deny rule in file order.
6. Else if an allow rule qualified, return decision `allow` with the first such rule.
7. Else if no approve rule applies, refuse with `reason_format` when a rule was reason-blocked, else with
   `no_matching_rule` (403).
8. Else the applying approve rules, in file order, are the requirements `{Rule, Approvers, Approvals}`. If the TTL
   is above the smallest `max_ttl` among them, refuse with `bad_ttl` (400). Else return decision `approve`.

Rule order changes only which rule name appears in the answer.

### Requirements and quorum

The server stores the requirements on the request with `policy_version`. If the version moved before storing,
the answer is 409 `policy_changed`. An approval counts for a requirement when the approver belongs to an
approver group of that rule (an agent counts as `agent:<name>` while active), or when a charter covers
the rule. A request is approved when each requirement has at least `Approvals` distinct approvers. A person
outside every approver group of the request gets 403 `not_an_approver`.

## Policy changes

1. An approver of the text calls `POST /api/policy/proposals` with `text_name` (`people`, `targets` or `rules`; the
   default is `rules`), `text`, `base_version` and `summary`. A proposal changes exactly one text. The server
   compiles the proposed text together with the other two texts in force. It checks, in order: parse and compile
   errors (400 with the list; each error names the text, the line and the column); `checkRoles`; roles change by a
   non-owner (403 `not_an_owner`); summary of 1 to 200 bytes; `base_version` is the current model version. The
   proposal document has `version` `aja-poc/policy/2`, `id` `pol_` plus 26 base32, `text_name`, `base_version`,
   `base_sha256`, `text_sha256` and `text`. The passkey signs the SHA-256 digest of this document. The digest
   covers the text name, the proposed text and the model version. The proposal expires after 1 h. The stored text is
   the canonical output of the formatter of that text.
2. Governance (the People text) says who approves a change to each text: `rules_approvers`, `targets_approvers` and
   `people_approvers`, each with a count (`*_approvals`). A person who is not an approver of the text may not propose
   it (403 `not_a_policy_approver`).
3. Approvers call `POST /api/policy/proposals/{id}/approve` with a passkey. Check order in
   `handleProposalApprove`:
   1. The bootstrap exception (below).
   2. With `two_person` on and the proposer as approver: 403 `own_proposal`.
   3. The caller must be an approver of the text, or an owner when an owner signature is needed: 403
      `not_a_policy_approver`.
   4. 409 `already_approved`.
   5. Record the approval (audit `proposal_approval_recorded`).
   6. If an owner signature is needed and missing, answer 200 with `state` `pending`, `need` and
      `reason` `owner_approval_required`.
   7. When enough approvals count, apply. An approval counts when its passkey is still stored for the same person,
      the person is still an approver of the text under the model in force, and (with `two_person` on) the person is
      not the proposer. aja checks this again at each count and at the apply.
4. The model version is the pin. A proposal is void when another change was applied after the proposal was checked.
   The answer is 409 `stale` with `state` `superseded` and the message "This proposal was checked against model vN.
   The model is now vM. Propose the change again." `applyProposal` refuses a void proposal too.
5. A deny needs an approver of the text and a passkey. The proposal is then unusable.

A change to the People text, and so to governance, always needs the signature of an owner. Any other proposal needs
an owner signature when the whole compiled model after the change makes access easier than the model in force
(`policy.ModelWidenings`). The check reads the whole model, not one diff. The proposal page lists each finding in
plain words. The kinds are:

- `roles`: the owners or the admins change.
- `sso`: a sign-in subject now signs in as a person.
- `allow`: a new `allow` rule, or one that pre-approves more.
- `deny`: a `deny` rule is removed or changed.
- `approvers`: a team that approves gains a member or an agent; a rule asks for fewer approvals, a new approver, a
  longer `max_ttl` or a reason pattern that accepts more.
- `governance`: a new approver team for a text, fewer approvals, `two_person` off, a default reason pattern that accepts
  more.
- `reach`: an existing rule pattern now reaches a new target (a new host that `web*` matches, a new login, namespace,
  resource, verb or role).
- `ceiling`: a ceiling of a target is wider (a longer TTL limit, a new login, namespace, resource or verb, a wider AWS
  action, resource or TTL).
- `target`: a target keeps its name and points to another place (address, host key, API address, CA file, token
  file, mode, AWS account, provider or role ARN).

The comparison follows the evaluator and the empty-list rules of `owner.go`. The check runs against the model in force
and against the last owner-signed model (`ownerBaselineVersion`), so a widening cannot be split across proposals. The
baseline check asks about `allow`, `approvers`, `governance`, `reach` and `ceiling`. If the baseline is unreadable,
the check fails closed. An uncompilable draft needs an owner too.

The pages show a pattern as its meaning, for example `Rule "ci" covers 2 agents now (a, b); it will also cover any
agent that gets the label ci later.` and `Rule "web" matches 2 hosts now (web1, web2); it will also match hosts that you
add to Targets later.` The API field is `meaning`.

Bootstrap ("Finish setup"): while no `roles` block exists, `bootstrap_person` may propose a People text that differs from
the current one by adding `roles` with `owners = [bootstrap_person]` and no admins (and `two_person = false` when
fewer than two approvers exist). One approval then applies it. Until the first owner exists, no other People proposal
is accepted (`owner_first`).

`applyProposal` writes in this order: the version file `NNNNNN.aja` of each of the three texts in its history
directory, the text file of the changed text (0600, atomic), `history.json`; then memory. A Targets apply builds the
connectors first and replaces the connector tables, the hosts, the clusters, the accounts and the TTL limits as a whole
under the server lock, so no restart is needed. A request that is in flight keeps the table it started with. After
that `applyProposal` evaluates each waiting request, standing approval and charter again under the new model and ends
only those whose result differs (`policy_changed: <what differed>`; see `docs/approvals.md`, "What an apply ends"),
advances the owner baseline if an owner signed, writes the audit event `policy_applied`, and writes the state file. At
startup, `recoverPolicyVersion` repairs a crash between the file writes. If a text file matches neither the version
files of version N nor those of N+1, the server refuses to start and names the file. This check covers all three texts.

The three texts are compiled at startup. Any error is printed to standard error with its text, line and column, and the
server does not start.

## Formatter, summary and CLI

- `Format` writes groups by name, then `roles`, `settings`, then rules in file order. Indent is two spaces.
  A list goes on one line if the line is at most 80 characters, else one item per line with a trailing comma.
  Durations use the largest unit (`h`, `m`, `s`). Comments are lost. `Format(Parse(Format(p)))` equals
  `Format(p)` byte for byte (a fuzz test checks it).
- `Summary` returns plain sentences for the UI. `ExplainSSH`, `ExplainK8s` and `ExplainAWS` share `matchRules`
  with `Evaluate`, so words and decisions agree.

## Policy history

`GET /api/policy?text=people|targets|rules` returns `{text_name, version, text, canonical, sha256, model, summary,
meaning, applied_at, applied_by}`. `GET /api/policy/history?text=...` and `/history/{n}?text=...` return the versions.
`POST /api/policy/check` takes `text_name` and `text` and answers `owner_needed`, `widenings` and `meaning` too. Version 1 is the first policy of a new
installation.
