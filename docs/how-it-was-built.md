# How aja was built

I designed aja and directed its build. AI agents wrote the code. I wrote the specifications, set the controls, chose the models and made the security decisions. This page says how that worked, because the process is part of the evidence that the result is sound.

aja itself contains no AI. AI built it and reviewed it. At run time, every decision is deterministic.

## The harness

The agents did not work freely. They worked through a harness that I built (`llm-harness`). Each unit of work is a task file, and the harness enforces the rules around it.

- **A task file is the whole contract.** It has a "Why" and an explicit acceptance checklist with exact error codes, strings and "must not change" items. The harness refuses a task without them. It also refuses a task that is too big for one round (over 150 lines or more than 8 write paths).
- **Write scope.** Each task lists the paths that the agent may change. A change outside them fails the round. Some paths, such as the harness files and the review records, are protected for every task.
- **Sandbox.** The agent runs in a container with all capabilities dropped. It has no route to the internet. It reaches only the model proxy. Go modules come from an offline copy.
- **Mechanical gates first.** The repository check must pass before anyone reads the diff.
- **An independent reviewer pass.** A second model reads the diff against the acceptance list and against the security checklist. It reports defects only, and it quotes the text that the code breaks.
- **A round limit.** A task that is not done in 3 rounds stops. I read every finding, then I rewrite or split the task. I do not let it loop. The harness tracks the first-round pass rate, so I can see whether my task files get better.
- **Human stops.** A task marked critical stops the queue for my review after it passes. Over 80 of the more than 220 tasks carried that mark.

## The models

Different models did different jobs. Claude Sonnet, MiniMax and a Qwen model that runs on my own GPU wrote code. I routed tasks by size, speed and risk, and I changed the routing when the evidence said so.

One example: a trial of the local Qwen model passed the harness check but then failed CI, because the check that I had given the task was a subset of the CI gate. The fix was in my process, not in the model. A task's check must now be the full CI gate.

A Claude model supervised the queue: it prepared task files, read the results and merged.

## Adversarial review of the security core

For the parts that matter most, I used a different kind of review. These parts are the signed challenges, the owner gates, the policy evaluator, sessions, passkeys, operator trust and credential issue.

Claude Fable 5.1, a model from Anthropic, reviewed the security core as an attacker. Its standing role is to review and to audit. (Early on it also wrote a few small fixes. I then limited it to review.) In its first pass, on code that other models had written and I had already reviewed, it found four real breaks:

- a deny signature that worked as an approval;
- an owner-approval gate that could be bypassed in small steps;
- a mismatch between the policy gate and the policy evaluator for `*`;
- a replay of a signed grant in the operator.

Each became a task with an acceptance checklist and a regression test. Fable then reviewed each fix, with the question: does this close the hole, and does it open a new one? I checked its findings myself before I acted on them. [security.md](security.md) has the details, and the other reviews as well.

## Gates on every change

- `gofmt`, `go vet`, `staticcheck` and `go test -race`, and `govulncheck` for known vulnerabilities.
- Browser tests with Playwright, using a virtual passkey, and an accessibility check.
- Fuzz smoke tests for the parsers, the grants, the policy language and the API (26 targets).
- gitleaks for secrets, `eslint`, `prettier`, and a check that forbids task identifiers in code comments.
- Helm lint and render tests, and a real chart install on a kind cluster, with an upgrade from the previous release.
- Terraform and CloudFormation checks for the AWS files.
- Before a release, a script that compares every page, pixel by pixel and for accessibility, with the last release.

A release is a tag on a merge commit. The test bed runs only tagged releases, pinned by image digest.

## Judgement calls

Most of the work was deciding what not to build.

- **One binary and files.** No database, no external secret store, no external service, not even as an option.
- **Blunt rules over clever ones.** For example, a name is never reused, so aja needs no identity layer. An allow rule takes exact commands, not patterns.
- **Delete, then add.** Clean-up passes removed code that was unused or duplicated. They changed no behaviour.
- **Every new test must earn its place.** A test must check something that no other test checks.
- **Honest limits.** The documentation says what aja does not protect against, and says that no third party has audited it.

## What this shows

AI writes code quickly. It does not decide what is correct, and it does not review itself. In this project the quality came from the specification, the acceptance checklists, the gates, a second pair of eyes and a person who read the security-critical diffs.
