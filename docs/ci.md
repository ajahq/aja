# CI

CI runs the same checks that you can run on your own computer. GitHub Actions runs them with
[.github/workflows/ci.yml](../.github/workflows/ci.yml) on every pull request and on every push to `main`. A newer run
of the same ref cancels the older run. The workflow covers the whole repository: aja, aja-operator and both charts.
Every job is a required check of `main`, and the job name is the check name.

When you change the workflow, change this page in the same commit.

## Checks

| Job | What it checks and why |
|---|---|
| `test` | `gofmt`, `go vet` and `go test -race ./...` for the whole module (aja, `operator/`, `charts/`). Some tests run the browser scripts with `node` and the chart tests run `helm`. `AJA_REQUIRE_NODE=1` and `AJA_REQUIRE_HELM=1` make a missing tool fail the run instead of skipping those tests. A second step checks the SAML signature of the AWS connector with the runner's `xmlsec1`, an independent XML-DSig tool. The check passes the certificate with `--trusted-pem`, which works with xmlsec1 1.2 and 1.3 |
| `clients` | Cross-compiles the four agent clients with `scripts/build-clients.sh`, so a broken cross-compile fails before a release |
| `lint` | `go mod tidy` must not change `go.mod` or `go.sum`, and `staticcheck` |
| `vuln` | `govulncheck`: fails on a known vulnerability that the code reaches |
| `secrets` | `gitleaks` scans every file for secrets. See "Secret scan" |
| `denylist` | `scripts/check-denylist.sh`: fails when a tracked file or file name holds a string of the Actions secret `DENYLIST`. It prints the file, the line and the first 3 characters of the match, never the string. A pull request from a fork has no access to the secret: the check then prints a notice and passes |
| `frontend` | `node --check` on every script in `internal/server/static/`, `scripts/check-task-ids.sh`, `eslint` and `prettier` |
| `e2e` | The Playwright browser tests in `e2e/`. A virtual WebAuthn authenticator acts as the passkey |
| `iac` | `terraform fmt`, `terraform validate` and `cfn-lint` on the files in `deploy/aws` |
| `charts` | `scripts/check-charts.sh`: `helm lint` and `helm template` of both charts (the server chart with each `ci/values-*.yaml`), a check that the server chart README names every top-level key of `values.yaml`, and the renders that must fail with a clear message (the operator chart without `trust.cluster`, with too few approvers, without `api_server`, with an empty approver name), plus the chart render tests in `charts/` |
| `chart-install` | Installs the server chart into a throwaway `kind` cluster. See "Chart install test" |
| `quickstart` | `deploy/quickstart/verify.sh --build`: the whole Kubernetes quick start with the server and the operator built from this commit. See "Quick start test" |
| `fuzz` | Every `func Fuzz*` in `cmd`, `internal` and `operator`, 20 seconds each (`scripts/fuzz-smoke.sh`) |
| `workflows` | `actionlint` on the workflow files |

Every action in the workflows is pinned by its full commit SHA, with the version in a comment. Every container image that a workflow runs (`gitleaks`, Playwright, Terraform, the Python image for `cfn-lint`, `actionlint`) is pinned by the digest of its multi-arch index, with the tag in a comment. Dependabot (`.github/dependabot.yml`) proposes weekly, grouped updates for Go modules, actions and the Dockerfiles, with `chore(deps)` and `ci(deps)` titles. The tool versions
(`helm`, `kind`, `kubectl`) are pinned, with a SHA-256, in `scripts/ci-tools.sh`.

## Other workflows

| Workflow | What it does |
|---|---|
| `pr-title` | The job `pr-title` fails when the title of a pull request is not a Conventional Commit (`amannn/action-semantic-pull-request`). The title becomes the squash commit, which release-please reads. Make it a required check of `main` |
| `release-please` | On every push to `main`, opens or updates the Release PR (version, `CHANGELOG.md`, chart versions). When the Release PR is merged it makes the tag and the GitHub release and calls `release`. It uses the GitHub App `ajahq-publisher` (`RELEASE_APP_ID`, `RELEASE_APP_KEY`), so that CI runs on the Release PR |
| `release-approved` | When the maintainer approves the Release PR, waits for the required checks and merges it |
| `dependabot-merge` | Once a day, merges the routine Dependabot pull requests whose required checks passed. See "Dependency updates" |
| `release` | Builds and publishes the images, charts and clients. Called by `release-please`, or started by hand to run a tag again. Its jobs use the environment `release`, which allows only `main` and version tags. See [releasing.md](releasing.md) |

## Dependency updates

Dependabot proposes a new version when it is 7 days old. A security update does not wait.

| Update | Who merges it |
|---|---|
| Base images of the Dockerfiles; the actions that only run checks (group `check-actions`) | `dependabot-merge`, when the required checks passed |
| Go modules, the actions that take part in a release, major versions, security updates | A person, who reads what changed upstream |

`dependabot-merge` only merges the branch names that it lists, so a new kind of update waits for a person. An action that a release workflow uses must not be in `check-actions`. `chore(deps)` and `ci(deps)` do not start a release: give a security update the title `fix(deps): ...` before the merge.

## Run the checks locally

`scripts/check.sh` runs the checks in Docker, from the repository root. It keeps the Go build cache and the module
cache in `~/.cache/aja-check` (set `AJA_CACHE` to use another directory).

| Command | What it runs |
|---|---|
| `scripts/check.sh quick [-run REGEX] [pkg ...]` | `gofmt` of the changed files, vet and tests of the changed packages (or the ones you give). No race. Use it while you work |
| `scripts/check.sh race [pkg ...]` | `go test -race -count=1` of the changed packages (or the ones you give) |
| `scripts/check.sh full` | `gofmt`, vet, `go test ./...`, and `-race -count=2` of the server, client, connector, par and operator packages |
| `scripts/check.sh e2e` | The Playwright suite, as CI runs it |
| `scripts/check.sh lint` | `check-task-ids.sh`, `staticcheck`, `eslint` and `prettier` |
| `scripts/check-charts.sh` | `helm lint` and `helm template` of both charts, and the checks that a bad render must fail (needs `helm` and `python3`) |

"Changed" means changed since the merge base with `origin/main`. Set `AJA_BASE` to use another base. `full` and
`e2e` take a lock, so only one heavy run uses the CPUs at a time. Set `AJA_CHECK_LOCK` to use another lock file.
Run `full`, `e2e` and `lint` once before you push.

To run Go without the script:

```sh
docker run --rm -v "$PWD":/src -w /src -e GOCACHE=/tmp/gc golang:1.26 \
  sh -c 'test -z "$(gofmt -l cmd internal operator charts deploy)" && go vet ./... && go test ./...'
```

Some tests start `node`. Mount it with `-v /usr/bin/node:/usr/bin/node:ro`. Without `node` those tests skip.
Some tests start `helm`. Without `helm` they skip, and `AJA_REQUIRE_HELM=1` makes that an error.

Test speed in `internal/server`: `TestMain` preloads `internal/server/testdata/vclock.mjs` into every `node`
process. It runs `setTimeout` in virtual time, so the fixed pauses cost nothing. Set `AJA_TEST_REAL_TIMERS=1` to
turn it off. Most `server_test` tests call `t.Parallel()`. A test must stay serial if it changes shared state: a
package variable, `http.DefaultTransport`, the environment or the working directory. Serial tests run first, so a
serial test never overlaps a parallel one.

Run one fuzz target:

```sh
go test -run='^$' -fuzz='^FuzzName$' -fuzztime=20s ./internal/grant
```

`scripts/fuzz-smoke.sh` finds the targets with `grep` for `func Fuzz` in `cmd`, `internal` and `operator`. A new fuzz
test needs no workflow change. If the fuzz engine reports `context deadline exceeded` and writes no new corpus file,
the script tries that target once more (`scripts/fuzz_smoke_test.go` tests this).

Run the browser tests without Docker. You need Go, Node and Playwright. Set `AJA_E2E_CHROMIUM` to a Chromium
binary if Playwright did not download one.

```sh
npm install --prefix /tmp/pw @playwright/test@1.64.1
export NODE_PATH=/tmp/pw/node_modules
e2e/start.sh && /tmp/pw/node_modules/.bin/playwright test -c e2e/playwright.config.js; e2e/stop.sh
```

## Chart install test

The `charts` job only renders templates. Kubernetes decides how files are mounted and who owns them, so some faults
pass every render test. For example, a volume inside a read-only Secret mount, or a root-owned `0400` CA key that
a non-root pod cannot read. The `chart-install` job installs the server chart into a real cluster.

`scripts/chart-install-test.sh` does this. You can run it on any machine with `docker`, `helm`, `curl` and
`ssh-keygen`. It makes its own `kind` cluster and deletes it on exit.

1. A fresh install with `charts/aja-server/ci/values-install.yaml`. The values switch on the risky paths: a
   created Secret, the init container, the Kubernetes connector with its projected token, a NetworkPolicy with
   egress, a PersistentVolumeClaim and resource limits.
2. Checks that the pod is Ready, that `/readyz`, `/ca.pub` and `/signin` answer, that the pod did not restart and
   that the logs have no WARN or ERROR line.
3. An upgrade from the newest earlier release tag of the repository to the tree, with the same checks. The pod must restart, become
   Ready and keep the same CA key. Set `AJA_CHART_PREV_TAG=vX.Y.Z` to choose the start release. If that release is
   not available, the script installs the tree twice with a changed value instead and prints a warning.

The earlier release comes from `ghcr.io/ajahq/aja-server` (the image) and `oci://ghcr.io/ajahq/charts/aja-server`
(the chart). A change to a value that the old release does not know needs care, because the old release gets the same
values file.

## Operator compatibility test

aja and aja-operator have their own version numbers. The supported pair is the latest aja with the latest
aja-operator (see the table in the README). The job `operator-compat` tests the pair.

1. `scripts/operator-compat.sh` finds the newest release of the operator in the image registry of the CI.
2. It takes the chart and the image of that release from the registry. aja comes from this commit.
3. It runs `deploy/quickstart/verify.sh` on a throwaway `kind` cluster. A virtual passkey approves a request, and
   the check shows that the token has the approved access and no more, and that the access ends.

The job runs in a container on the host network, because the browser container of `verify.sh` reaches the cluster
at `https://localhost`. The CI of aja-operator runs the same check from the other side: its job
`aja-compat` takes the quick start files of the latest release of aja from the image `aja-quickstart`. The release
job of aja pushes this image (`scripts/publish-quickstart.sh`). In the public workflow the job is off until the
images are on `ghcr.io`.

## Quick start test

aja and aja-operator are in one repository and have one version, so one job tests the pair. `quickstart` runs
`deploy/quickstart/verify.sh --build` on a throwaway `kind` cluster:

1. `kind.sh --build` builds the server image (`Dockerfile`) and the operator image (`operator/Dockerfile`) from the
   checkout, loads them into the cluster and installs `charts/aja-server` and `charts/aja-operator` from the checkout.
2. A virtual passkey in a browser makes the first passkey and approves an agent and a request.
3. The check shows that the token has the approved access and no more, and that the operator removes the access at
   the expiry.

It takes about 15 minutes, because the shortest Kubernetes grant is 10 minutes. The browser runs in the Playwright
image (about 3.6 GB), which runs on the host network, because it reaches the cluster at `https://localhost:18443`.
The script deletes a kind cluster named `aja-qs-verify` before it starts and when it ends.

## Secret scan

The `secrets` job runs `gitleaks` with its default rules. `.gitleaks.toml` allowlists the known fake values, file
by file: the test vector files, the bundle fixture, the vector generator and a few made-up strings in tests. Each
entry has a comment that says why. A new finding fails the job. If it is a real secret, remove it and rotate it. If
it is a fake value in a test, add the narrowest path or pattern to `.gitleaks.toml` with a comment. To run it:

```sh
docker run --rm -v "$PWD":/src -w /src zricethezav/gitleaks:v8.21.2 detect --no-git --source . --config .gitleaks.toml --redact --no-banner
```

## Task-ID check

`scripts/check-task-ids.sh` fails when a comment in `cmd` or `internal` contains a task identifier: letters, a dash
and a number. Comments say why, not which ticket. Names of standards such as `SHA-256` do not count.

## Visual and accessibility check

`scripts/visual-check.sh [BASE_REF]` shows how every page differs from the last release, and checks that every page
is accessible. `BASE_REF` is any commit, tag or branch. The default is the newest `v*` tag. It is not part of
`check.sh` and not part of CI.

1. It builds the server at `BASE_REF` and the current tree, and starts both on the same seeded state. The state is
   made through the real UI and API: people, agents, a pool, and requests in every state.
2. It takes full-page screenshots of the pages at 1280 and 375 px wide, in the light and the dark theme. The base
   build writes the reference images. The current tree is compared with them.
3. On the current tree it also runs `axe` (serious and critical violations fail), checks for horizontal scroll, and
   fails on console errors and on pages that do not answer 200.

Times, dates, ids and port numbers change from run to run. The test replaces them with a fixed text and masks them
in the images. Everything else is compared.

Exit status 0 means all clean. The differing images are in `e2e/visual/out/diffs/`: `NAME-expected.png` is the
base, `NAME-actual.png` is the current tree and `NAME-diff.png` marks the pixels that differ. A difference that the
change meant to make is fine. There is no stored baseline to update. A new page goes in the `pages` list of
`e2e/visual/visual.spec.js`. A new kind of state goes in `e2e/visual/seed.js`.

The check does not cover anything that needs a passkey ceremony or changes state, error messages, hover and focus
states, or browsers other than Chromium.

## Release

A release is made by release-please from the pull request titles. See [releasing.md](releasing.md).
