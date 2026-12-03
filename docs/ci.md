# CI

CI runs the same checks that you can run on your own computer. The public repository runs them with
[.github/workflows/ci.yml](../.github/workflows/ci.yml). The workflow runs on every push to a branch, on every
pull request and on every tag `v*`. A newer run of the same ref cancels the older run. Tag runs are never
cancelled. The Go tools run in a `golang` container. The repository vendors its dependencies (`-mod=vendor`).

When you change the workflow, change this page in the same commit.

## Checks

| Job | What it checks and why |
|---|---|
| `test` | `gofmt`, `go vet` and `go test -race ./...`. Some tests run the browser scripts with `node`. `AJA_REQUIRE_NODE=1` makes a missing `node` fail the run instead of skipping those tests. A second step checks the SAML signature of the AWS connector with `xmlsec1`, an independent XML-DSig tool |
| `clients` | Cross-compiles the four agent clients with `scripts/build-clients.sh`, so a broken cross-compile fails before a release |
| `lint` | `staticcheck` |
| `vuln` | `govulncheck`: fails on a known vulnerability that the code reaches |
| `secrets` | `gitleaks` scans every file for secrets. See "Secret scan" |
| `js` | `node --check` on every script in `internal/server/static/` |
| `frontend` | `scripts/check-task-ids.sh`, `eslint` and `prettier` |
| `iac` | `terraform fmt`, `terraform validate` and `cfn-lint` on the files in `deploy/aws` |
| `chart` | `helm lint` and `helm template` with each `ci/values-*.yaml`, the chart render tests, and a check that the chart README names every top-level key of `values.yaml` |
| `chart-install` | Installs the chart into a throwaway `kind` cluster. See "Chart install test" |
| `operator-compat` | Runs the Kubernetes quick start check (`deploy/quickstart/verify.sh`) with aja built from this commit and the latest released aja-operator. It takes about 15 minutes. See "Operator compatibility test" |
| `e2e` | The Playwright browser tests in `e2e/`. A virtual WebAuthn authenticator acts as the passkey |
| `fuzz-smoke` | Every `func Fuzz*` in `cmd` and `internal`, 20 seconds each. Not on tags |
| `image` | Builds the server image. On `main` and on tags it pushes the image to the registry of the CI and prints its digest. The public image on `ghcr.io/ajahq/aja-server` comes from the `release` workflow (see [Releasing](releasing.md)) |
| `chart-publish` | On tags only. Checks that the tag equals `version` and `appVersion` in `Chart.yaml`, then pushes the chart to the registry of the CI |

The image and the chart need the other jobs to pass first. A tag `vX.Y.Z` builds image `X.Y.Z` with the build
argument `VERSION=X.Y.Z`. A `main` build uses the first 12 characters of the commit hash and `VERSION=dev`.

## Run the checks locally

`scripts/check.sh` runs the checks in Docker, from the repository root. It uses the vendor directory, so it needs
no network. It keeps the Go build cache in a Docker volume.

| Command | What it runs |
|---|---|
| `scripts/check.sh quick [-run REGEX] [pkg ...]` | `gofmt` of the changed files, vet and tests of the changed packages (or the ones you give). No race. Use it while you work |
| `scripts/check.sh race [pkg ...]` | `go test -race -count=1` of the changed packages (or the ones you give) |
| `scripts/check.sh full` | `gofmt`, vet, `go test ./...`, and `-race -count=2` of the server, client, connector and par packages |
| `scripts/check.sh e2e` | The Playwright suite, as CI runs it |
| `scripts/check.sh lint` | `check-task-ids.sh`, `staticcheck`, `eslint` and `prettier` |

"Changed" means changed since the merge base with `origin/main`. Set `AJA_BASE` to use another base. `full` and
`e2e` take a lock, so only one heavy run uses the CPUs at a time. Set `AJA_CHECK_LOCK` to use another lock file.
Run `full`, `e2e` and `lint` once before you push.

To run Go without the script:

```sh
docker run --rm --network none -v "$PWD":/src -w /src -e GOFLAGS=-mod=vendor -e GOCACHE=/tmp/gc golang:1.26 \
  sh -c 'test -z "$(gofmt -l cmd internal deploy)" && go vet ./... && go test ./...'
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
docker run --rm --network none -v "$PWD":/src -w /src -e GOFLAGS=-mod=vendor golang:1.26 \
  go test -run='^$' -fuzz='^FuzzName$' -fuzztime=20s ./internal/grant
```

The `fuzz-smoke` job finds the targets with `grep` for `func Fuzz` in `cmd` and `internal`. A new fuzz test needs
no workflow change. If the fuzz engine reports `context deadline exceeded` and writes no new corpus file, the job
tries that target once more.

Run the browser tests without Docker. You need Go, Node and Playwright. Set `AJA_E2E_CHROMIUM` to a Chromium
binary if Playwright did not download one.

```sh
npm install --prefix /tmp/pw @playwright/test@1.64.1
export NODE_PATH=/tmp/pw/node_modules
e2e/start.sh && /tmp/pw/node_modules/.bin/playwright test -c e2e/playwright.config.js; e2e/stop.sh
```

## Chart install test

The `chart` job only renders templates. Kubernetes decides how files are mounted and who owns them, so some faults
pass every render test. For example, a volume inside a read-only Secret mount, or a root-owned `0400` CA key that
a non-root pod cannot read. The `chart-install` job installs the chart into a real cluster.

`scripts/chart-install-test.sh` does this. You can run it on any machine with `docker`, `helm`, `curl` and
`ssh-keygen`. It makes its own `kind` cluster and deletes it on exit.

1. A fresh install with `deploy/helm/aja-server/ci/values-install.yaml`. The values switch on the risky paths: a
   created Secret, the init container, the Kubernetes connector with its projected token, a NetworkPolicy with
   egress, a PersistentVolumeClaim and resource limits.
2. Checks that the pod is Ready, that `/readyz`, `/ca.pub` and `/signin` answer, that the pod did not restart and
   that the logs have no WARN or ERROR line.
3. An upgrade from the newest earlier release tag to the tree, with the same checks. The pod must restart, become
   Ready and keep the same CA key. Set `AJA_CHART_PREV_TAG=vX.Y.Z` to choose the start release. If that release is
   not available, the script installs the tree twice with a changed value instead and prints a warning.

Set `AJA_IMAGE_REPO` to the image repository of the earlier release. The default is `ghcr.io/ajahq/aja-server`.
A change to a value that the old release does not know needs care, because the old release gets the same values
file.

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

## Secret scan

The `secrets` job runs `gitleaks` with its default rules. `.gitleaks.toml` allowlists the known fake values, file
by file: the test vector files, the bundle fixture, the vector generator and a few made-up strings in tests. Each
entry has a comment that says why. A new finding fails the job. If it is a real secret, remove it and rotate it. If
it is a fake value in a test, add the narrowest path or pattern to `.gitleaks.toml` with a comment. To run it:

```sh
docker run --rm -v "$PWD":/src -w /src zricethezav/gitleaks:v8.21.2 dir . --config .gitleaks.toml --redact --no-banner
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

A release is a tag `vX.Y.Z`. See [releasing.md](releasing.md).
