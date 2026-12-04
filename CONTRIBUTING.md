# Contributing to aja

## Make a change

1. Make a branch for the change. Use one branch for each change.
2. Write the code and the tests.
3. Add a line to `CHANGELOG.md` under `[Unreleased]` for each user-visible change.
4. Open a pull request. The CI run must pass before the merge.

This repository holds both aja (the server and the `aja` command) and its Kubernetes operator (`operator/`). They are released together, so one pull request can change both. Put the pull request title in the [Conventional Commits](https://www.conventionalcommits.org/) form, for example `fix: refuse an empty approver name`. The merge is a squash merge, so the title becomes the commit message.

The changelog follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Do not report a vulnerability in an issue or a pull request. Read [SECURITY.md](SECURITY.md).

## Build

```bash
go build -o aja ./cmd/aja
go build -o aja-operator ./operator/cmd/aja-operator
```

There is one Go module, `github.com/ajahq/aja`, for both programs. Go fetches the dependencies with `go.sum` checks, so a build needs the network the first time.

## Test, lint and browser tests

`make help` lists the targets. Each target runs an existing command.

| Target | Command | What it does |
| --- | --- | --- |
| `make build` | `go build` | Builds `./aja`. |
| `make test` | `scripts/check.sh full` | Runs gofmt, `go vet`, `go test ./...` and the race tests. |
| `make lint` | `scripts/check.sh lint` | Runs the task-ID check, staticcheck, eslint and prettier. |
| `make e2e` | `scripts/check.sh e2e` | Runs the Playwright browser tests. |
| `make fmt` | `gofmt -w cmd internal operator charts` | Formats the Go code. |
| `make compose-up`, `make compose-down` | `docker compose` | Starts and stops the local server in `deploy/compose`. |

For a quick check while you work, run `scripts/check.sh quick`. It tests only the changed packages.

The scripts run Go in Docker (`golang:1.26`). Docker must run on your computer. They keep the Go caches in `~/.cache/aja-check`.

The Go tests in `internal/server` run the browser scripts with Node. Node must be on the `PATH`. CI sets `AJA_REQUIRE_NODE=1`, so a missing `node` fails the run and does not skip the tests. `scripts/check.sh` mounts `/usr/bin/node` into the container.

To run the tests without the script, use this command:

```bash
AJA_REQUIRE_NODE=1 go test -race ./...
```

## Text for users

`STYLE.md` applies to all text that users read: the in-app docs, the README, the READMEs under `deploy/` and `charts/`, the agent skill and the MCP tool descriptions. Read it before you write.

## Releases

A release is a tag `vX.Y.Z`. aja and aja-operator are released together, with one version number. CI builds both images and both Helm charts from the tag. Do not build or push a release by hand. See [docs/releasing.md](docs/releasing.md).
