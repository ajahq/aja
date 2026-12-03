# Contributing to aja

## Make a change

1. Make a branch for the change. Use one branch for each change.
2. Write the code and the tests.
3. Add a line to `CHANGELOG.md` under `[Unreleased]` for each user-visible change.
4. Open a pull request. The CI run must pass before the merge.

The changelog follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Do not report a vulnerability in an issue or a pull request. Read [SECURITY.md](SECURITY.md).

## Build

```bash
go build -mod=vendor -o aja ./cmd/aja
```

The repository vendors its dependencies. Use `-mod=vendor`.

## Test, lint and browser tests

`make help` lists the targets. Each target runs an existing command.

| Target | Command | What it does |
| --- | --- | --- |
| `make build` | `go build -mod=vendor` | Builds `./aja`. |
| `make test` | `scripts/check.sh full` | Runs gofmt, `go vet`, `go test ./...` and the race tests. |
| `make lint` | `scripts/check.sh lint` | Runs the task-ID check, staticcheck, eslint and prettier. |
| `make e2e` | `scripts/check.sh e2e` | Runs the Playwright browser tests. |
| `make fmt` | `gofmt -w cmd internal` | Formats the Go code. |
| `make compose-up`, `make compose-down` | `docker compose` | Starts and stops the local server in `deploy/compose`. |

For a quick check while you work, run `scripts/check.sh quick`. It tests only the changed packages.

The scripts run Go in Docker (`golang:1.26`) and use no network. Docker must run on your computer.

The Go tests in `internal/server` run the browser scripts with Node. Node must be on the `PATH`. CI sets `AJA_REQUIRE_NODE=1`, so a missing `node` fails the run and does not skip the tests. `scripts/check.sh` mounts `/usr/bin/node` into the container.

To run the tests without the script, use this command:

```bash
AJA_REQUIRE_NODE=1 go test -mod=vendor -race ./...
```

## Text for users

`STYLE.md` applies to all text that users read: the in-app docs, the README, the READMEs under `deploy/`, the agent skill and the MCP tool descriptions. Read it before you write.

## Changing the grant format

The grant format `aja/k8s-grant/N` is the contract with aja-operator. Change it in this order, so that the upgrade order of the two does not matter.

1. Change the operator first. It accepts N and N+1.
2. Release the operator. Keep aja on N.
3. Wait at least one aja-operator release. Then change aja to send N+1.
4. After that, the operator may stop accepting N.
5. Update the compatibility table in the README and in `CHANGELOG.md` in both repositories.

An operator that does not accept the format answers `unsupported_grant_version`. aja shows a message that says to upgrade the operator.

## Releases

A release is a tag `vX.Y.Z`. CI builds the image and the Helm chart from the tag. Do not build or push a release by hand.
