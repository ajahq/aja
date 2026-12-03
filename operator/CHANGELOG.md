# Changelog of aja-operator

> This file is the history of aja-operator up to version 0.3.2, when it lived in its own
> repository. From the next release, the operator is versioned and released together with aja, and
> its changes are recorded in the [changelog of aja](../CHANGELOG.md).

All notable changes to aja-operator are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.2] - 2026-12-03

### Added

- The workflow `.github/workflows/release.yml` runs on the public repository for each tag `vX.Y.Z`. It publishes the image `ghcr.io/ajahq/aja-operator` (`linux/amd64` and `linux/arm64`) and the chart `oci://ghcr.io/ajahq/charts/aja-operator`, signs them with build provenance attestations (the image also with an SBOM attestation), and creates the GitHub release. See `CONTRIBUTING.md`.

### Changed

- The chart has `home` and `sources`, so the OCI package links to the repository.
- The Dockerfile cross-compiles on the build host and uses `TARGETARCH`, so a multi-platform build needs no emulation.

## [0.3.1] - 2026-12-03

### Added

- The Apache License 2.0 (`LICENSE`) and a `NOTICE` file.
- The publish pipeline to the public repository `github.com/ajahq/aja-operator` (`docs/publishing.md`) and a public CI workflow.

### Fixed

- The CI compatibility check takes the registry from `AJA_REGISTRY` and no longer names a default registry. It fails when no release of aja has published its quick start files, instead of passing with a notice.

## [0.3.0] - 2026-12-03

The release for the public repository `github.com/ajahq/aja-operator`. The grant format does not change.

### Compatibility

The supported pair is the latest aja-operator with the latest aja.

| aja-operator | aja | Grant format |
|---|---|---|
| 0.2.0 and later | 0.4.4 and later | `aja/k8s-grant/4` |
| 0.1.x | 0.4.3 and earlier | `aja/k8s-grant/3` |

### Added

- A grant whose version is not accepted is rejected with the new reason `unsupported_grant_version`. The new status field `message` names the version received and the versions accepted, for example `grant format "aja/k8s-grant/5" is not accepted; this operator accepts aja/k8s-grant/4`. Every other malformed grant is still `bad_grant`. The CRD gains `status.message`. Helm does not upgrade a CRD in `crds/`, so apply `deploy/crds/accessgrant.yaml` to get the message. Without it the reason is still set and the message is dropped.
- The accepted grant versions are a list (`trust.AcceptedGrantVersions`, one entry today), so that the next format can be added for the transition release.
- CI job `aja-compat` runs the Kubernetes quick start check of aja with this commit of the operator and the latest released aja.
- The operator logs one `approver_loaded` line for each approver it trusts, with the name and
  the fingerprint of the public key (`SHA256:` and the base64 of the SHA-256 hash of the SPKI
  key). It logs them at start and when a reload changes the approvers. The fingerprint is the
  same as on the Passkeys page in aja. It catches mistakes and old exports, not an aja that was
  already compromised at setup: the approvers should also read the log and make a test approval.
- `deploy/README.md` says how to get the `trust:` values from aja.

### Changed

- The module path is `github.com/ajahq/aja-operator`. The chart's default `image.repository` is
  `ghcr.io/ajahq/aja-operator`.

## [0.2.1] - 2026-11-14

### Changed

- Internal clean-up, no change in behaviour. The Kubernetes client has one set of
  `Conn` methods. The controller uses `*kube.Conn` directly. The strict grant parser
  reads each object in one pass. Unused code from aja is gone.

## [0.2.0] - 2026-11-13

Security release from a security review of aja 0.4 and the operator. Breaking: grant format, new required value. Deploy the operator before aja 0.4.4
(requests in between fail closed with `bad_grant`).

### Changed

- **Grant format `aja/k8s-grant/4`** is the only accepted version (v3 is `bad_grant`). It adds `approvals_required`
  (integer 1..16, inside the signed bytes).
- The quorum is `max(trust required_approvals, grant approvals_required)` distinct verified approvers, so aja's
  per-rule two-person quorum is enforced by the operator too and a lower grant value can never weaken the config.
- ServiceAccounts the operator creates set `automountServiceAccountToken: false`.
- The chart no longer creates the long-lived client token Secret by default: new value
  `client.serviceAccount.createTokenSecret` (default `false`). The client ServiceAccount and RBAC are unchanged.
- The identity-namespace ResourceQuota is now named `aja-identities-no-pods` (was `aja-operator-no-pods`); delete the
  old quota after upgrading a chart-created namespace.
- `Dockerfile`: the distroless runtime base is pinned by digest.

### Added

- `trust.api_server` (required, `https://`): `grant.api_server` must equal it, else `bad_grant`. The chart value
  `trust.api_server` is required.
- `identityNamespace.lockdown` (default `true`): renders the `aja-identities-no-pods` ResourceQuota (`pods: "0"`) even
  when the chart does not create the namespace. The PSA `restricted` label on an existing namespace must be set by its
  owner.
- Approver entries are checked at load: non-empty name, well-formed credential id (and, as before, unique credential
  ids and parseable keys); a bad entry refuses start. The chart schema and render check the same. Names need not be
  unique: one person with two passkeys shares a name and counts once toward the quorum.
- CI chart checks for the lockdown quota, token Secret default, digest image and approver names.

### Notes

- A signed grant the operator has not yet seen cannot be recognised by the operator alone; once it has been seen
  and verified its id is recorded before anything is created, and the recorded entry outlives the approval window.

## [0.1.1] - 2026-11-02

### Changed

- Chart defaults are generic: `trust.cluster`, `trust.rp_id`, `trust.origin` and `trust.namespaces` no longer default
  to example values (`prod`, `aja.example.com`, `aja-lab`) and must be set; the render fails with a message naming the
  missing value, and rejects a non-https origin. `trust.namespaces` defaults to empty so a user's map is not merged
  with a default. Added `values.schema.json`.
- `client.enabled` now defaults to true; `client.serviceAccount.namespace` defaults to the release namespace.
- `image.repository` defaults to an image path and `image.tag` defaults to the chart's
  appVersion when empty. Chart version and appVersion are 0.1.1.

### Added

- Render fails unless at least `trust.required_approvals` distinct `trust.approvers` are set (same rule as the
  operator's config check), instead of deploying an operator that crash-loops.
- The Deployment carries a `checksum/config` pod annotation (hash of the trust ConfigMap), so `helm upgrade` with
  changed trust values restarts the operator.
- `client.serviceAccount.create` (default true) creates the aja client ServiceAccount and its `<name>-token` Secret
  for aja's `token_file`.
- `ci/full-values.yaml` example, minimal install and token documentation in `deploy/README.md`.
- CI chart job: `helm lint`, `helm template` with the full example, and a check that a bare render fails.

## [0.1.0] - 2026-10-31

### Added

- AccessGrant CRD and controller: issues a ServiceAccount, Role, RoleBinding and a token sealed to the agent's key only
  for a grant signed by the configured approvers' passkeys, within the configured ceiling, and removes them at expiry.
- Helm chart with CRD, RBAC, identity namespace and NetworkPolicy.

### Security

- Each signed grant is issued at most once; the approval window is capped.
- Lists are paginated and a single bad grant is skipped; /healthz fails when reconciling stalls.
- Grant ids have a fixed shape and the operator deletes only objects it created and owns.
- Ceilings may not include escalation verbs, RBAC, secrets, token, exec, attach or port-forward; the identity and
  operator namespaces may not be ceilings; low-order recipient keys and empty names are refused.
- CRD size limits, no pods in the identity namespace, trimmed RBAC, and a chart that refuses to render a NetworkPolicy
  that would block the API server.
