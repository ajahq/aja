# Releasing

aja and aja-operator are released together, with one version number. A release is a tag `vX.Y.Z` on a merge commit
of `main`. Deploy only tagged releases, never a `main` commit.

Until the first release from this layout, the two charts keep their old versions (aja-server 0.6.2, aja-operator 0.3.2).
The next release sets both to the new version.

1. Set `version` and `appVersion` to `X.Y.Z` in `charts/aja-server/Chart.yaml` and in `charts/aja-operator/Chart.yaml`.
   In each file the two must be equal, and both charts must have the version of the tag.
2. Set `X.Y.Z` in the `helm install` line of `charts/aja-server/README.md` and in the default tag of
   `deploy/compose/`.
3. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [X.Y.Z] - <date>`. Add a new empty `## [Unreleased]` above it.
   The operator has no changelog of its own any more: its changes go in this file. (`operator/CHANGELOG.md` keeps the
   history up to 0.3.2.)
4. Merge the change. Check that CI passes on `main`.
5. Tag `vX.Y.Z` on the merge commit and push the tag.

The tag starts the workflow `release` (`.github/workflows/release.yml`). To run it again, start it by hand (Actions,
release, Run workflow) and enter the tag. The run uses the files of the tag.

The workflow publishes these files to `ghcr.io/ajahq` and to a GitHub release:

- the images `ghcr.io/ajahq/aja-server:X.Y.Z` and `ghcr.io/ajahq/aja-operator:X.Y.Z` for `linux/amd64` and
  `linux/arm64`. There is no `latest` tag. The job summary shows each digest. Pin the image with the digest in
  production, because a tag can move and a digest cannot;
- the charts `oci://ghcr.io/ajahq/charts/aja-server` and `oci://ghcr.io/ajahq/charts/aja-operator`, version `X.Y.Z`;
- the four agent clients, `SHA256SUMS` and the SBOM of each image (SPDX), attached to the GitHub release. The notes of
  the release are the section of `CHANGELOG.md` for the version.

The workflow signs the images, the charts and the clients with a build provenance attestation, and the images also
with an SBOM attestation. To verify an image, use the digest from the job summary:

```sh
gh attestation verify oci://ghcr.io/ajahq/aja-server@sha256:<digest> --owner ajahq
gh attestation verify oci://ghcr.io/ajahq/aja-operator@sha256:<digest> --owner ajahq
```

A new package on `ghcr.io` is private after the first push. After the first release of a package, the maintainer opens
the package settings of `aja-server`, `aja-operator`, `charts/aja-server` and `charts/aja-operator` and sets the
visibility to Public. The organisation `ajahq` may have to allow public packages first, in its package settings. The
workflow sets the source of each image to this repository, so the package shows the repository and its Actions may
write to it.

Three checks guard the version. `charts/version_test.go` fails when `version` and `appVersion` of the server chart
differ, or when the changelog has no heading for the version. The `release` workflow fails when the tag (without `v`)
differs from `version` or `appVersion` of either chart. It also fails when the changelog has no heading for the
version.
