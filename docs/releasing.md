# Releasing

A release is a tag `vX.Y.Z` on a merge commit. The maintainer makes the tag after CI passes on `main`. Deploy
only tagged releases, never a `main` commit.

1. Set `version` and `appVersion` in `deploy/helm/aja-server/Chart.yaml` to `X.Y.Z`. Both must be equal.
2. Set `X.Y.Z` in the `helm install` line of `deploy/helm/aja-server/README.md` and in the default tag of
   `deploy/compose/`.
3. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [X.Y.Z] - <date>`. Add a new empty `## [Unreleased]` above it.
4. Merge the change. Check that CI passes on `main`.
5. Tag `vX.Y.Z` on the merge commit and push the tag.

The tag starts two workflows. The Gitea CI (see [CI](ci.md)) tests the tag. The workflow `release` in
`.github/workflows/release.yml` runs on GitHub after the [publish](publishing.md) pushes the tag to `ajahq/aja`.
To run it again, start it by hand (Actions, release, Run workflow) and enter the tag.

The workflow publishes these files to `ghcr.io/ajahq` and to a GitHub release:

- the image `ghcr.io/ajahq/aja-server:X.Y.Z` for `linux/amd64` and `linux/arm64`. There is no `latest` tag. The job
  summary shows the digest. Pin the image with the digest in production, because a tag can move and a digest cannot;
- the chart `oci://ghcr.io/ajahq/charts/aja-server` version `X.Y.Z`;
- the four agent clients, `SHA256SUMS` and the SBOM of the image (SPDX), attached to the GitHub release. The notes of
  the release are the section of `CHANGELOG.md` for the version.

The workflow signs the image, the chart and the clients with a build provenance attestation, and the image also
with an SBOM attestation. To verify the image, use the digest from the job summary:

```sh
gh attestation verify oci://ghcr.io/ajahq/aja-server@sha256:<digest> --owner ajahq
```

A new package on `ghcr.io` is private after the first push. After the first release, the maintainer opens the
package settings of `aja-server` and `charts/aja-server` and sets the visibility to Public. The organisation
`ajahq` may have to allow public packages first, in its package settings. The workflow sets the source of the image
to this repository, so the package shows the repository and its Actions may write to it.

Three checks guard the version. `deploy/helm/version_test.go` fails when `version` and `appVersion` differ, or when
the changelog has no heading for the version. The `chart-publish` job of the Gitea CI and the `release` workflow
fail when the tag (without `v`) differs from `version` or `appVersion`. The workflow also fails when the changelog
has no heading for the version.
