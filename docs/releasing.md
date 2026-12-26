# Releasing

aja and aja-operator are released together, with one version number. Deploy only tagged releases, never a `main`
commit. Releases are made by [release-please](https://github.com/googleapis/release-please) from the pull request
titles. Nobody sets a version number, edits a changelog or pushes a tag by hand.

1. Every pull request has a [Conventional Commit](https://www.conventionalcommits.org/) title (`feat:`, `fix:`,
   `docs:`, `refactor:`, ... and `!` or a `BREAKING CHANGE:` footer for a breaking change). The check `pr-title` fails
   otherwise. The pull request is squash-merged, so the title is the commit message on `main`.
2. After each merge to `main`, the workflow `release-please` (`.github/workflows/release-please.yml`) opens or updates
   one Release PR. It sets the next version from the commits (before 1.0 a breaking change raises the minor number, a
   feature or fix the patch number), adds the section to `CHANGELOG.md`, and sets `version` and `appVersion` in
   `charts/aja-server/Chart.yaml` and `charts/aja-operator/Chart.yaml`, the `helm install` line of
   `charts/aja-server/README.md` and the default tag in `deploy/compose/`. The settings are in
   `release-please-config.json`; the last released version is in `.release-please-manifest.json`.
   The Release PR is opened with the token of a GitHub App, so CI runs on it.
3. **The maintainer approves the Release PR.** This is the only manual step, and it works in the GitHub mobile app.
   To change the notes, edit `CHANGELOG.md` in the Release PR before the approval.
4. The workflow `release-approved` waits for the required checks and merges the approved commit. release-please then
   makes the tag `vX.Y.Z` and the GitHub release, and the workflow `release` (`.github/workflows/release.yml`) builds
   and publishes the images, the charts and the clients, with provenance. It publishes nothing when the maintainer did
   not approve or merge the Release PR.

If a push changes the Release PR after the approval, the merge stops: approve it again.

To run the workflow `release` again (for example after a failed run), start it by hand (Actions, release, Run
workflow) and enter the tag. The run uses the files of the tag. The GitHub release must exist: the run uploads the
files again and keeps its notes.

The workflow publishes these files to `ghcr.io/ajahq` and to the GitHub release:

- the images `ghcr.io/ajahq/aja-server:X.Y.Z` and `ghcr.io/ajahq/aja-operator:X.Y.Z` for `linux/amd64` and
  `linux/arm64`. There is no `latest` tag. The job summary shows each digest. Pin the image with the digest in
  production, because a tag can move and a digest cannot;
- the charts `oci://ghcr.io/ajahq/charts/aja-server` and `oci://ghcr.io/ajahq/charts/aja-operator`, version `X.Y.Z`;
- the four agent clients, `SHA256SUMS` and the SBOM of each image (SPDX), attached to the GitHub release. The notes of
  the release are the section of `CHANGELOG.md` for the version, written by release-please.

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
