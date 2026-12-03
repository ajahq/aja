# Publishing to GitHub

aja is developed on a private Gitea. The public GitHub repository `ajahq/aja` gets one commit for each release.
This page is for the maintainer who runs the publish.

## How it works

1. Gitea is the source of truth. Nobody pushes to GitHub by hand.
2. A release tag `vX.Y.Z` starts the workflow `.gitea/workflows/publish.yaml`. It does a dry run and pushes nothing.
3. The dry run is three scripts in `scripts/publish/`:
   - `export.sh` writes the files of the tag to a new directory. It keeps only the top-level paths in
     `scripts/publish/allowlist`. Everything else, for example `.gitea/`, is dropped. A new top-level file stays
     private until you add it to the list.
   - `scan.sh` runs gitleaks on the export and then checks it against a denylist. It fails on any hit.
   - `verify.sh` builds and tests the export alone (`go build`, `go vet`, `go test`). This shows that the allowlist did
     not drop a file the code needs.
   - `packet.sh` prints the review packet in the job log: the file count, the top-level paths, and the changes since
     the previous release tag. Read it before you publish.
4. To publish, start the workflow by hand (Actions, publish, Run workflow) and enter the tag. Only the maintainer does
   this. The job first runs `tag-ci.sh`, which stops the job unless the `ci` run of that tag is green. Then it does the
   same three steps, then `app-token.sh` and `push.sh`.
5. `push.sh` makes one commit "aja vX.Y.Z" on `main` and the annotated tag, and pushes them. The first publish starts
   `main` from nothing. It never forces. It refuses when the tag is already on GitHub.

## Settings

Set these in the Gitea repository, under Settings, Actions.

| Name | Kind | Content |
|---|---|---|
| `PUBLISH_DENYLIST` | variable | Strings that must not appear in the export. Separate them with new lines or commas. |
| `PUBLISH_APP_ID` | variable | The ID of the GitHub App. |
| `PUBLISH_APP_KEY` | secret | The private key of the GitHub App, the whole PEM file. |
| `PUBLISH_AUTHOR_NAME`, `PUBLISH_AUTHOR_EMAIL` | variables | Author of the public commit. The email must be a GitHub noreply address (`ID+name@users.noreply.github.com`); `push.sh` refuses any other. |

If one of them is empty, the publish job stops in its first step and says which one. An empty `PUBLISH_DENYLIST`
also fails the scan, so a job that is set up wrong cannot pass.

### The denylist

- Each entry is a plain string, not a regular expression. `192.168.` means exactly that text.
- The match ignores case. It looks in file contents and in file and directory names.
- An entry cannot contain a comma.
- The list is in a variable and not in a file, because a file in the repository would publish the strings it should stop.
- The log shows the file and line of each hit and only the first 3 characters of the matched text.

### The GitHub App

The workflow does not use a deploy key or a personal token. It uses a GitHub App that is installed on the `ajahq`
organisation, and only on the repositories that it must push to. `app-token.sh` signs a short JWT with the App key and
asks GitHub for an installation token. The token is limited to one repository, lasts one hour, and is never printed to
the log by the scripts.

Create the App with:

- Repository permissions: Contents read and write, Workflows read and write, Metadata read. The Workflows permission is
  needed because the push contains `.github/workflows`.
- No webhook. No other permission. No user permission.
- Installation: on `ajahq`, with "Only select repositories" and only `aja` (later `aja-operator` too).

The script takes the repository name as its argument, so the same script serves the operator repository.

## Run a dry run on your machine

You need git, Docker (for gitleaks and for Go and node, unless they are installed), and a tag in your clone.

```sh
export PUBLISH_DENYLIST='example-internal-name,10.1.2.'
scripts/publish/export.sh v0.5.13 /tmp/x && scripts/publish/scan.sh /tmp/x && scripts/publish/verify.sh /tmp/x
```

The output directory must be empty or new. Each step stops the chain when it fails.

To test `push.sh` without GitHub, make a bare repository and point `PUBLISH_REMOTE` at it:

```sh
git init --bare /tmp/bare.git
PUBLISH_REMOTE=/tmp/bare.git PUBLISH_AUTHOR_NAME=me PUBLISH_AUTHOR_EMAIL=me@example.com \
  scripts/publish/push.sh v0.5.13 /tmp/x
```

## When a scan fails

1. Read the file and line in the log. Fix the source in Gitea, not the export.
2. Make a new patch release. A tag is never moved.
3. For a false positive from gitleaks, add the narrowest entry to `.gitleaks.toml`.
