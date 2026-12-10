# npm publishing

The `npm/` directory contains a thin launcher package for the official mcprism
release binaries. It runs no install script. On first command invocation it
downloads the matching release archive, verifies the SHA-256 checksum from the
same release, and caches the executable for later use.

The npm package is an optional distribution channel. A normal mcprism release
does not publish or update it, and most users should install the native binary
or use the GitHub Action instead. As of 2026-12-10, npm's latest published
version is [0.43.62](https://www.npmjs.com/package/mcprism/v/0.43.62), while the
current GitHub release is newer. That npm version rejects valid `--fail-on`
values; severity gates require the native binary or GitHub Action at v0.43.70
or later. The repository variable `NPM_PUBLISH` is no longer used.

An npm publish was attempted for a later release, but npm returned HTTP 404.
Do not retry until the package's Trusted Publisher configuration has been
verified against the repository and workflow below. This setup issue does not
affect GitHub releases or the other installation channels.

## Publish a selected release manually

Only publish when there is a concrete reason to update the npm launcher. This
is a separate, manual workflow; it is not part of ordinary release publishing.
After Trusted Publishing is verified:

1. Open **Actions → release → Run workflow** on the default branch.
2. Set `publish_npm` to `true` and enter the existing stable release tag whose
   binary version should back the npm launcher. The tag must not already be
   published to npm.
3. Run the workflow. It verifies the release exists, checks out that tag, sets
   the launcher version to the selected tag, and publishes through OIDC.

Pushing a release tag alone never starts npm publishing. The workflow checks
that the tag has the stable `vMAJOR.MINOR.PATCH` form and that a GitHub Release
exists before publishing. It also refuses a version already present on npm.

The npm package's trusted publisher should point to:

- GitHub user or organization: `HUA503`
- Repository: `mcprism`
- Workflow filename: `release.yml`

No long-lived npm token is stored in GitHub. See the [npm trusted publishing guide](https://docs.npmjs.com/trusted-publishers/) and [mcprism release workflow](../.github/workflows/release.yml).
