# npm publishing

The `npm/` directory contains a thin launcher package for the official mcprism
release binaries. It runs no install script. On first command invocation it
downloads the matching release archive, verifies the SHA-256 checksum from the
same release, and caches the executable for later use.

The first public version, [0.43.62](https://www.npmjs.com/package/mcprism/v/0.43.62),
was published on 2026-12-02. npm is an optional distribution channel; ordinary
mcprism releases do not publish or update the npm package. Published npm
version 0.43.62 rejects valid `--fail-on` values; severity gates require the
native binary or GitHub Action at v0.43.70 or later until a fixed npm version
is published. The repository variable `NPM_PUBLISH` is no longer used.

## Publish a selected release manually

Use GitHub Actions only when an npm release is specifically wanted:

1. Open **Actions → release → Run workflow** on the default branch.
2. Set `publish_npm` to `true` and enter an existing stable release tag that
   has not already been published to npm, such as `v0.43.63`.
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
