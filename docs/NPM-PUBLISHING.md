# npm publishing

The `npm/` directory contains a thin launcher package for the official mcprism
release binaries. It runs no install script. On first command invocation it
downloads the matching release archive, verifies the SHA-256 checksum from the
same release, and caches the executable for later use.

The first public version, [0.43.62](https://www.npmjs.com/package/mcprism/v/0.43.62),
was published on 2026-12-02. The `HUA503/mcprism` GitHub Actions workflow
`release.yml` is configured as a trusted publisher with publish permission, and
the repository variable `NPM_PUBLISH` is enabled. The next stable release will
publish through OIDC without a long-lived npm token. npm requires the first
successful OIDC publish within two days of creating a trusted-publisher
configuration; otherwise that configuration expires unused.

## Recreate the trusted publisher if needed

1. In the package's npm settings, create a GitHub Actions trusted publisher
   with:

   - GitHub user or organization: `HUA503`
   - Repository: `mcprism`
   - Workflow filename: `release.yml`
2. Set the repository Actions variable `NPM_PUBLISH` to `true`.
3. Publish the next stable `v*` release within two days of creating the
   trusted-publisher configuration; npm expires an unused new configuration
   after that window. The workflow sets the npm package
   version to the release tag and publishes with OIDC; no long-lived npm token
   is stored in GitHub.

Trusted publishing also creates npm provenance for the package. See the
[npm trusted publishing guide](https://docs.npmjs.com/trusted-publishers/) and
[mcprism release workflow](../.github/workflows/release.yml).
