# npm publishing

The `npm/` directory contains a thin launcher package for the official mcprism
release binaries. It runs no install script. On first command invocation it
downloads the matching release archive, verifies the SHA-256 checksum from the
same release, and caches the executable for later use.

The release workflow publishes this package only when the repository Actions
variable `NPM_PUBLISH` is set to `true`. Until then, npm publication is skipped
so routine GitHub releases do not fail before npm account setup is complete.

## One-time setup

1. Create and verify the npm account that will own the package. On the machine
   used for the first publish, authenticate through npm's browser flow and
   verify the active account:

   ```sh
   npm login --auth-type=web
   npm whoami
   ```

   Complete sign-in in the browser opened by npm. Keep the resulting local
   `.npmrc` private and out of version control; never paste passwords, one-time
   codes, or tokens into chat or commit them. Before publishing, confirm that
   the unscoped package name `mcprism` is available to this account; the
   unauthenticated registry lookup currently returns 404, which alone does not
   prove that a name is available.
   A new package must exist before its package settings can configure a trusted
   publisher. The current bootstrap version is `0.43.62`, matching the
   existing GitHub release:

   ```sh
   cd npm
   npm version 0.43.62 --no-git-tag-version --allow-same-version
   npm pack --dry-run
   npm publish --access public
   ```

   Review the `npm pack --dry-run` file list before publishing. npm may require
   account 2FA for this first publish. This is the only interactive package
   release; do not add a long-lived npm token to GitHub.
2. In the new package's npm settings, create a GitHub Actions trusted publisher
   with:
   - GitHub user or organization: `HUA503`
   - Repository: `mcprism`
   - Workflow filename: `release.yml`
3. Complete the first successful release publish within two days of creating
   the trusted publisher; npm expires a new trust configuration if it is not
   used in that window.
4. Set the repository Actions variable `NPM_PUBLISH` to `true`.
5. Publish the next stable `v*` release within two days of the trusted-publisher
   setup. The workflow sets the npm package
   version to the release tag and publishes with OIDC; no long-lived npm token
   is stored in GitHub.

Trusted publishing also creates npm provenance for the package. See the
[npm trusted publishing guide](https://docs.npmjs.com/trusted-publishers/) and
[mcprism release workflow](../.github/workflows/release.yml).
