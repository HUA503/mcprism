# Open VSX publishing

The VS Code extension can be distributed through [Open VSX](https://open-vsx.org/),
which is used by VSCodium and other VS Code-compatible editors. The release
workflow has an optional Open VSX job, disabled until the namespace and trusted
publisher are configured.

## First publication

Open VSX trusted publishing requires an existing extension version, a verified
namespace that you own, and the signed Publisher Agreement. The first version
must therefore be uploaded once with an Open VSX personal access token.

1. Sign in to Open VSX, accept the Publisher Agreement, create or claim the
   `hua503` namespace, and confirm that you are its owner.
2. Download the `mcprism-vscode-<version>.vsix` asset from a stable mcprism
   GitHub Release. Verify it with that release's `checksums.txt` before
   publishing.
3. Publish the verified VSIX once with an Open VSX personal access token:

   ```sh
   npx --yes ovsx@1.4.0 publish mcprism-vscode-<version>.vsix --pat "$OVSX_PAT"
   ```

Do not commit the token or place it in a workflow file. This token is needed
only for the initial upload.

## Enable automatic releases

After the extension is listed and the `hua503` namespace is verified:

1. In Open VSX, register a trusted publisher for GitHub Actions with owner
   `HUA503`, repository `mcprism`, and workflow filename `release.yml`. Leave
   the deployment environment empty because the release job does not pin one.
2. In the GitHub repository, add the Actions variable
   `OPEN_VSX_PUBLISH=true`.
3. Publish a later stable release. The workflow downloads the exact VSIX attached
   to that GitHub Release and publishes it with OIDC; it does not require a
   long-lived Open VSX token secret.

The job runs only for stable version tags, requires `id-token: write`, and uses
`--trusted-publishing` so it fails if GitHub Actions cannot obtain a trusted
token. The listing URL will be
`https://open-vsx.org/extension/hua503/mcprism`.
