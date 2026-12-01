# JetBrains Marketplace publishing

The release workflow can publish the IntelliJ plugin to JetBrains Marketplace
after the initial Marketplace entry has been created. Until then, users can
install the ZIP attached to each [GitHub Release](https://github.com/HUA503/mcprism/releases).

## One-time setup

1. Download `mcprism-jetbrains-<version>.zip` from a stable GitHub Release and
   upload it manually to [JetBrains Marketplace](https://plugins.jetbrains.com/).
   The first upload creates the plugin entry and lets its owner set Marketplace
   metadata.
2. Generate a personal access token from the JetBrains account profile's
   **My Tokens** section.
3. In the GitHub repository settings, add the token as the Actions secret
   `JETBRAINS_MARKETPLACE_TOKEN`.
4. Add the Actions repository variable `JETBRAINS_MARKETPLACE_PUBLISH` with
   value `true`.

After setup, each stable `vX.Y.Z` release uploads the matching plugin version
with Gradle's `publishPlugin` task. Prerelease tags are skipped. The job is
separate from the GitHub Release build and remains disabled until the repository
variable is enabled. Never commit or paste the Marketplace token into source
control or chat.

See JetBrains' official [plugin publishing guide](https://plugins.jetbrains.com/docs/intellij/publishing-plugin.html)
for initial upload and token details.
