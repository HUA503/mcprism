# mcprism for JetBrains IDEs

The mcprism plugin brings static MCP server source scanning into IntelliJ IDEA
and other IntelliJ Platform IDEs. It displays findings in a tool window and
opens the source file at the reported line when you double-click a finding.
The scan does not start the MCP server.

## Requirements

- IntelliJ Platform 2024.3 or newer.
- The `mcprism` command-line executable installed separately.

## Install

The JetBrains Marketplace listing is not live yet. Marketplace publishing is
prepared for future stable releases after the initial upload and repository
owner setup; see [publishing setup](../../docs/JETBRAINS-PUBLISHING.md).

1. Download `mcprism-jetbrains-<version>.zip` from the [GitHub Releases](https://github.com/HUA503/mcprism/releases) page.
2. In the IDE, open **Settings/Preferences → Plugins → ⚙ → Install Plugin from Disk…**.
3. Select the downloaded ZIP and restart the IDE when prompted.
4. Install the mcprism CLI using the [installation guide](../../README.md#install).

## Scan a project

Open a supported MCP server source project, then choose **Tools → mcprism: Scan
Project** or open the **mcprism** tool window and click **Scan Project**. Select
a finding to read its evidence and advice; double-click it to open the source
location.

If the CLI is not on the IDE's `PATH`, click **CLI Path…** to set its executable
name or full path. You can use **Install CLI** to open the installation guide.

The plugin runs `mcprism vet --format json <project-directory>`. It accepts
finding reports even when the CLI exits with its normal findings-present status
and shows an error if the executable fails or returns invalid output. All scans
are static by default. For supported languages and analysis limits, see the
[SAST documentation](../../README.md#source-code-review-sast).

## Build from source

Requires JDK 17 and Gradle 9.1.0:

```sh
gradle --no-daemon verifyPluginConfiguration buildPlugin
```

The installable ZIP is written to `build/distributions/`.
