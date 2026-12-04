# WinGet package manifests

The current multi-file manifest for `HUA503.mcprism` lives in
[`packaging/winget/`](../packaging/winget/). The release workflow refreshes its
installer URLs and SHA-256 hashes for each stable release and verifies the
archives against the release's `checksums.txt`.

The first-submission [PR #494059](https://github.com/microsoft/winget-pkgs/pull/494059)
was merged on Dec 3, 2026. It added version `0.43.69` under
`manifests/h/HUA503/mcprism/0.43.69/`, with English and Simplified Chinese
metadata and portable x64/ARM64 ZIP installers. Its title refers to an older
version; the merged files identify the submitted version. The current GitHub
release is newer. At the time of checking, `winget search --id HUA503.mcprism
--exact` found version `0.43.69` in the community source (checked Dec 4, 2026);
installation has not been verified. Each WinGet PR must contain only one package
version.

Version 0.43.69 rejects valid `--fail-on` severity values. Users who need
severity gates should install the native v0.43.70 or later release while the
WinGet package update is pending. Interactive-mode gates were fixed in
v0.43.71.

The four manifests for the current release, v0.43.74, are prepared in the
[update branch](https://github.com/HUA503/winget-pkgs/tree/codex/mcprism-0.43.74).
The update fixes the old WinGet package's severity-gate behavior and includes
English and Simplified Chinese metadata. No matching upstream PR existed when
checked Dec 4, 2026. Creating it through the GitHub integration returned HTTP
403; the [compare page](https://github.com/microsoft/winget-pkgs/compare/master...HUA503:codex/mcprism-0.43.74?expand=1)
opens the prepared branch against `microsoft/winget-pkgs:master`.

The Microsoft CLA check requires the package author's individual agreement.
See the [WinGet community repository contribution
guide](https://github.com/microsoft/winget-pkgs/blob/master/CONTRIBUTING.md)
for submission requirements.

Validate manifests locally before submission:

```powershell
winget validate --manifest .\packaging\winget
```

The installers are portable ZIP archives; WinGet exposes the `mcprism`
command alias and does not run an installer script.
