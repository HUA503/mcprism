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
--exact` did not find the package, so catalog availability and installation
remain unverified. Each WinGet PR must contain only one package version.

Version 0.43.69 rejects valid `--fail-on` severity values. Users who need
severity gates should install the native v0.43.70 or later release while the
WinGet package update is pending. Interactive-mode gates were fixed in
v0.43.71.

The [v0.43.70 update branch](https://github.com/HUA503/winget-pkgs/tree/codex/mcprism-0.43.70)
was prepared with four manifests, but v0.43.71 is now the latest release.
Creating a PR through the GitHub integration returned HTTP 403; no update PR was
created. Check for an existing PR and update the branch to the current release
before submitting it to `microsoft/winget-pkgs:master`.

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
