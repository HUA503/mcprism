# WinGet package manifests

The current multi-file manifest for `HUA503.mcprism` lives in
[`packaging/winget/`](../packaging/winget/). The release workflow refreshes its
installer URLs and SHA-256 hashes for each stable release and verifies the
archives against the release's `checksums.txt`.

The first-submission PR is [#494059](https://github.com/microsoft/winget-pkgs/pull/494059).
As of Dec 3, 2026, its branch contains version `0.43.69` under
`manifests/h/HUA503/mcprism/0.43.69/`, with English and Simplified Chinese
metadata and portable x64/ARM64 ZIP installers. The PR title still refers to
`0.43.67`; use the changed file paths in the PR to identify the submitted
version. Each WinGet PR must contain only one package version.

Microsoft's manifest, policy, URL, catalog and installer-scan checks passed
for the refreshed branch. Its automated installation validation is still
waiting for both architectures, and metadata/final validation are queued. The
submission is not available through `winget install` until validation,
moderator approval and acceptance are complete. Local installation has not
been tested.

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
