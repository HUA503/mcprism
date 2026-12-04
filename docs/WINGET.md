# WinGet package manifests

The current multi-file manifest for `HUA503.mcprism` lives in
[`packaging/winget/`](../packaging/winget/). The release workflow refreshes its
installer URLs and SHA-256 hashes for each stable release and verifies the
archives against the release's `checksums.txt`.

The first-submission [PR #494059](https://github.com/microsoft/winget-pkgs/pull/494059)
was merged on Dec 3, 2026. It added version `0.43.69` under
`manifests/h/HUA503/mcprism/0.43.69/`, with English and Simplified Chinese
metadata and portable x64/ARM64 ZIP installers. The follow-up
[PR #496768](https://github.com/microsoft/winget-pkgs/pull/496768) added
`0.43.75` and merged on Dec 4. The upstream manifest directory currently lists
`0.43.75` as its latest version. Each WinGet PR must contain only one package
version.

Version 0.43.69 rejects valid `--fail-on` severity values. Users who need
severity gates should install the native v0.43.70 or later release while the
WinGet package update is pending. Interactive-mode gates were fixed in
v0.43.71.

The latest GitHub release is [v0.43.78](https://github.com/HUA503/mcprism/releases/tag/v0.43.78).
The four manifests in this repository are synced to that release and their
checksums are verified by the release workflow. A separate one-version update
branch is prepared in
[HUA503/winget-pkgs](https://github.com/HUA503/winget-pkgs/tree/codex/mcprism-0.43.78).
Its PR is not open because the connected GitHub integration cannot create PRs
in Microsoft's repository. The
[branch comparison](https://github.com/microsoft/winget-pkgs/compare/master...HUA503:codex/mcprism-0.43.78)
is ready for opening it. The v0.43.78 manifests passed
`winget validate --manifest .\packaging\winget` with WinGet on Windows on
2026-12-04. PR creation through the connected GitHub integration returned
HTTP 403 (`Resource not accessible by integration`), so a maintainer still
needs to open the PR from the comparison page.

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
