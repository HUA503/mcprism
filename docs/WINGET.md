# WinGet package manifests

The current multi-file manifest for `HUA503.mcprism` lives in
[`packaging/winget/`](../packaging/winget/). The release workflow refreshes its
installer URLs and SHA-256 hashes for each stable release and verifies the
archives against the release's `checksums.txt`.

The first-submission [PR #494059](https://github.com/microsoft/winget-pkgs/pull/494059)
added version `0.43.69` on Dec 3, 2026. Follow-up [PR #496768](https://github.com/microsoft/winget-pkgs/pull/496768)
updated it to `0.43.75` on Dec 4. [PR #502479](https://github.com/microsoft/winget-pkgs/pull/502479)
updated it to `0.43.81` on Dec 10, and [PR #503021](https://github.com/microsoft/winget-pkgs/pull/503021)
updated it to `0.43.83` on Dec 11.

The current WinGet catalog contains `0.43.83`. Draft update PR
[#503094](https://github.com/microsoft/winget-pkgs/pull/503094) proposes
`0.43.84`; it is not available through WinGet until the PR is marked ready,
merged, and published. The new manifest includes portable x64 and ARM64 ZIPs
with English and Simplified Chinese metadata. Both installer SHA-256 values
match the checksums published with the GitHub release. The catalog's manifest
directory still contains `0.43.83` as of Dec 11, 2026.

Install or update with:

```powershell
winget install --id HUA503.mcprism --exact
winget upgrade --id HUA503.mcprism --exact
```

After installing or upgrading, open a new terminal before running `mcprism`.
WinGet does not refresh the PATH of an already-open shell during installation.

WinGet updates require community manifest review, so future catalog updates may
lag behind GitHub releases. Users who need a release as soon as it is published
can use the PowerShell installer or download an archive from
[GitHub Releases](https://github.com/HUA503/mcprism/releases).

Each WinGet PR must contain only one package version. The Microsoft CLA check
requires the package author's individual agreement. See the [WinGet community
repository contribution guide](https://github.com/microsoft/winget-pkgs/blob/master/CONTRIBUTING.md)
for submission requirements.

Validate manifests locally before submission:

```powershell
winget validate --manifest .\packaging\winget
```

The installers are portable ZIP archives; WinGet exposes the `mcprism`
command alias and does not run an installer script.
