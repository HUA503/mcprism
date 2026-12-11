# WinGet package

The `HUA503.mcprism` package is available from the community WinGet source.
Its catalog can lag behind GitHub Releases because each stable version needs a
separate manifest pull request and moderator review. Check the installed
catalog version with:

```powershell
winget install --id HUA503.mcprism --exact
winget show --id HUA503.mcprism --exact
winget upgrade --id HUA503.mcprism --exact
```

The repository's current multi-file manifests live in
[`packaging/winget/`](../packaging/winget/). The release workflow refreshes
their version, installer URLs, and SHA-256 values from the release's
`checksums.txt`. The archives are portable ZIPs for Windows x64 and ARM64, and
WinGet exposes the `mcprism` command alias.

Publishing to the community source is a separate step. A version becomes
available through WinGet after its manifests are submitted to
[`microsoft/winget-pkgs`](https://github.com/microsoft/winget-pkgs/tree/master/manifests/h/HUA503/mcprism),
validated, approved by a moderator, and merged. Keep each pull request to one
package version and update only the pending version while it awaits review.

Validate the generated manifests locally before submission:

```powershell
winget validate --manifest .\packaging\winget
```

After installing or upgrading, open a new terminal before running `mcprism`.
WinGet does not refresh the PATH of an already-open shell. If the newest
release is needed before its community manifest is published, use the
[PowerShell installer](../README.md#install) or download an archive from
[GitHub Releases](https://github.com/HUA503/mcprism/releases).
