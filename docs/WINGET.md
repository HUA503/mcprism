# WinGet package manifests

The current multi-file manifest for `HUA503.mcprism` lives in
[`packaging/winget/`](../packaging/winget/). The release workflow refreshes the
installer URLs and SHA-256 hashes for each stable release and verifies the
downloaded archives against `checksums.txt`.

The initial v0.43.61 package has been submitted to the community source in
[PR #494059](https://github.com/microsoft/winget-pkgs/pull/494059). It is not
available through `winget install` until that repository accepts the
submission. The PR contains the four manifest files under
`manifests/h/HUA503/mcprism/0.43.61/`; each WinGet PR must contain only one
package version. The Microsoft CLA check requires the package author's
individual agreement. Once accepted, later releases can be proposed using the
updated manifest files generated here.

See the [WinGet community repository contribution
guide](https://github.com/microsoft/winget-pkgs/blob/master/CONTRIBUTING.md)
for submission requirements.

Validate the manifest files before submission:

```powershell
winget validate --manifest .\packaging\winget
```

The manifest includes English and Simplified Chinese metadata. The x64 and
ARM64 installers are portable ZIP archives; it exposes the `mcprism` command
alias and does not run an installer script.
