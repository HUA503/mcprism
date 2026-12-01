# WinGet package manifests

The current multi-file manifest for `HUA503.mcprism` lives in
[`packaging/winget/`](../packaging/winget/). The release workflow refreshes the
installer URLs and SHA-256 hashes for each stable release and verifies the
downloaded archives against `checksums.txt`.

The manifest is prepared for submission to the community source at
[`microsoft/winget-pkgs`](https://github.com/microsoft/winget-pkgs). It is not
available through `winget install` until that repository accepts the initial
submission. To submit the initial version, follow the
[WinGet community repository contribution guide](https://github.com/microsoft/winget-pkgs/blob/master/CONTRIBUTING.md)
and place the four manifest files under
`manifests/h/HUA503/mcprism/0.43.61/` in the submission. The WinGet repository
requires each PR to contain a single package version. Once accepted, later
releases can be proposed using the updated manifest files generated here.

Validate the manifest files before submission:

```powershell
winget validate --manifest .\packaging\winget
```

The manifest includes English and Simplified Chinese metadata. The x64 and
ARM64 installers are portable ZIP archives; it exposes the `mcprism` command
alias and does not run an installer script.
