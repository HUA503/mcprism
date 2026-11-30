# mcprism on npm

Run the mcprism CLI without installing it globally:

```sh
npx --yes mcprism@latest scan
npx --yes mcprism@latest scan ./mcp-configs --profile ci
```

Node.js 18.19 or newer is required. On first use, the launcher downloads the
matching native binary for Linux, macOS or Windows from the official GitHub
release and verifies its SHA-256 checksum before running it. Later invocations
reuse that binary from the user's cache. The launcher has no npm dependencies
and does not run an install script.

The download is the only network request made by the launcher. After it has
cached the binary, local config and source scans run offline. mcprism does not
send local configs, source files or reports to npm or GitHub. Registry commands
make their own documented requests to the official MCP Registry.

The standalone Go binary and package-manager options are documented in the
[main README](https://github.com/HUA503/mcprism#install). For source, issues and
security reporting, see [GitHub](https://github.com/HUA503/mcprism).
