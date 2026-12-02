# mcprism on npm

mcprism is an offline-first security scanner for MCP servers used by AI agents.
Review MCP client configs and supported server source code before connecting an
agent; scan tool metadata and enforce policies in CI.

Try it without a global install:

```sh
npx --yes mcprism@latest demo
npx --yes mcprism@latest scan
npx --yes mcprism@latest scan ./mcp-configs --profile ci
```

`demo` is a safe first run: it is offline, does not read your client configs,
and never starts an MCP server. Use `scan` to audit servers already configured
in your clients.

Or install the launcher once and use the `mcprism` command:

```sh
npm install --global mcprism
mcprism scan
```

Node.js 18.19 or newer is required. The launcher supports Linux, macOS and
Windows on x64 and ARM64; Linux ARMv7 is also supported. On first use, it
downloads the matching native binary from the official GitHub release by
default and checks its SHA-256 against that release's `checksums.txt` before
running it.
Temporary network failures are retried up to three times.
Later invocations reuse the binary from the user's cache (`~/.cache/mcprism/npm`
on Linux, `~/Library/Caches/mcprism/npm` on macOS, or `%LOCALAPPDATA%\mcprism\npm`
on Windows). Set
`MC_PRISM_CACHE` to choose another cache directory. The launcher has no npm
dependencies and does not run an install script. It uses the system `tar`
command to unpack the verified archive. For restricted networks, set
`MC_PRISM_RELEASE_BASE` to a trusted HTTPS directory containing the matching
release archive and `checksums.txt`; both files are downloaded from that base.

The download is the only network request made by the launcher. After it has
cached the binary, local config and source scans run offline. mcprism does not
send local configs, source files or reports to npm or GitHub. Registry commands
make their own documented requests to the official MCP Registry.

The standalone Go binary and package-manager options are documented in the
[main README](https://github.com/HUA503/mcprism#install). For source, issues and
security reporting, see [GitHub](https://github.com/HUA503/mcprism).

For usage questions, workflows, or feature ideas, visit
[GitHub Discussions](https://github.com/HUA503/mcprism/discussions) or start with
the [getting-started thread](https://github.com/HUA503/mcprism/discussions/263).
Report reproducible bugs through the
[issue forms](https://github.com/HUA503/mcprism/issues/new/choose);
report security vulnerabilities privately using the
[security instructions](https://github.com/HUA503/mcprism/blob/main/SECURITY.md).
