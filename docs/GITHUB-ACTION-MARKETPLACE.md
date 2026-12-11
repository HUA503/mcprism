# GitHub Actions Marketplace listing

The mcprism repository contains one root-level composite action in `action.yml`.
The action can be published from the repository's Releases page; Marketplace
publishing requires the repository owner to accept GitHub's Developer Agreement
and complete the release flow with two-factor authentication.

## Prepared listing

**Action name:** mcprism MCP Server Security Scanner

**Short description:** Scan MCP server configs, metadata, and supported source
code for security risks. Add policy gates, workflow annotations, summaries, and
SARIF to CI.

**Primary category:** Security

**Secondary category:** Code Scanning Ready.

**Release title:** mcprism v0.43.85

**Release description:**

> Scan MCP server configs, tool metadata, and supported server source code
> before an AI client connects. mcprism is a static-first Go scanner with
> policy gates, GitHub Actions annotations, workflow summaries, and SARIF
> output. Local configuration and source scans run offline. Live inspection is
> opt-in; listing tools does not invoke them. See the README for supported
> checks, coverage limits, inputs, outputs, and examples.

The root `README.md` contains the complete input/output reference and workflow
examples. A minimal workflow step is:

```yaml
- uses: HUA503/mcprism@v0.43.85
  with:
    target: mcp.json
    fail-on: high
```

Keep the existing workflow permission guidance: the action can write job
annotations and a step summary with the default token permissions. Grant
`security-events: write` only to a separate SARIF-upload step when the workflow
uploads results to GitHub Code Scanning.

## Owner publishing steps

The current stable tag already has a release, so edit that release instead of
creating another tag or release. This publishes the existing Action version and
does not start a new binary release.

1. Open the [v0.43.85 release editor](https://github.com/HUA503/mcprism/releases/edit/v0.43.85).
2. If GitHub asks, accept the Marketplace Developer Agreement as the repository
   owner, then return to the release editor.
3. Select **Publish this Action to the GitHub Marketplace**.
4. Choose **Security** as the primary category and **Code Scanning Ready** as
   the secondary category. Use the release title and description above.
5. Save the release update and complete GitHub's two-factor authentication.
6. Once the listing is live, add its Marketplace link to both READMEs and the
   project website.

See GitHub's [official publishing guide](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace)
for current release-page requirements and available categories.
