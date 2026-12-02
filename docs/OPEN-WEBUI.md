# Open WebUI MCP review

Open WebUI stores MCP connections in its administrator Integrations settings,
not in a local `mcpServers` file. mcprism cannot discover those connections
automatically. You can still review the server by its Streamable HTTP endpoint.

Open WebUI's [MCP integration guide](https://docs.openwebui.com/features/extensibility/mcp/)
requires an endpoint reachable from the Open WebUI backend and supports
Streamable HTTP. The endpoint may differ from the address reachable in your
browser; for example, a Docker deployment may use `host.docker.internal` or a
container service name.

## Static review

Copy the MCP endpoint from **Settings → Integrations → External Tool Servers**
and inspect it without making a network connection:

```sh
mcprism vet https://mcp.example.com/mcp
```

This checks the endpoint's URL and other risks that can be determined without
connecting. It does not verify that the server is online or list its tools.

## Optional live inspection

To connect and inspect server metadata, explicitly enable probing:

```sh
mcprism vet https://mcp.example.com/mcp --probe
```

Probing connects to the endpoint and lists tools, resources, resource templates,
and prompts. It does not call tools. Use `--read-content` only when you also
want mcprism to request bounded prompt and resource text. Review the target URL
before probing; this sends a request to that server.

If the endpoint requires a bearer token, place the URL and an environment
reference in a temporary config file instead of writing the token into the
file:

```json
{
  "mcpServers": {
    "open-webui-mcp": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${MCP_TOKEN}"
      }
    }
  }
}
```

Set `MCP_TOKEN` in the current shell, then run `mcprism scan open-webui-mcp.json`
for static checks or add `--dynamic` for live inspection. mcprism expands
`${MCP_TOKEN}` only when making the opt-in request. OAuth browser sessions and
credentials stored inside Open WebUI are not imported; configure a token the
server accepts if authenticated probing is needed.

## Scope

This workflow reviews the endpoint independently. It does not read Open WebUI's
database, per-user OAuth grants, or the server configuration stored by the
instance administrator. For security guidance on administering Open WebUI MCP
connections, see the [official documentation](https://docs.openwebui.com/features/extensibility/mcp/).
