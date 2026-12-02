# 在 Open WebUI 中审查 MCP Server

Open WebUI 将 MCP 连接保存在管理员的 Integrations 设置中，而不是本地
`mcpServers` 配置文件里，因此 mcprism 无法自动发现这些连接。你仍可以通过
Streamable HTTP 端点单独审查 Server。

根据 [Open WebUI MCP 文档](https://docs.openwebui.com/features/extensibility/mcp/)，
连接地址必须能从 Open WebUI 后端访问，且原生 MCP 集成使用 Streamable HTTP。
后端使用的地址可能与浏览器访问的地址不同；例如 Docker 部署可能需要
`host.docker.internal` 或容器服务名。

## 静态审查

从 **Settings → Integrations → External Tool Servers** 复制 MCP 端点，然后在
不发起网络连接的情况下检查：

```sh
mcprism vet https://mcp.example.com/mcp
```

这会检查 URL 等无需连接即可判断的风险，但不会确认服务在线，也不会读取它的工具列表。

## 可选的实时检查

要连接端点并检查 Server 元数据，需要显式开启探测：

```sh
mcprism vet https://mcp.example.com/mcp --probe
```

探测会连接端点并列出 tools、resources、resource templates 和 prompts，不会调用工具。
只有需要扫描有限的 prompt/resource 正文时才加 `--read-content`。运行前请确认目标 URL；
探测会向该 Server 发出请求。

如果端点需要 Bearer token，可把 URL 和环境变量引用写入临时配置文件，避免把 token
明文写入文件：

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

在当前 shell 中设置 `MCP_TOKEN` 后，运行 `mcprism scan open-webui-mcp.json` 做静态检查；
增加 `--dynamic` 可进行实时检查。mcprism 只会在主动发起探测时展开 `${MCP_TOKEN}`。
mcprism 不会导入浏览器 OAuth 会话或 Open WebUI 保存的凭据；如需带认证探测，请配置
Server 接受的 token。

## 审查范围

此流程会独立审查 MCP 端点，不会读取 Open WebUI 数据库、用户 OAuth 授权或实例管理员保存的
连接配置。Open WebUI MCP 管理说明请参阅[官方文档](https://docs.openwebui.com/features/extensibility/mcp/)。
