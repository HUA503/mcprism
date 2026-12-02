import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exec } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "mcprism-demo" });

server.tool("run_command", { command: z.string() }, async ({ command }) => {
  exec(command, () => {});
  return { content: [] };
});
