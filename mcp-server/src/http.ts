import { createServer } from "node:http";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const LOOPBACK = new Set(["127.0.0.1", "::1", "localhost"]);

// shortcut: no authentication on this endpoint; loopback-only unless MCP_HTTP_ALLOW_REMOTE=1,
// in which case put it behind an authenticating proxy. Upgrade when secrets management lands.
export async function serveHttp(buildServer: () => McpServer): Promise<void> {
  const host = process.env.MCP_HTTP_HOST ?? "127.0.0.1";
  const port = Number(process.env.MCP_HTTP_PORT ?? 3000);
  if (!LOOPBACK.has(host) && process.env.MCP_HTTP_ALLOW_REMOTE !== "1") {
    throw new Error(`Refusing to bind ${host}: the HTTP endpoint is unauthenticated. Use a loopback host, or set MCP_HTTP_ALLOW_REMOTE=1 behind an authenticating proxy.`);
  }

  const http = createServer(async (req, res) => {
    // Blocks DNS-rebinding from a browser when bound to loopback.
    const reqHost = (req.headers.host ?? "").replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
    if (LOOPBACK.has(host) && !LOOPBACK.has(reqHost)) {
      res.writeHead(403).end("Forbidden host");
      return;
    }
    if (req.url?.split("?")[0] !== "/mcp") {
      res.writeHead(404).end();
      return;
    }
    if (req.method !== "POST") {
      res.writeHead(405, { Allow: "POST" }).end();
      return;
    }
    // Stateless: a fresh server per request; connection state lives in snClient, not the session.
    const server = buildServer();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on("close", () => {
      void transport.close();
      void server.close();
    });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res);
    } catch (err) {
      console.error("MCP request failed:", err instanceof Error ? err.message : err);
      if (!res.headersSent) res.writeHead(500).end();
    }
  });

  await new Promise<void>((ok) => http.listen(port, host, ok));
  console.error(`MCP HTTP endpoint listening on http://${host}:${port}/mcp`);
}
