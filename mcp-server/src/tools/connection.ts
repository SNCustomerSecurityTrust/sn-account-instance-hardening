import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { resolveConnectionConfig } from "../config.js";
import { connectInstance, getConnectionStatus, disconnectInstance } from "../snClient.js";

export function registerConnectionTools(server: McpServer): void {
  server.registerTool(
    "connect_instance",
    {
      title: "Connect to a ServiceNow instance",
      description:
        "Authenticate to the ServiceNow instance configured on this server using an OAuth 2.0 Client Credentials grant, and verify connectivity. " +
        "Takes no arguments: the instance URL, client id and client secret are injected at runtime by the server's environment (SN_INSTANCE_URL, SN_CLIENT_ID, and SN_CLIENT_SECRET_FILE (preferred, a mounted secret file) or SN_CLIENT_SECRET), so credentials never pass through a chat transcript. " +
        "The secret is sent only to that instance's own /oauth_token.do endpoint over HTTPS, and is never echoed back, logged, or written to disk. All later calls are read-only GETs.",
      inputSchema: {},
    },
    async () => {
      const { config, error } = resolveConnectionConfig();
      if (!config) return { isError: true, content: [{ type: "text", text: error ?? "Connection not configured." }] };
      for (const w of config.warnings) console.error(`warning: ${w}`);
      const result = await connectInstance(config.instanceUrl, config.clientId, config.secret);
      if (!result.ok) {
        return { isError: true, content: [{ type: "text", text: `Connection failed: ${result.error}` }] };
      }
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              { connected: true, instanceUrl: result.instanceUrl, buildName: result.buildName, tokenExpiresAt: result.expiresAt, sources: config.sources },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  server.registerTool(
    "connection_status",
    {
      title: "Check ServiceNow connection status",
      description: "Report whether connect_instance has an active, non-expired connection, and to which instance — without exposing any credentials.",
      inputSchema: {},
    },
    async () => {
      return { content: [{ type: "text", text: JSON.stringify(getConnectionStatus(), null, 2) }] };
    },
  );

  server.registerTool(
    "disconnect_instance",
    {
      title: "Disconnect from the ServiceNow instance",
      description: "Discard the cached OAuth token for the currently connected instance.",
      inputSchema: {},
    },
    async () => {
      disconnectInstance();
      return { content: [{ type: "text", text: "Disconnected." }] };
    },
  );

}
