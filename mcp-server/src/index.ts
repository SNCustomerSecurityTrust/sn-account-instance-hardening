#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ChecksRepo } from "./checks.js";
import { AttackMappingsRepo } from "./attackMappings.js";
import { registerConnectionTools } from "./tools/connection.js";
import { registerCheckTools } from "./tools/checks.js";
import { registerLogTools } from "./tools/logs.js";
import { serveHttp } from "./http.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

const scansDir = process.env.SCANS_DIR
  ? resolve(process.env.SCANS_DIR)
  : resolve(__dirname, "..", "..", "scans");

const attackMappingsPath = process.env.ATTACK_MAPPINGS_PATH
  ? resolve(process.env.ATTACK_MAPPINGS_PATH)
  : join(__dirname, "..", "data", "attack-mappings.json");

const attackChainsPath = process.env.ATTACK_CHAINS_PATH
  ? resolve(process.env.ATTACK_CHAINS_PATH)
  : join(__dirname, "..", "data", "attack-chains.json");

const artexEnumerationPath = process.env.ARTEX_ENUMERATION_PATH
  ? resolve(process.env.ARTEX_ENUMERATION_PATH)
  : join(__dirname, "..", "data", "artex-enumeration.json");

const attackMappings = new AttackMappingsRepo(attackMappingsPath);
const repo = new ChecksRepo(scansDir, attackMappings);

function buildServer(): McpServer {
  const server = new McpServer({
    name: "sn-account-instance-hardening-mcp",
    version: "1.0.0",
  });
  registerConnectionTools(server);
  registerCheckTools(server, repo, attackMappings);
  registerLogTools(server, attackMappings, attackChainsPath, artexEnumerationPath);
  return server;
}

if (process.env.MCP_TRANSPORT === "http") {
  await serveHttp(buildServer);
} else {
  await buildServer().connect(new StdioServerTransport());
}
