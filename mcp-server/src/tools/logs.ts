import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFileSync } from "node:fs";
import { z } from "zod";
import type { AttackMappingsRepo } from "../attackMappings.js";
import { runAnalysis, type Chain } from "../analysis.js";
import { RULES } from "../rules.js";
import { getConnectionStatus, pageTable } from "../snClient.js";
import { enumerationPlan, loadEnumeration } from "../artex.js";

export function registerLogTools(server: McpServer, mappings: AttackMappingsRepo, chainsPath: string, enumerationPath: string): void {
  const enumeration = loadEnumeration(enumerationPath);
  const { _meta, ...chains } = JSON.parse(readFileSync(chainsPath, "utf-8")) as Record<string, Chain>;

  server.registerTool(
    "list_attack_chains",
    {
      title: "List known attack chains used for log severity",
      description: "List the ordered ATT&CK technique chains analyze_logs uses to raise severity, and the log rules available.",
      inputSchema: {},
    },
    async () => ({
      content: [
        {
          type: "text",
          text: JSON.stringify(
            { chains, rules: RULES.map((r) => ({ id: r.id, title: r.title, table: r.table, technique: r.technique })) },
            null,
            2,
          ),
        },
      ],
    }),
  );

  server.registerTool(
    "analyze_logs",
    {
      title: "Analyze instance logs against MITRE ATT&CK",
      description:
        "Read the connected instance's logs and audit tables (read-only, no row cap) and flag anomalies mapped to MITRE ATT&CK techniques. " +
        "Severity: low = single event; medium = single event on a technique that a scan check also covers (a likely misconfiguration); high = 2+ ordered steps of a known attack chain by the same actor in the window; critical = a full chain. " +
        "Requires connect_instance first. Tables the integration user cannot read are reported under 'unavailable' instead of failing the run.",
      inputSchema: {
        windowHours: z.number().int().min(1).max(720).optional().describe("Look-back window in hours (default 24)"),
        chainIds: z.array(z.string()).optional().describe("Only evaluate these chain ids; default all"),
      },
    },
    async ({ windowHours, chainIds }) => {
      if (!getConnectionStatus().connected) {
        return { isError: true, content: [{ type: "text", text: "Not connected. Call connect_instance first." }] };
      }
      const selected = chainIds ? Object.fromEntries(Object.entries(chains).filter(([id]) => chainIds.includes(id))) : chains;
      try {
        const result = await runAnalysis(
          (rule, since) => pageTable(rule.table, rule.query(since), rule.fields),
          RULES,
          selected,
          mappings,
          windowHours ?? 24,
        );
        return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
      } catch (err) {
        return { isError: true, content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }] };
      }
    },
  );

  server.registerTool(
    "artex_enumeration_plan",
    {
      title: "Map exposures to ARTEX enumeration tools",
      description:
        "Enumeration-risk view for the ARTEX pentest harness: for each ATT&CK technique the scan checks cover, which recon/enumeration-only ARTEX tools could enumerate the exposure (coverage: direct, partial, or none). " +
        "Recon only: it never lists exploit tools or attack steps. Pass 'techniques' (e.g. from analyze_logs findings) to narrow it. Independent of analyze_logs and needs no connection.",
      inputSchema: {
        techniques: z.array(z.string()).optional().describe("ATT&CK technique ids to include, e.g. ['T1078','T1098']; default all"),
      },
    },
    async ({ techniques }) => ({
      content: [{ type: "text", text: JSON.stringify(enumerationPlan(enumeration, mappings, techniques), null, 2) }],
    }),
  );
}
