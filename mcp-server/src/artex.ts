import { readFileSync } from "node:fs";
import type { AttackMappingsRepo } from "./attackMappings.js";

export interface EnumerationEntry {
  coverage: "direct" | "partial" | "none";
  tools: { name: string; kind: string; use: string }[];
  note?: string;
}

export const baseId = (t: string): string => t.split(".")[0];

export function loadEnumeration(path: string): Record<string, EnumerationEntry> {
  const { _meta, ...entries } = JSON.parse(readFileSync(path, "utf-8"));
  return entries;
}

// Enumeration-risk view: for each technique the scan checks cover (or the requested subset),
// which ARTEX recon tools could enumerate the exposure. Honest about `none`.
export function enumerationPlan(
  enumeration: Record<string, EnumerationEntry>,
  mappings: AttackMappingsRepo,
  only?: string[],
) {
  const wanted = only && new Set(only.map(baseId));
  const rows = new Map<string, { technique: string; name: string; checks: string[] }>();
  for (const { key, mapping } of mappings.all()) {
    for (const t of mapping.techniques) {
      const id = baseId(t.id);
      if (wanted && !wanted.has(id)) continue;
      const row = rows.get(id) ?? { technique: id, name: t.name.split(":")[0], checks: [] };
      if (!row.checks.includes(key)) row.checks.push(key);
      rows.set(id, row);
    }
  }
  const plan = [...rows.values()]
    .map((r) => ({ ...r, ...(enumeration[r.technique] ?? { coverage: "none", tools: [], note: "No mapping entry." }) }))
    .sort((a, b) => a.technique.localeCompare(b.technique));
  return {
    summary: {
      direct: plan.filter((p) => p.coverage === "direct").length,
      partial: plan.filter((p) => p.coverage === "partial").length,
      none: plan.filter((p) => p.coverage === "none").length,
    },
    plan,
  };
}
