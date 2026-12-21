import type { AttackMappingsRepo } from "./attackMappings.js";
import type { Row, Rule } from "./rules.js";

export interface Chain {
  title: string;
  steps: string[];
  techniques: string[];
}

export type Severity = "low" | "medium" | "high" | "critical";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  techniques: { id: string; name: string; tactic: string }[];
  totalMatches: number;
  evidence: { table: string; timestamp: string; actor: string; summary: string }[];
  chain: string | null;
  relatedChecks: string[];
}

export interface Analysis {
  windowHours: number;
  findings: Finding[];
  unavailable: { rule: string; reason: string }[];
}

const MAX_EVIDENCE = 20; // display only; scanning is uncapped

const baseId = (t: string) => t.split(".")[0];

export async function runAnalysis(
  fetchRows: (rule: Rule, since: string) => AsyncIterable<Row>,
  rules: Rule[],
  chains: Record<string, Chain>,
  mappings: AttackMappingsRepo,
  windowHours: number,
  now = new Date(),
): Promise<Analysis> {
  const since = new Date(now.getTime() - windowHours * 3600_000).toISOString().slice(0, 19).replace("T", " ");
  const findings: Finding[] = [];
  const unavailable: Analysis["unavailable"] = [];
  // rule id -> actor -> first-seen timestamp
  const seen = new Map<string, Map<string, string>>();

  for (const rule of rules) {
    let total = 0;
    const evidence: Finding["evidence"] = [];
    const actors = new Map<string, string>();
    try {
      for await (const row of fetchRows(rule, since)) {
        total += 1;
        const actor = rule.actor(row);
        const ts = row.sys_created_on ?? "";
        const prev = actors.get(actor);
        if (prev === undefined || ts < prev) actors.set(actor, ts);
        if (evidence.length < MAX_EVIDENCE) evidence.push({ table: rule.table, timestamp: ts, actor, summary: rule.summary(row) });
      }
    } catch (err) {
      unavailable.push({ rule: rule.id, reason: err instanceof Error ? err.message : String(err) });
      continue;
    }
    seen.set(rule.id, actors);
    if (total === 0 || total < (rule.minMatches ?? 1)) continue;

    const relatedChecks = mappings
      .all()
      .filter(({ mapping }) => mapping.techniques.some((t) => baseId(t.id) === baseId(rule.technique.id)))
      .map(({ key }) => key);

    findings.push({
      id: rule.id,
      title: rule.title,
      severity: relatedChecks.length ? "medium" : "low",
      techniques: [rule.technique],
      totalMatches: total,
      evidence,
      chain: null,
      relatedChecks,
    });
  }

  const byRule = new Map(findings.map((f) => [f.id, f]));
  for (const [chainId, chain] of Object.entries(chains)) {
    const actors = new Set<string>();
    for (const step of chain.steps) for (const a of seen.get(step)?.keys() ?? []) actors.add(a);

    for (const actor of actors) {
      // Steps count only if the rule actually fired (passed its threshold), by this actor, in chain order.
      let lastTs = "";
      const matched: string[] = [];
      for (const step of chain.steps) {
        const ts = byRule.has(step) ? seen.get(step)?.get(actor) : undefined;
        if (ts !== undefined && ts >= lastTs) {
          matched.push(step);
          lastTs = ts;
        }
      }
      if (matched.length < 2) continue;

      const stepFindings = matched.map((m) => byRule.get(m)!);
      findings.push({
        id: `chain:${chainId}:${actor}`,
        title: `${chain.title} (${matched.length}/${chain.steps.length} steps by ${actor})`,
        severity: matched.length === chain.steps.length ? "critical" : "high",
        techniques: stepFindings.flatMap((f) => f.techniques),
        totalMatches: stepFindings.reduce((n, f) => n + f.totalMatches, 0),
        evidence: stepFindings.flatMap((f) => f.evidence.filter((e) => e.actor === actor)).slice(0, MAX_EVIDENCE),
        chain: chainId,
        relatedChecks: [...new Set(stepFindings.flatMap((f) => f.relatedChecks))],
      });
    }
  }

  const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]);
  return { windowHours, findings, unavailable };
}
