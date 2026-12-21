import { test } from "node:test";
import assert from "node:assert/strict";
import { runAnalysis, type Chain } from "./analysis.js";
import type { AttackMappingsRepo } from "./attackMappings.js";
import type { Row, Rule } from "./rules.js";

const mappings = {
  all: () => [{ key: "level-1/x", mapping: { techniques: [{ id: "T1098.003", name: "" }], tactics: [], rationale: "", best_practice: "" } }],
} as unknown as AttackMappingsRepo;

const rule = (id: string, tech: string, extra: Partial<Rule> = {}): Rule => ({
  id, title: id, table: "t", fields: [], query: () => "", technique: { id: tech, name: tech, tactic: "x" },
  actor: (r) => r.who, summary: () => "s", ...extra,
});
const rules = [rule("a", "T1110"), rule("b", "T1098"), rule("c", "T1134")];
const chains: Record<string, Chain> = { ch: { title: "ch", steps: ["a", "b", "c"], techniques: [] } };
const ev = (who: string, ts: string): Row => ({ who, sys_created_on: ts });
const run = (data: Record<string, Row[]>) =>
  runAnalysis(async function* (r) { yield* data[r.id] ?? []; }, rules, chains, mappings, 24);

test("single event is low, or medium when a scan check shares the technique", async () => {
  const { findings } = await run({ a: [ev("u", "1")], b: [ev("u", "1")] });
  assert.equal(findings.find((f) => f.id === "a")!.severity, "low");
  assert.equal(findings.find((f) => f.id === "b")!.severity, "medium");
});

test("two ordered steps by one actor is high; all steps is critical", async () => {
  const two = await run({ a: [ev("u", "1")], b: [ev("u", "2")] });
  assert.equal(two.findings[0].severity, "high");
  const all = await run({ a: [ev("u", "1")], b: [ev("u", "2")], c: [ev("u", "3")] });
  assert.equal(all.findings[0].severity, "critical");
});

test("steps by different actors or out of order do not chain", async () => {
  assert.equal((await run({ a: [ev("u", "1")], b: [ev("v", "2")] })).findings.every((f) => !f.chain), true);
  assert.equal((await run({ a: [ev("u", "5")], b: [ev("u", "2")] })).findings.every((f) => !f.chain), true);
});

test("minMatches threshold suppresses sparse events and does not chain them", async () => {
  const r = [rule("a", "T1110", { minMatches: 3 }), rule("b", "T1098")];
  const out = await runAnalysis(async function* (x) { yield* x.id === "a" ? [ev("u", "1")] : [ev("u", "2")]; }, r, { ch: { title: "", steps: ["a", "b"], techniques: [] } }, mappings, 24);
  assert.deepEqual(out.findings.map((f) => f.id), ["b"]);
});

test("evidence is capped for display but totalMatches counts everything; unavailable tables don't abort", async () => {
  const many = Array.from({ length: 50 }, (_, i) => ev("u", String(i)));
  const out = await runAnalysis(async function* (r) { if (r.id === "b") throw new Error("t: HTTP 403"); yield* many; }, rules, {}, mappings, 24);
  const a = out.findings.find((f) => f.id === "a")!;
  assert.equal(a.totalMatches, 50);
  assert.equal(a.evidence.length, 20);
  assert.equal(out.unavailable[0].rule, "b");
});
