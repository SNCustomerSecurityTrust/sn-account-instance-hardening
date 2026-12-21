import { test } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { loadEnumeration, enumerationPlan, baseId } from "./artex.js";
import { AttackMappingsRepo } from "./attackMappings.js";

const data = (f: string) => join(import.meta.dirname, "..", "data", f);
const enumeration = loadEnumeration(data("artex-enumeration.json"));
const mappings = new AttackMappingsRepo(data("attack-mappings.json"));

test("every technique the checks map to has an enumeration entry", () => {
  const missing = mappings.listTechniques().map((t) => baseId(t.id)).filter((id) => !enumeration[id]);
  assert.deepEqual([...new Set(missing)], []);
});

test("plan can be narrowed by technique, including sub-techniques", () => {
  const { plan } = enumerationPlan(enumeration, mappings, ["T1098.003"]);
  assert.deepEqual(plan.map((p) => p.technique), ["T1098"]);
  assert.equal(plan[0].coverage, "none");
});

test("no exploit-class tools are ever recommended", () => {
  const banned = /api-security|sqlmap|dalfox|legba|medusa|bypass403|waf_bypass/;
  assert.equal(banned.test(JSON.stringify(enumeration)), false);
});
