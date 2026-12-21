import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveConnectionConfig } from "./config.js";

const base = { SN_INSTANCE_URL: "https://x.service-now.com", SN_CLIENT_ID: "id" };

test("missing url, client id, and secret each give a specific error", () => {
  assert.match(resolveConnectionConfig({}).error!, /SN_INSTANCE_URL/);
  assert.match(resolveConnectionConfig({ SN_INSTANCE_URL: "u" }).error!, /SN_CLIENT_ID/);
  assert.match(resolveConnectionConfig(base).error!, /client secret/);
});

test("secret file beats env var and does not warn", () => {
  const f = join(mkdtempSync(join(tmpdir(), "sn-")), "s");
  writeFileSync(f, "from-file\n");
  const { config } = resolveConnectionConfig({ ...base, SN_CLIENT_SECRET_FILE: f, SN_CLIENT_SECRET: "from-env" });
  assert.equal(config!.secret, "from-file");
  assert.equal(config!.sources.secret, "SN_CLIENT_SECRET_FILE");
  assert.equal(config!.warnings.length, 0);
});

test("env secret works but warns", () => {
  const { config } = resolveConnectionConfig({ ...base, SN_CLIENT_SECRET: "s" });
  assert.equal(config!.secret, "s");
  assert.equal(config!.warnings.length, 1);
});

test("unreadable secret file is an error, not a silent env fallback", () => {
  const r = resolveConnectionConfig({ ...base, SN_CLIENT_SECRET_FILE: "/nonexistent", SN_CLIENT_SECRET: "s" });
  assert.match(r.error!, /SN_CLIENT_SECRET_FILE/);
});
