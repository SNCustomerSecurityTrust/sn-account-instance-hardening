import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveConnectionConfig } from "./config.js";

const base = { SN_INSTANCE_URL: "https://x.service-now.com" };
const oauth = { ...base, SN_CLIENT_ID: "id" };
const secretFile = (content: string) => {
  const f = join(mkdtempSync(join(tmpdir(), "sn-")), "s");
  writeFileSync(f, content);
  return f;
};

test("missing url, credentials, client id, and secret each give a specific error", () => {
  assert.match(resolveConnectionConfig({}).error!, /SN_INSTANCE_URL/);
  assert.match(resolveConnectionConfig(base).error!, /No credentials/);
  assert.match(resolveConnectionConfig({ ...base, SN_CLIENT_SECRET: "s" }).error!, /No credentials/);
  assert.match(resolveConnectionConfig(oauth).error!, /client secret/);
});

test("oauth: secret file beats env var and does not warn", () => {
  const { config } = resolveConnectionConfig({ ...oauth, SN_CLIENT_SECRET_FILE: secretFile("from-file\n"), SN_CLIENT_SECRET: "from-env" });
  assert.deepEqual(config!.auth, { type: "oauth", clientId: "id", secret: "from-file" });
  assert.equal(config!.sources.secret, "SN_CLIENT_SECRET_FILE");
  assert.equal(config!.warnings.length, 0);
});

test("oauth: env secret works but warns", () => {
  const { config } = resolveConnectionConfig({ ...oauth, SN_CLIENT_SECRET: "s" });
  assert.equal(config!.warnings.length, 1);
});

test("unreadable secret file is an error, not a silent env fallback", () => {
  const r = resolveConnectionConfig({ ...oauth, SN_CLIENT_SECRET_FILE: "/nonexistent", SN_CLIENT_SECRET: "s" });
  assert.match(r.error!, /SN_CLIENT_SECRET_FILE/);
});

test("api key: file preferred, env warns, no client id needed", () => {
  const f = resolveConnectionConfig({ ...base, SN_API_KEY_FILE: secretFile("k1\n"), SN_API_KEY: "k2" });
  assert.deepEqual(f.config!.auth, { type: "apikey", key: "k1" });
  assert.equal(f.config!.warnings.length, 0);
  const e = resolveConnectionConfig({ ...base, SN_API_KEY: "k2" });
  assert.equal(e.config!.warnings.length, 1);
  assert.equal(e.config!.sources.apiKey, "SN_API_KEY");
});

test("API key together with any OAuth setting is rejected", () => {
  assert.match(resolveConnectionConfig({ ...oauth, SN_API_KEY: "k" }).error!, /exactly one/);
  assert.match(resolveConnectionConfig({ ...base, SN_API_KEY: "k", SN_CLIENT_SECRET: "s" }).error!, /exactly one/);
});

test("basic auth: needs user and password, always warns, and excludes other methods", () => {
  const ok = resolveConnectionConfig({ ...base, SN_BASIC_USER: "u", SN_BASIC_PASSWORD_FILE: secretFile("p\n") });
  assert.deepEqual(ok.config!.auth, { type: "basic", user: "u", password: "p" });
  assert.match(ok.config!.warnings.join(), /testing only/);
  assert.match(resolveConnectionConfig({ ...base, SN_BASIC_USER: "u" }).error!, /both/);
  assert.match(resolveConnectionConfig({ ...base, SN_BASIC_USER: "u", SN_BASIC_PASSWORD: "p", SN_API_KEY: "k" }).error!, /exactly one/);
});
