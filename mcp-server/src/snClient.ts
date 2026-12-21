import type { Auth } from "./config.js";

interface Connection {
  instanceUrl: string;
  headers: Record<string, string>;
  expiresAt: number; // Infinity for API key / basic auth, which have no token lifetime
  buildName?: string;
}

let current: Connection | null = null;

function normalizeInstanceUrl(input: string): string {
  let url = input.trim();
  if (!/^https?:\/\//i.test(url)) url = `https://${url}`;
  return url.replace(/\/+$/, "");
}

export interface ConnectResult {
  ok: boolean;
  instanceUrl?: string;
  expiresAt?: string;
  buildName?: string;
  error?: string;
}

export async function connectInstance(instanceUrlInput: string, auth: Auth): Promise<ConnectResult> {
  const instanceUrl = normalizeInstanceUrl(instanceUrlInput);

  if (auth.type !== "oauth") {
    // API key (x-sn-apikey) or basic auth: no token exchange; the user's own roles bound what it can read.
    const authHeader: Record<string, string> =
      auth.type === "apikey"
        ? { "x-sn-apikey": auth.key }
        : { Authorization: `Basic ${Buffer.from(`${auth.user}:${auth.password}`).toString("base64")}` };
    const conn: Connection = { instanceUrl, headers: { ...authHeader, Accept: "application/json" }, expiresAt: Infinity };
    current = conn;
    const verify = await verifyConnection();
    if (!verify.ok) {
      current = null;
      return verify;
    }
    conn.buildName = verify.buildName;
    return { ok: true, instanceUrl, buildName: verify.buildName };
  }

  let tokenRes: Response;
  try {
    tokenRes = await fetch(`${instanceUrl}/oauth_token.do`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: auth.clientId,
        client_secret: auth.secret,
      }),
    });
  } catch (err) {
    return { ok: false, error: `Could not reach ${instanceUrl}: ${err instanceof Error ? err.message : String(err)}` };
  }

  if (!tokenRes.ok) {
    const body = await tokenRes.text().catch(() => "");
    return {
      ok: false,
      error: `OAuth token request failed (${tokenRes.status} ${tokenRes.statusText}): ${truncate(body)}`,
    };
  }

  let tokenBody: { access_token?: string; token_type?: string; expires_in?: number };
  try {
    tokenBody = await tokenRes.json();
  } catch {
    return { ok: false, error: "OAuth token response was not valid JSON." };
  }

  if (!tokenBody.access_token) {
    return { ok: false, error: "OAuth token response did not include an access_token." };
  }

  const expiresAt = Date.now() + (tokenBody.expires_in ?? 1800) * 1000;
  current = {
    instanceUrl,
    headers: { Authorization: `${tokenBody.token_type ?? "Bearer"} ${tokenBody.access_token}`, Accept: "application/json" },
    expiresAt,
  };

  const verify = await verifyConnection();
  if (!verify.ok) {
    current = null;
    return verify;
  }

  current.buildName = verify.buildName;
  return {
    ok: true,
    instanceUrl,
    expiresAt: new Date(expiresAt).toISOString(),
    buildName: verify.buildName,
  };
}

async function verifyConnection(): Promise<ConnectResult> {
  if (!current) return { ok: false, error: "Not connected." };

  let res: Response;
  try {
    res = await fetch(
      `${current.instanceUrl}/api/now/table/sys_properties?sysparm_query=name=glide.buildname&sysparm_limit=1&sysparm_fields=value`,
      { headers: current.headers },
    );
  } catch (err) {
    return { ok: false, error: `Connected but verification request failed: ${err instanceof Error ? err.message : String(err)}` };
  }

  if (!res.ok) {
    const body = await res.text().catch(() => "");
    return { ok: false, error: `Token was issued but a test API call failed (${res.status} ${res.statusText}): ${truncate(body)}` };
  }

  let json: { result?: { value?: string }[] };
  try {
    json = await res.json();
  } catch {
    return { ok: false, error: "Test API call returned a non-JSON response." };
  }

  return { ok: true, buildName: json.result?.[0]?.value };
}

export class TableUnavailableError extends Error {}

// Read-only: the only instance access beyond the OAuth token request is GET on the Table API.
// No row cap: pages until the table query is exhausted, so volume is bounded by the caller's query.
export async function* pageTable(table: string, query: string, fields: string[], pageSize = 1000): AsyncGenerator<Record<string, string>> {
  if (!current) throw new Error("Not connected. Call connect_instance first.");
  if (Date.now() >= current.expiresAt) throw new Error("OAuth token expired. Call connect_instance again.");

  for (let offset = 0; ; offset += pageSize) {
    const params = new URLSearchParams({
      sysparm_query: query,
      sysparm_fields: fields.join(","),
      sysparm_limit: String(pageSize),
      sysparm_offset: String(offset),
      sysparm_display_value: "false",
    });
    const res = await fetch(`${current.instanceUrl}/api/now/table/${table}?${params}`, {
      headers: current.headers,
    });
    if (res.status === 403 || res.status === 404) throw new TableUnavailableError(`${table}: HTTP ${res.status}`);
    if (!res.ok) throw new Error(`${table}: HTTP ${res.status} ${res.statusText}: ${truncate(await res.text().catch(() => ""))}`);
    const { result } = (await res.json()) as { result?: Record<string, string>[] };
    if (!result?.length) return;
    yield* result;
    if (result.length < pageSize) return;
  }
}

export function getConnectionStatus(): { connected: boolean; instanceUrl?: string; buildName?: string; expiresAt?: string; expired?: boolean } {
  if (!current) return { connected: false };
  return {
    connected: true,
    instanceUrl: current.instanceUrl,
    buildName: current.buildName,
    expiresAt: Number.isFinite(current.expiresAt) ? new Date(current.expiresAt).toISOString() : undefined,
    expired: Date.now() >= current.expiresAt,
  };
}

export function disconnectInstance(): void {
  current = null;
}

function truncate(s: string, max = 300): string {
  return s.length > max ? `${s.slice(0, max)}…` : s;
}
