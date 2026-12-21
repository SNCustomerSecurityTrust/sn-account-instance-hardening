import { readFileSync } from "node:fs";

export type Auth =
  | { type: "oauth"; clientId: string; secret: string }
  | { type: "apikey"; key: string };

export interface ConnectionConfig {
  instanceUrl: string;
  auth: Auth;
  // Which env var supplied each input (never the values), for debugging misconfiguration.
  sources: Record<string, string>;
  warnings: string[];
}

type Env = Record<string, string | undefined>;

// Reads a secret from `<NAME>_FILE` (preferred, a mounted secret) or `<NAME>` (fallback, warns).
function readSecret(env: Env, name: string, warnings: string[]): { value?: string; source?: string; error?: string } {
  const file = env[`${name}_FILE`];
  if (file) {
    try {
      return { value: readFileSync(file, "utf-8").trim(), source: `${name}_FILE` };
    } catch (err) {
      return { error: `Could not read ${name}_FILE ('${file}'): ${err instanceof Error ? err.message : String(err)}` };
    }
  }
  if (env[name]) {
    warnings.push(`${name} is visible in process listings and container metadata; prefer ${name}_FILE in production.`);
    return { value: env[name], source: name };
  }
  return {};
}

// shortcut: env-only until proper secrets management lands; secret files are the preferred path.
export function resolveConnectionConfig(env: Env = process.env): { config?: ConnectionConfig; error?: string } {
  const instanceUrl = env.SN_INSTANCE_URL?.trim();
  if (!instanceUrl) return { error: "No instance URL. Set SN_INSTANCE_URL on the server process." };

  const warnings: string[] = [];
  const apiKey = readSecret(env, "SN_API_KEY", warnings);
  if (apiKey.error) return { error: apiKey.error };
  const clientId = env.SN_CLIENT_ID?.trim();
  const oauthSecret = readSecret(env, "SN_CLIENT_SECRET", warnings);
  if (oauthSecret.error) return { error: oauthSecret.error };

  if (apiKey.value && (clientId || oauthSecret.value)) {
    return { error: "Both API key and OAuth settings are present. Configure exactly one auth method: SN_API_KEY[_FILE], or SN_CLIENT_ID plus SN_CLIENT_SECRET[_FILE]." };
  }

  if (apiKey.value) {
    return { config: { instanceUrl, auth: { type: "apikey", key: apiKey.value }, sources: { instanceUrl: "SN_INSTANCE_URL", apiKey: apiKey.source! }, warnings } };
  }

  if (!clientId) return { error: "No credentials. Set SN_API_KEY[_FILE], or SN_CLIENT_ID plus SN_CLIENT_SECRET[_FILE]." };
  if (!oauthSecret.value) return { error: "No client secret. Set SN_CLIENT_SECRET_FILE to a mounted secret file (preferred) or SN_CLIENT_SECRET." };

  return {
    config: {
      instanceUrl,
      auth: { type: "oauth", clientId, secret: oauthSecret.value },
      sources: { instanceUrl: "SN_INSTANCE_URL", clientId: "SN_CLIENT_ID", secret: oauthSecret.source! },
      warnings,
    },
  };
}
