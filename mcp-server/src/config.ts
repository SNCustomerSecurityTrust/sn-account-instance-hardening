import { readFileSync } from "node:fs";

export type Auth =
  | { type: "oauth"; clientId: string; secret: string }
  | { type: "apikey"; key: string }
  | { type: "basic"; user: string; password: string };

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

  const basicUser = env.SN_BASIC_USER?.trim();
  const basicPassword = readSecret(env, "SN_BASIC_PASSWORD", warnings);
  if (basicPassword.error) return { error: basicPassword.error };

  const methods = [apiKey.value, clientId || oauthSecret.value, basicUser || basicPassword.value].filter(Boolean).length;
  if (methods > 1) {
    return { error: "More than one auth method is configured. Configure exactly one: SN_API_KEY[_FILE]; SN_CLIENT_ID plus SN_CLIENT_SECRET[_FILE]; or SN_BASIC_USER plus SN_BASIC_PASSWORD[_FILE]." };
  }

  if (basicUser || basicPassword.value) {
    if (!basicUser || !basicPassword.value) return { error: "Basic auth needs both SN_BASIC_USER and SN_BASIC_PASSWORD[_FILE]." };
    warnings.push("Basic auth is for testing only: it sends a reusable password with every request. Use an API key or OAuth otherwise.");
    return {
      config: {
        instanceUrl,
        auth: { type: "basic", user: basicUser, password: basicPassword.value },
        sources: { instanceUrl: "SN_INSTANCE_URL", user: "SN_BASIC_USER", password: basicPassword.source! },
        warnings,
      },
    };
  }

  if (apiKey.value) {
    return { config: { instanceUrl, auth: { type: "apikey", key: apiKey.value }, sources: { instanceUrl: "SN_INSTANCE_URL", apiKey: apiKey.source! }, warnings } };
  }

  if (!clientId) return { error: "No credentials. Set SN_API_KEY[_FILE], SN_CLIENT_ID plus SN_CLIENT_SECRET[_FILE], or (testing only) SN_BASIC_USER plus SN_BASIC_PASSWORD[_FILE]." };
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
