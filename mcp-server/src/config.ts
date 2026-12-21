import { readFileSync } from "node:fs";

export interface ConnectionConfig {
  instanceUrl: string;
  clientId: string;
  secret: string;
  // Which env var supplied each input (never the values), for debugging misconfiguration.
  sources: { instanceUrl: string; clientId: string; secret: string };
  warnings: string[];
}

type Env = Record<string, string | undefined>;

// shortcut: env-only until proper secrets management lands; the secret file is the preferred path.
export function resolveConnectionConfig(env: Env = process.env): { config?: ConnectionConfig; error?: string } {
  const instanceUrl = env.SN_INSTANCE_URL?.trim();
  if (!instanceUrl) return { error: "No instance URL. Set SN_INSTANCE_URL on the server process." };

  const clientId = env.SN_CLIENT_ID?.trim();
  if (!clientId) return { error: "No client id. Set SN_CLIENT_ID on the server process." };

  const warnings: string[] = [];
  let secret: string | undefined;
  let secretSource = "";

  const secretFile = env.SN_CLIENT_SECRET_FILE;
  if (secretFile) {
    try {
      secret = readFileSync(secretFile, "utf-8").trim();
      secretSource = "SN_CLIENT_SECRET_FILE";
    } catch (err) {
      return { error: `Could not read SN_CLIENT_SECRET_FILE ('${secretFile}'): ${err instanceof Error ? err.message : String(err)}` };
    }
  } else if (env.SN_CLIENT_SECRET) {
    secret = env.SN_CLIENT_SECRET;
    secretSource = "SN_CLIENT_SECRET";
    warnings.push("SN_CLIENT_SECRET is visible in process listings and container metadata; prefer SN_CLIENT_SECRET_FILE in production.");
  }

  if (!secret) {
    return { error: "No client secret. Set SN_CLIENT_SECRET_FILE to a mounted secret file (preferred) or SN_CLIENT_SECRET." };
  }

  return {
    config: {
      instanceUrl,
      clientId,
      secret,
      sources: { instanceUrl: "SN_INSTANCE_URL", clientId: "SN_CLIENT_ID", secret: secretSource },
      warnings,
    },
  };
}
