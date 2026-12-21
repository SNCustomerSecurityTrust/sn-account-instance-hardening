# sn-account-instance-hardening MCP server

MCP server exposing the hardening checks under `../scans` (level-1, level-2,
level-3, level-next, level-knowledge) as tools for browsing, searching, and
validating checks.

## Setup

```bash
npm install
npm run build
```

## Run

```bash
npm start
```

By default it reads checks from `../scans` relative to this directory. Override with:

```bash
SCANS_DIR=/path/to/scans npm start
```

The MITRE ATT&CK mapping data defaults to `data/attack-mappings.json`. Override with:

```bash
ATTACK_MAPPINGS_PATH=/path/to/attack-mappings.json npm start
```

## Tools

- `connect_instance` — authenticate to a client's ServiceNow instance via OAuth 2.0 Client Credentials and verify connectivity, using credentials injected via env (see "Connecting to a client's ServiceNow instance" below).
- `connection_status` — report whether there's an active, non-expired connection, and to which instance, without exposing credentials.
- `analyze_logs` — read the connected instance's logs/audit tables (read-only, no row cap) and flag anomalies mapped to MITRE ATT&CK. Severity: low = single event; medium = single event on a technique that a scan check also covers; high = 2+ ordered steps of a known attack chain by one actor in the window; critical = full chain. Each finding lists `relatedChecks`. Tables the integration user can't read are reported as `unavailable`.
- `list_attack_chains` — the chains (`data/attack-chains.json`) and log rules used by `analyze_logs`.
- `artex_enumeration_plan` — separate from log analysis: maps each ATT&CK technique the scan checks cover to recon/enumeration-only tools in the [ARTEX](https://github.com/BaaRai/ARTEX) harness, with honest `direct`/`partial`/`none` coverage (`data/artex-enumeration.json`). Never lists exploit tools. Optional `techniques` narrows it, e.g. to techniques seen in `analyze_logs`.
- `disconnect_instance` — discard the cached OAuth token.
- `list_levels` — list the scan suites and how many checks each contains.
- `list_checks` — list checks, filterable by level, category, suite, priority range, active status, keyword, ATT&CK tactic, or ATT&CK technique.
- `search_checks` — full-text search across name/description/resolution details.
- `get_check` — fetch a check's full JSON metadata + JS source + ATT&CK mapping by id.
- `get_attack_mapping` — fetch just the MITRE ATT&CK tactic/technique mapping, rationale, and ServiceNow best-practice guidance for a check. Use this to ground a remediation write-up instead of inferring the mapping yourself.
- `list_attack_techniques` — list every distinct ATT&CK technique referenced across all checks, with how many checks map to each.
- `validate_check` — validate check JSON against the repo's schema and lint JS source (syntax errors, missing `engine.finding` calls, leftover debug statements, `eval` usage). Works on inline `json`/`js`, or on an existing check via `id`/`level`.

## ATT&CK + best-practice enrichment

`data/attack-mappings.json` maps each check (`<level>/<id>`) to the MITRE ATT&CK
tactic(s)/technique(s) it most directly relates to, a one-line rationale, and a
ServiceNow-specific best-practice remediation note. These are practitioner-level,
best-effort mappings authored for this repo (see `_meta.methodology` in that file)
and should be reviewed by a security analyst before being presented as
authoritative in a client deliverable.

This enriches the **static check catalog**, not a specific client's live scan
results — it tells you what each check defends against and why it matters, not
which checks actually fired against a given instance. To turn it into a
client-specific remediation plan, cross-reference it with that client's actual
scan findings.

### Generating the standalone report

```bash
npm run report                 # writes reports/attack-remediation-report.html
npm run report -- /path/out.html
```

Renders a self-contained, filterable HTML reference (grouped by priority tier,
with ATT&CK tactic coverage and best-practice guidance per check) from
`scripts/report-template.html` + the current `scans/` + `data/attack-mappings.json`.
`reports/` is gitignored since it's a regenerable build artifact.

## Connecting to a client's ServiceNow instance

`connect_instance` takes **no arguments**. Credentials are injected into the
server process at runtime and never pass through a chat transcript:

| Env var | Purpose |
|---|---|
| `SN_INSTANCE_URL` | Instance to connect to, e.g. `https://client.service-now.com` |
| `SN_API_KEY_FILE` / `SN_API_KEY` | **API key auth:** inbound REST API key, sent as `x-sn-apikey`. |
| `SN_CLIENT_ID` | **OAuth auth:** client id of a scoped, **read-only** integration user |
| `SN_CLIENT_SECRET_FILE` / `SN_CLIENT_SECRET` | **OAuth auth:** client secret |
| `SN_BASIC_USER` + `SN_BASIC_PASSWORD_FILE` / `SN_BASIC_PASSWORD` | **Basic auth, testing only** (always logs a warning) |

Configure exactly one method: an API key, a client id plus secret, or basic
auth (setting more than one is an error). For each secret, the `_FILE` form (a mounted secret, e.g. an
ESO / Vault volume) is preferred and takes precedence; the plain env var is a
fallback that logs a stderr warning (visible in process listings). API keys
need an API key auth profile on the instance's Table API, and the key's user
should hold only read roles; they have no expiry, so rotate them on a schedule.

The server performs an OAuth 2.0
Client Credentials grant against the instance's own `/oauth_token.do` (OAuth
mode), then verifies access with one lightweight API call. The secret is never echoed,
logged, or written to disk, and the connection lives in memory only. The
result's `sources` field names which env var supplied each input (never the
values). All instance access is read-only (GET).

Example MCP client config (Claude Code expands `${VAR}` from your shell):

```json
"env": {
  "SN_INSTANCE_URL": "https://client.service-now.com",
  "SN_CLIENT_ID": "${SN_CLIENT_ID}",
  "SN_CLIENT_SECRET_FILE": "/run/secrets/sn-client-secret"
}
```

## Using this server from an MCP client (Claude Desktop/Code)

Example `mcpServers` entry:

```json
{
  "mcpServers": {
    "sn-account-instance-hardening": {
      "command": "node",
      "args": ["/absolute/path/to/mcp-server/dist/index.js"]
    }
  }
}
```

Or run it from the container image (see below) instead of a local `node` install:

```json
{
  "mcpServers": {
    "sn-account-instance-hardening": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "sn-hardening-mcp"]
    }
  }
}
```

## HTTP transport (for ARTEX and other HTTP/SSE MCP clients)

stdio is the default. Set `MCP_TRANSPORT=http` to serve Streamable HTTP at
`POST http://127.0.0.1:3000/mcp` (`MCP_HTTP_HOST`, `MCP_HTTP_PORT` to change).
The endpoint is **unauthenticated**, so it binds loopback only and rejects
non-loopback `Host` headers; binding elsewhere (e.g. `0.0.0.0` in a container)
requires `MCP_HTTP_ALLOW_REMOTE=1` and an authenticating proxy in front. It runs
stateless; the instance connection is held by the server process, not the
HTTP session.

## Container image

The image is built from the **repo root** (not from `mcp-server/`), since it
needs both `mcp-server/` and the sibling `scans/` directory as build context:

```bash
docker build -t sn-hardening-mcp .
```

Run it as an MCP client would (stdio, so `-i` is required; no port to publish):

```bash
docker run --rm -i sn-hardening-mcp
```

To connect to a client's ServiceNow instance, mount the secret file and pass
the non-secret settings as env vars. For HTTP/SSE clients such as ARTEX, publish
the port on loopback only:

```bash
docker run --rm \
  -v /path/to/secret:/run/secrets/sn-client-secret:ro \
  -e SN_INSTANCE_URL=https://client.service-now.com \
  -e SN_CLIENT_ID=<client-id> \
  -e SN_CLIENT_SECRET_FILE=/run/secrets/sn-client-secret \
  -e MCP_TRANSPORT=http -e MCP_HTTP_HOST=0.0.0.0 -e MCP_HTTP_ALLOW_REMOTE=1 \
  -p 127.0.0.1:3000:3000 \
  sn-hardening-mcp
```

(`MCP_HTTP_ALLOW_REMOTE=1` is needed because the container binds `0.0.0.0`; the
`127.0.0.1:` in `-p` is what keeps it reachable from your machine only. Note the
loopback `Host` check does not apply when bound to `0.0.0.0`, so keep the port
unpublished to other hosts.)

The image runs as a non-root user, builds in a separate stage from devDependencies
(so the shipped image has no TypeScript/build tooling), and bakes in the
`scans/` catalog and `data/attack-mappings.json` at build time — rebuild the
image to pick up changes to either.
