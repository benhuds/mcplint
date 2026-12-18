# mcplint (v0.3.0)

A single-file, zero-dependency Python 3.9+ static linter for Model Context Protocol (MCP) servers.

Analyzes what an MCP server **declares** — `tools/list` schemas, behavioral annotations, and server `instructions` — for context-window cost, agent-loop amplification, schema/security hygiene, and agent ergonomics **without executing any tools**.

## Quick Start

```bash
# Lint a stdio MCP server
python3 mcplint.py stdio -- npx -y @modelcontextprotocol/server-filesystem /tmp

# Lint a Streamable HTTP MCP endpoint (JSON or SSE, with optional headers)
python3 mcplint.py http --header "Authorization: Bearer $TOKEN" --fail-on warn http://localhost:8080/v1/mcp

# Lint one or more saved tools/list manifests
python3 mcplint.py file --fail-on warn path/to/tools.json

# Machine-readable JSON output with summary metrics
python3 mcplint.py file --json path/to/tools.json
```

## Options

- `--json`: Machine-readable JSON report including a `summary` object (`tool_count`, `raw_json_bytes`, `total_tokens`, `instructions_tokens`, `avg_desc_chars`, `max_desc_chars`, `full_annotations_count`, `strict_schema_count`, `within_hygiene_budget`).
- `--price N`: Reference $/MTok input price for per-1,000-turn cost projections (default `3.0`).
- `--config PATH`: Path to suppression config (default `./.mcplintrc` if present).
- `--fail-on LEVEL`: Exit `1` at this severity or worse: `high` (default) or `warn`.
- `--header "Name: Value"` (`http` mode, repeatable): Custom HTTP headers.
- `--timeout SEC` (`http` mode): Request timeout in seconds (default `30`).

## Production MCP Hygiene Budget (v0.3.0)

Grounded in production MCP server engineering (Jacob Kieser's 6-step token diet, PostHog's MCP lessons, and Rippling/PayPal/Razorpay production audits):

- **Tool surface cap:** `<= 25` tools exposed by default (`CTX02`: warn `>20`, high `>25`)
- **Token budget cap:** `<= 6,000` tokens/turn across `tools/list` (`CTX01`: warn `>3,000`, high `>6,000`)
- **Concise descriptions:** `<= 250` characters per tool description (`DSC04`: warn `>250`)
- **Flat, strict schemas:** root `type: "object"`, no root `anyOf`/`oneOf` (`SCH04`), `additionalProperties: false` (`SCH05`)
- **Complete behavioral annotations:** explicit `readOnlyHint`, `destructiveHint`, `openWorldHint` triad (`ANN04`) and strict read/write separation (`ANN05`)
- **Security hygiene:** no secret-like parameters in `inputSchema` (`SEC01`) and no prompt-injection directives in descriptions/instructions (`SEC02`)
- **Scoped instructions:** server `instructions` never reference tools absent from the caller's `tools/list` (`SRV03`)

## Rule Catalog (30 Rules)

| Rule | Severity | Scope | What it catches |
|---|---|---|---|
| `CTX01` | info / warn / high | server | Total `tools/list` context tax (warn `>3,000`, high `>6,000` tokens/turn) |
| `CTX02` | warn / high | server | Tool count (warn `>20`, high `>25` tools) |
| `TAX01` | warn / high | tool | Heavy single tool definition (warn `>400`, high `>800` tokens) |
| `UNB01` | high | tool | Collection-returning tool without limit/pagination parameter |
| `UNB02` | info | tool | Reader tool without field-selection/projection parameter |
| `DSC01` | warn | tool | Missing or trivial description (`<10` chars) |
| `DSC02` | warn | tool | `>50%` of parameters lack descriptions (on tools with `>=3` params) |
| `DSC03` | warn / high | tool | Verbose description (warn `>150`, high `>300` tokens) |
| `DSC04` | warn | tool | Description exceeds 250 characters (client truncation & token bloat) |
| `EXA01` | info | tool | Multi-parameter tool with no usage example in description or schema |
| `NAM01` | warn | server | Mixed naming conventions (`snake_case`, `camelCase`, `kebab-case`) |
| `NAM02` | warn / info | tool | One-time setup/auth tool (`warn`), `API-` REST wrapper (`warn`), or bare single-word name (`info`) |
| `DUP01` | warn | server | Versioned twin / near-duplicate tool names (`_v2`) |
| `DUP02` | warn / info | server | CRUD endpoint-cluster bloat: 4+ tools sharing a noun stem on `>15`-tool servers |
| `ANN01` | warn | server | Zero behavioral annotations across a server with `>=3` tools |
| `ANN02` | high | tool | `readOnlyHint=true` contradicts write/destructive tool name |
| `ANN03` | warn | tool | Destructive-sounding tool missing explicit `destructiveHint` |
| `ANN04` | warn | tool | Missing core annotation triad (`readOnlyHint`, `destructiveHint`, `openWorldHint`) or contradictory hints |
| `ANN05` | warn | tool | Mixed read+write tool (`manage_*`, `upsert_*`, `get_or_create`, or action enum mixing read & write verbs) |
| `SCH01` | warn | tool | Enum bloat (single enum `>15` values or total `>50`) |
| `SCH02` | warn | tool | Deeply nested `inputSchema` (`>5` levels) |
| `SCH03` | warn | tool | Property bloat (`>25` top-level parameters) |
| `SCH04` | high | tool | Root-level `anyOf`/`oneOf` or non-`object` root `inputSchema` |
| `SCH05` | warn | tool | Root `inputSchema` missing `additionalProperties: false` |
| `SEC01` | high | tool | Secret-like parameter names (`api_key`, `password`, `access_token`, `client_secret`, etc.; ignores boolean flags like `verify_jwt`) |
| `SEC02` | high | tool / server | Prompt-injection / instruction-override phrases in descriptions or `instructions` |
| `SRV01` | warn | server | Missing server `instructions` |
| `SRV02` | warn / high | server | Verbose server `instructions` (warn `>500`, high `>1,200` tokens) |
| `SRV03` | warn | server | Server `instructions` referencing tool names not present in `tools/list` |
| `OUT01` | info | tool | Tool omits `outputSchema` |

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
