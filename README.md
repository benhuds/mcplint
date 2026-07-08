# mcplint

**A static linter for MCP servers.**

Whether an agent can actually *use* a [Model Context Protocol](https://modelcontextprotocol.io)
server well is decided before the agent runs — by how its tools are declared.
A `list`/`search` tool with no `limit` floods the context with an unbounded
result (the `SELECT *` of MCP). A tool marked `readOnlyHint: true` that
actually writes invites a host to skip confirmation. A vague or example-free
description gets the wrong tool picked. A server with no `instructions` leaves
the agent guessing when to reach for it at all.

mcplint reads the list of tool definitions a server returns from `tools/list`
**statically** — it runs `initialize` + `tools/list` and **never executes a
tool** — and flags these correctness, safety, and ergonomics defects at design
time, where they're cheap to fix. Every rule is grounded in the
[MCP specification](https://modelcontextprotocol.io/specification/2025-11-25)
or published tool-design guidance (see [Rules](#rules)).

No dependencies. One file. Python 3.9+.

## Getting started

mcplint is a single standard-library Python file. There is nothing to install.

```bash
# 1. Get the file (clone, or just download mcplint.py on its own)
git clone https://github.com/benhuds/mcplint && cd mcplint

# 2. Point it at any MCP server. This launches the server, reads its tool
#    list, prints a report, and exits — no tool is ever executed.
python3 mcplint.py stdio -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

That's the whole workflow. `stdio -- <command>` runs any server that speaks
MCP over stdio (swap in `uv run my_server.py`, `node dist/server.js`, etc.).
Already have a saved `tools/list` response? Lint it offline with
`python3 mcplint.py file tools.json`.

To wire it into CI, add `--fail-on warn` (or leave the default `high`): the
process exits non-zero when findings hit that severity, failing the build.

## Sample output

```
$ python3 mcplint.py stdio -- npx -y @modelcontextprotocol/server-filesystem /tmp
═══ npx -y @modelcontextprotocol/server-filesystem /tmp ═══
  tools: 14   context tax: ~2,539 tokens/turn   ≈ $7.62 per 1,000 agent turns (input @ $3.0/MTok)
  server instructions: MISSING
  heaviest definitions: read_text_file (~257), edit_file (~257), search_files (~233), ...

  findings: 4 high, 3 warn, 17 info
  ✖ [UNB01] list_directory: returns a collection but has no limit/pagination parameter — result size is unbounded and multiplies across agent-loop turns
  ✖ [UNB01] search_files: returns a collection but has no limit/pagination parameter — ...
  ✖ [UNB01] list_allowed_directories: returns a collection but has no limit/pagination parameter — ...
  ▲ [DSC02] search_files: 3/3 parameters lack descriptions (path, pattern, excludePatterns)
  ▲ [SRV01] *: server declares no instructions — agents get no when-to-use guidance
  · [CTX01] *: tool definitions inject ~2539 tokens per turn on clients that load tools eagerly (most do; some defer — see docs)
  · … 14 more info-level findings (use --json for all)
```

**How to read it**

- **Header** — the per-turn cost of the tool list: tokens injected on *every*
  conversation turn (on clients that load tools eagerly — see
  [Limitations](#limitations)), an approximate dollar figure, whether the
  server ships `instructions`, and the heaviest tool definitions to trim first.
- **Findings** are ordered by severity, each tagged with a stable rule ID
  (`UNB01`, `DSC02`, …) you can look up in [Rules](#rules) or suppress:
  - `✖ high` — fix before shipping (unbounded results, oversized definitions,
    a `readOnlyHint` that lies about a write).
  - `▲ warn` — should fix (undescribed params, missing server instructions,
    mixed naming).
  - `· info` — FYI / opt-in polish (missing `outputSchema` or examples).
- **What to do with a finding:** either fix it, or — if it's a false positive
  for your server — suppress that rule for that tool in `.mcplintrc` with a
  one-line reason (see [Suppressing false positives](#suppressing-false-positives)).
  `list_allowed_directories` above is the classic case: it returns a fixed,
  tiny list, so its `UNB01` is noise worth silencing.
- **Exit code:** `0` if nothing reaches the `--fail-on` severity, else `1`.
- **Machine-readable:** add `--json` for the full findings list (every info
  item, per-tool token costs) to feed dashboards or a PR bot.

## Why lint, when there are evals?

Behavioral evals (does the model pick the right tool, fill the right args,
succeed at the task?) are essential — and they are a **different** instrument.
Evals grade what a server *does*; mcplint grades what it *declares*.

- **Some defects need production-scale data to surface in an eval.** An
  unbounded `search` tool only floods the context on a large backing store; a
  small eval fixture never provokes it. mcplint flags the *missing limit
  parameter* — no pathological data required.
- **Some defects an eval can't see at all.** A `readOnlyHint` that lies about
  a write, a missing `outputSchema`, absent server `instructions` — these are
  properties of the declaration, not of any single run.
- **It's deterministic, free, and fast**, so it can gate every commit in CI,
  where slow, costly, flaky LLM evals realistically can't.

One line: **evals tell you whether the server can do the job; mcplint tells
you whether an agent can find, trust, and safely call each tool in the first
place.** Complementary layers, not substitutes.

## Usage reference

```bash
# Live server over stdio (initialize + tools/list only; no tool is executed)
python3 mcplint.py stdio -- <command to launch an MCP server>

# Saved tools/list response, offline
python3 mcplint.py file tools.json [more.json ...]

# Options (combine freely)
#   --fail-on high|warn   severity that triggers exit code 1 (default: high)
#   --json                full machine-readable findings
#   --price N             $/MTok for cost projections (default: 3.0)
#   --config PATH         suppression file (default: ./.mcplintrc if present)
python3 mcplint.py --fail-on warn --json file tools.json
```

A saved file may be a raw `{"tools": [...]}`, a full JSON-RPC
`{"result": {"tools": [...]}}`, a bare `[...]` list, or an extended
`{"tools": [...], "instructions": "..."}` (the last lets the server-level
`SRV` rules run against a saved file).

## Rules

Grounding: **[S]** = MCP spec · **[G]** = published tool-design guidance
(tool descriptions/examples are the dominant lever on tool-call accuracy;
selection accuracy degrades as tool count and definition size grow) · **[R]**
= published agent-eval research (retrieval/selection errors dominate failures).

**Server-level**

| Rule  | Severity  | Catches | Src |
|-------|-----------|---------|-----|
| CTX01 | info→high | Total per-turn context tax (warn >3k, high >8k tokens) | G |
| CTX02 | warn/high | Tool count >20 / >40 — selection degrades, tax compounds | R,G |
| DUP01 | warn      | Near-duplicate tools (e.g. `foo`, `foo_v2`) both paying tax | G |
| NAM01 | warn      | Mixed naming conventions across one server's tools | G |
| ANN01 | warn      | Zero behavioral-annotation coverage — hosts can't tell reads from writes | S |
| SRV01 | warn      | No server `instructions` — agents get no when-to-use guidance | S |
| SRV02 | warn/high | Server instructions >500 / >1200 tokens (a standing per-turn tax) | G |

**Tool-level**

| Rule  | Severity  | Catches | Src |
|-------|-----------|---------|-----|
| TAX01 | warn/high | Single definition >400 / >800 tokens | G |
| UNB01 | high      | Collection-returning tool with no limit/pagination parameter | G |
| UNB02 | info      | Reader tool with no field-selection/projection parameter | G |
| DSC01 | warn      | Missing/trivial description (agents guess, then re-pay on retry) | G |
| DSC02 | warn      | >50% of parameters lack descriptions | G |
| DSC03 | warn/high | Description >150 / >300 tokens | G |
| EXA01 | info      | No usage example in description or schema `examples` | G |
| ANN02 | high      | `readOnlyHint: true` on a write/destructive-named tool (a lying hint) | S |
| ANN03 | warn      | Destructive-named tool with no explicit `destructiveHint` | S |
| SCH01 | warn      | Enum bloat (>15 values in one enum, >50 total) | G |
| SCH02 | warn      | Schema nesting >5 levels deep | G |
| SCH03 | warn      | >25 top-level parameters in one tool | G |
| OUT01 | info      | No `outputSchema` — clients can't pre-flight result size | S |

Name-pattern rules normalize `camelCase`/`kebab-case` to `snake_case` first,
so a server's naming convention doesn't affect detection. `SRV` rules only run
when the `initialize` result is known (stdio mode, or a saved file that
includes an `instructions` key).

## Suppressing false positives

Heuristics misfire. `UNB01`, for instance, flags any `list_*`/`search_*` tool
with no limit — including genuinely bounded ones like
`list_allowed_directories`. Suppress per-rule or per-tool in `.mcplintrc`
(auto-loaded from the working directory), and **keep the reason next to the
suppression** — the standard way to answer a false positive:

```json
{
  "_comment": "UNB01 n/a: returns a fixed, tiny allow-list — nothing to bound.",
  "ignore": [],
  "ignore_tools": { "list_allowed_directories": ["UNB01"] }
}
```

## Where it fits

mcplint is the cheapest, first layer of a testing loop — it runs before the
layers that cost time or money, so each later layer only sees what the linter
couldn't catch:

1. **mcplint** (static) — cost, unbounded results, description/schema/annotation quality · *ms, $0, every commit*
2. **Wire/contract tests** — protocol correctness, schema drift · *seconds*
3. **LLM evals** — tool selection, argument accuracy, task success · *minutes, $*
4. **Production telemetry** — real empty-rate, loops, cost distributions · *continuous*

mcplint deliberately stops at what a server *declares*. Protocol *behavior*
(lifecycle, cursors, error semantics) belongs to layer 2; anything needing a
model belongs to layer 3.

## Related work

mcplint sits alongside a few tools; it overlaps some and is orthogonal to
others. It's worth knowing which does what:

- **[mcp-checkup](https://github.com/yifanyifan897645/mcp-checkup)**,
  **[mcp-tokens](https://github.com/sd2k/mcp-tokens)** — token-cost
  *measurers* (per-tool tokens, grades, duplicate detection, CI token-budget
  gate). mcplint shares the cost accounting but adds the correctness/
  ergonomics ruleset — unbounded results, annotation correctness, server
  instructions, examples, schema fillability — as named rules with a
  severity-based gate rather than a single token budget.
- **[mcp-tef](https://github.com/StacklokLabs/mcp-tef)** — the complementary
  layer: it runs a real LLM to test whether tools get *selected* correctly
  (precision/recall, embedding similarity, LLM-scored quality). Dynamic, not
  static; use it after the linter is green.
- **[mcp-scan](https://github.com/invariantlabs-ai/mcp-scan)** — static
  analysis of the same tool definitions for *security* (tool poisoning,
  injection, rug pulls), not cost or ergonomics.

If a rule here duplicates something you rely on elsewhere, disable it in
`.mcplintrc` and use both.

## Limitations

- **The cost rules (`CTX`/`TAX`) assume eager tool loading — some clients
  defer.** Claude Code and the Claude API's Tool Search Tool load tool
  definitions on demand rather than all upfront, which largely neutralizes the
  per-turn *definition* tax (though server `instructions` and any always-loaded
  tools still cost, and good descriptions/names matter *more*, since they
  become the retrieval key). Most clients today — Cursor, VS Code/Copilot,
  ChatGPT, and the long tail — still load eagerly, and a server author can't
  assume otherwise. The correctness/safety/ergonomics rules (`UNB`, `ANN`,
  `SRV`, `OUT`, `DSC`, `EXA`, `NAM`) are unaffected by loading strategy — an
  unbounded result floods context whenever the tool is *called*, deferred or
  not. Treat `CTX`/`TAX` as worst-case signals; the rest as universal.
- **Token counts are estimates** — a dependency-free character/word heuristic,
  within ~±15% of common BPE tokenizers on JSON+English. `$` figures use a
  configurable reference price (`--price`, default $3/MTok) and assume no
  prompt caching; treat them as an upper bound and a relative signal, not an
  invoice.
- **Rules are heuristic.** They encode broadly-accepted guidance, not gospel;
  suppress what doesn't apply.
- **Thresholds are calibrated on a small corpus of real servers** and will
  move as that corpus grows. They're defensible defaults, not a standard.
- mcplint judges what a server *declares*, never whether a description is
  *true* or a task *succeeds*. That's the eval layer's job.

## License

MIT. See [LICENSE](LICENSE).
