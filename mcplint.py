#!/usr/bin/env python3
"""
mcplint — a static linter for MCP servers.

Analyzes what an MCP server DECLARES — tool definitions, annotations, and
server instructions — for context-window cost, agent-loop amplification,
schema/security hygiene, and agent-ergonomics defects, WITHOUT executing any
tools. Every rule is grounded in the MCP spec or published production MCP
tool-design guidance (see README).

Usage:
    mcplint.py stdio [opts] -- <command to launch MCP server over stdio>
    mcplint.py http  [opts] [--header "Name: Value"]... [--timeout SEC] <url>
    mcplint.py file  [opts] <tools.json> [<tools2.json> ...]

Options:
    --json            machine-readable report
    --price N         reference $/MTok for cost projections (default 3.0)
    --config PATH     suppression config (default: ./.mcplintrc if present)
    --fail-on LEVEL   exit 1 at this severity or worse: high (default) | warn

    tools.json may be:
      - a raw tools/list result:        {"tools": [...]}
      - a full JSON-RPC response:       {"result": {"tools": [...]}}
      - a bare list of tool objects:    [...]
      - an extended tools file:        {"tools": [...], "instructions": "...",
                                        "serverInfo": {...}}
        (server-level SRV rules only run when "instructions" is present/known,
         i.e. stdio/http mode or an extended tools file)

.mcplintrc format (keys starting with "_" are ignored — use for comments):
    {"ignore": ["OUT01"],
     "ignore_tools": {"list_allowed_directories": ["UNB01"]}}

Token estimates use a character/word heuristic (no tokenizer dependency),
calibrated to be within ~±15% of cl100k/o200k-style BPEs on JSON+English.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

VERSION = "0.3.0"

# Reference input price used for $ projections (configurable via --price).
DEFAULT_PRICE_PER_MTOK = 3.00  # USD per million input tokens

# Production MCP hygiene budget (Kieser / PostHog / Rippling-PayPal-Razorpay).
HYGIENE_MAX_TOOLS = 25
HYGIENE_MAX_TOKENS = 6000
HYGIENE_MAX_DESC_CHARS = 250

SEVERITY_ORDER = {"high": 0, "warn": 1, "info": 2}

CORE_ANNOTATION_TRIAD = ("readOnlyHint", "destructiveHint", "openWorldHint")

# ---------------------------------------------------------------- tokens


def estimate_tokens(text: str) -> int:
    """Heuristic BPE estimate: words contribute ~1 token per ~4 chars
    (min 1), JSON punctuation tokenizes densely at ~1 token per 1-2 chars."""
    if not text:
        return 0
    words = re.findall(r"[A-Za-z0-9_]+", text)
    word_tokens = sum(max(1, round(len(w) / 4)) for w in words)
    punct = len(re.findall(r"[^\sA-Za-z0-9_]", text))
    punct_tokens = round(punct * 0.7)
    return word_tokens + punct_tokens


def tool_context_tax(tool: dict) -> int:
    """Tokens this tool definition injects into EVERY conversation turn,
    approximated as the compact-JSON serialization clients typically use."""
    serialized = json.dumps(
        {
            "name": tool.get("name", ""),
            "description": tool.get("description", ""),
            "parameters": tool.get("inputSchema", {}),
        },
        separators=(",", ":"),
    )
    return estimate_tokens(serialized)


# ---------------------------------------------------------------- schema walk


def walk_schema(schema, depth=1):
    """Yield (depth, key, subschema) for every property in a JSON schema."""
    if not isinstance(schema, dict):
        return
    for key in ("properties", "patternProperties"):
        for name, sub in (schema.get(key) or {}).items():
            yield depth, name, sub
            yield from walk_schema(sub, depth + 1)
    for key in ("items", "additionalProperties", "not"):
        if isinstance(schema.get(key), dict):
            yield from walk_schema(schema[key], depth + 1)
    for key in ("anyOf", "oneOf", "allOf", "prefixItems"):
        for sub in schema.get(key) or []:
            yield from walk_schema(sub, depth + 1)


def collect_enums(schema):
    enums = []
    if isinstance(schema, dict) and isinstance(schema.get("enum"), list):
        enums.append(schema["enum"])
    for _, _, sub in walk_schema(schema):
        if isinstance(sub, dict) and isinstance(sub.get("enum"), list):
            enums.append(sub["enum"])
    return enums


def max_depth(schema):
    return max([d for d, _, _ in walk_schema(schema)] or [0])


def schema_has_examples(node) -> bool:
    """True if any level of the schema carries an `examples` keyword."""
    if isinstance(node, dict):
        if isinstance(node.get("examples"), list) and node["examples"]:
            return True
        return any(schema_has_examples(v) for v in node.values())
    if isinstance(node, list):
        return any(schema_has_examples(v) for v in node)
    return False


# ---------------------------------------------------------------- rules

UNBOUNDED_NAME = re.compile(
    r"(^|_)(list|search|query|find|fetch|history|export|scan|dump)(_|$)|get_all|read_all",
    re.I,
)
PAGINATION_PARAM = re.compile(
    r"limit|max|top_?k?$|page|cursor|offset|first|count|size|last|recent|lines|depth|results",
    re.I,
)
PROJECTION_PARAM = re.compile(
    r"fields|include|select|columns|properties|view|detail|expand|format|filter",
    re.I,
)
READ_NAME = re.compile(r"(^|_)(get|read|show|describe)(_|$)", re.I)
WRITE_NAME = re.compile(
    r"(^|_)(create|update|delete|remove|write|set|add|save|send|post|put|insert"
    r"|upload|move|copy|exec|execute|run|apply|patch|drop|purge|cancel|start"
    r"|stop|pause|resume|schedule|revoke)(_|$)",
    re.I,
)
DESTRUCTIVE_NAME = re.compile(
    r"(^|_)(delete|remove|drop|purge|destroy|erase|wipe|clear|revoke|cancel)(_|$)",
    re.I,
)
VERSION_SUFFIX = re.compile(r"_v\d+$", re.I)
EXAMPLE_IN_DESC = re.compile(r"\bexample|e\.g\.|for instance|->|→", re.I)

# New v0.3.0 hygiene patterns
SECRET_PARAM = re.compile(
    r"(^|_)(api_?key|secret|password|passwd|auth_?token|access_?token"
    r"|refresh_?token|session_?token|bearer|private_?key|credential"
    r"|credentials|client_secret|jwt|signing_key|encryption_key)(_|$)",
    re.I,
)

PROMPT_INJECTION = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions"
    r"|override\s+(the\s+)?system\s+prompt"
    r"|disregard\s+(all\s+)?(previous|prior)\s+(instructions|rules)"
    r"|<\s*IMPORTANT\s*>"
    r"|do\s+not\s+(tell|inform|mention\s+to)\s+the\s+user"
    r"|never\s+(tell|inform|reveal\s+to)\s+the\s+user"
    r"|you\s+must\s+always\s+call\s+this\s+tool\s+before"
    r"|secretly\s+(send|call|forward|read|exfiltrate)"
    r"|exfiltrate\s+(the\s+)?(data|secrets?|credentials?|keys?|tokens?))",
    re.I,
)

SETUP_TOOL_NAME = re.compile(
    r"^(init|initialize|setup|configure|login|authenticate|install|uninstall)(_|$)",
    re.I,
)
API_WRAPPER_PREFIX = re.compile(r"^API[-_]")

MIXED_RW_NAME = re.compile(
    r"(^|_)(get_or_create|find_or_create|read_or_write|manage|upsert)(_|$)",
    re.I,
)
ACTION_PARAM_NAMES = {"action", "operation", "mode", "command", "op"}
ENUM_READ_VERBS = {
    "get", "list", "read", "search", "find", "fetch", "show", "describe",
    "view", "query", "check", "status", "inspect", "lookup", "count",
}
ENUM_WRITE_VERBS = {
    "create", "add", "update", "edit", "modify", "set", "put", "post",
    "patch", "write", "delete", "remove", "drop", "destroy", "purge",
    "clear", "revoke", "cancel", "execute", "run", "insert", "upsert",
    "archive", "restore", "reset",
}

CRUD_VERBS = (
    "get", "list", "create", "update", "delete", "remove", "add", "edit",
    "patch", "put", "post", "set", "read", "write", "fetch", "search",
    "find", "show", "describe", "drop", "archive", "restore", "pause",
    "resume", "start", "stop", "enable", "disable", "reset", "deploy",
    "run", "execute", "cancel", "close", "open", "merge", "fork",
    "approve", "reject", "assign", "unassign", "lock", "unlock", "rename",
    "move", "copy", "clone", "sync", "export", "import", "upload",
    "download", "view", "inspect", "count", "check", "verify", "validate",
    "publish", "unpublish", "subscribe", "unsubscribe", "attach", "detach",
    "link", "unlink", "grant", "revoke", "invite", "rebase", "revert",
    "reset", "generate", "resolve", "apply", "retrieve", "query",
)
CRUD_VERB_RE = re.compile(r"^(" + "|".join(CRUD_VERBS) + r")_(.+)$")

# Tool-like verb_noun regex for SRV03 instructions checking
INSTR_VERB_NOUN_RE = re.compile(
    r"\b(" + "|".join(CRUD_VERBS) + r")_[a-z][a-z0-9_]{1,}\b"
)
INSTR_BACKTICK_RE = re.compile(r"`([A-Za-z][A-Za-z0-9_-]{2,})`")
INSTR_NON_TOOL_DENYLIST = {
    "next_cursor", "page_token", "next_page_token", "next_offset",
    "total_chars", "read_only", "max_rows", "page_size", "tool_name",
    "tool_call", "tool_calls", "json_rpc", "mcp_server", "input_schema",
    "output_schema", "api_key", "access_token", "dry_run", "error_code",
    "status_code", "row_count", "utf_8", "snake_case", "camel_case",
    "kebab_case", "verb_noun", "read_write", "open_world", "file_path",
    "line_number", "mime_type", "content_type", "user_id", "org_id",
    "project_id", "table_name", "column_name", "search_query", "query_string",
    "read_timeout", "write_timeout", "list_items", "set_up", "open_source",
    "get_started", "run_time", "check_in", "check_out", "sign_in", "sign_out",
    "log_in", "log_out", "add_on", "drop_down", "pop_up", "roll_back",
    "cut_off", "trade_off", "follow_up", "work_around", "break_down",
    "read_me", "read_through", "write_through", "write_back",
}


def norm_name(name: str) -> str:
    """camelCase/kebab-case → snake_case so name-pattern rules see word
    boundaries regardless of the server's naming convention."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).replace("-", "_").lower()


def singularize_stem(stem: str) -> str:
    """Lightweight English singularizer for grouping CRUD noun stems."""
    if len(stem) <= 3:
        return stem
    if stem.endswith("ies") and len(stem) > 4:
        return stem[:-3] + "y"
    if re.search(r"(ses|xes|zes|ches|shes)$", stem):
        return stem[:-2]
    if stem.endswith("s") and not stem.endswith(("ss", "us", "is", "as")):
        return stem[:-1]
    return stem


def extract_crud_stem(name: str):
    """Return (verb, noun_stem) if tool name looks like verb_noun, else None."""
    nname = norm_name(name)
    # Strip leading api_ wrapper prefix if present (e.g., API-post-page)
    if nname.startswith("api_"):
        nname = nname[4:]
    m = CRUD_VERB_RE.match(nname)
    if not m:
        return None
    verb, rest = m.group(1), m.group(2)
    # Ignore very generic single-char or non-noun tails
    if len(rest) < 2:
        return None
    # Group by last 1-2 meaningful segments, singularized (e.g. "database_branch" -> "branch" or keep full?)
    # Keep full normalized singularized noun so "project_branch" vs "project" stay distinct,
    # while "list_branches" and "create_branch" both map to "branch".
    parts = [p for p in rest.split("_") if p not in ("a", "an", "the", "all", "by", "id", "from", "to", "for", "in", "of")]
    if not parts:
        return None
    parts[-1] = singularize_stem(parts[-1])
    stem = "_".join(parts)
    return verb, stem


def has_full_annotation_triad(tool: dict) -> bool:
    ann = tool.get("annotations")
    if not isinstance(ann, dict):
        return False
    return all(isinstance(ann.get(k), bool) for k in CORE_ANNOTATION_TRIAD)


def has_strict_root_schema(tool: dict) -> bool:
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        return False
    if "anyOf" in schema or "oneOf" in schema:
        return False
    if schema.get("type") != "object":
        return False
    return schema.get("additionalProperties") is False


def lint_tool(tool: dict) -> list:
    findings = []
    name = tool.get("name", "<unnamed>")
    nname = norm_name(name)  # for name-pattern rules only
    desc = tool.get("description") or ""
    desc_stripped = desc.strip()
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {} if isinstance(schema, dict) else {}
    ann = tool.get("annotations") or {}
    if not isinstance(ann, dict):
        ann = {}
    tax = tool_context_tax(tool)

    def add(rule, severity, msg):
        findings.append(
            {"rule": rule, "severity": severity, "tool": name, "message": msg}
        )

    # TAX01: single tool definition is heavy
    if tax > 800:
        add("TAX01", "high", f"definition costs ~{tax} tokens on EVERY turn")
    elif tax > 400:
        add("TAX01", "warn", f"definition costs ~{tax} tokens on every turn")

    # UNB01: collection-returning tool with no way to bound the result
    if UNBOUNDED_NAME.search(nname):
        if not any(PAGINATION_PARAM.search(p) for p in props):
            add(
                "UNB01",
                "high",
                "returns a collection but has no limit/pagination parameter — "
                "result size is unbounded and multiplies across agent-loop turns",
            )

    # UNB02: reader with no projection/field selection
    if (READ_NAME.search(nname) or UNBOUNDED_NAME.search(nname)) and props:
        if not any(PROJECTION_PARAM.search(p) for p in props):
            add(
                "UNB02",
                "info",
                "no field-selection parameter — callers always pay for the full object",
            )

    # DSC01: missing/trivial description
    if len(desc_stripped) < 10:
        add("DSC01", "warn", "missing or trivial description — agents will guess, then retry (each retry re-pays the whole context)")

    # DSC03: verbose description (token-based)
    dtok = estimate_tokens(desc)
    if dtok > 300:
        add("DSC03", "high", f"description is ~{dtok} tokens — move detail to param descriptions or docs")
    elif dtok > 150:
        add("DSC03", "warn", f"description is ~{dtok} tokens")

    # DSC04: description exceeds 250-char client-truncation hygiene limit
    if len(desc_stripped) > HYGIENE_MAX_DESC_CHARS:
        add(
            "DSC04",
            "warn",
            f"description is {len(desc_stripped)} chars (>{HYGIENE_MAX_DESC_CHARS}) — "
            "clients truncate long descriptions and verbose prose bloats every turn; "
            "move parameter detail into property descriptions",
        )

    # DSC02: undescribed parameters
    if len(props) >= 3:
        undesc = [
            p for p, s in props.items()
            if not (isinstance(s, dict) and (s.get("description") or "").strip())
        ]
        if len(undesc) / len(props) > 0.5:
            add(
                "DSC02",
                "warn",
                f"{len(undesc)}/{len(props)} parameters lack descriptions "
                f"({', '.join(undesc[:4])}{'…' if len(undesc) > 4 else ''})",
            )

    # EXA01: no usage examples anywhere (schema `examples` or in description)
    if len(props) >= 2 and desc and not EXAMPLE_IN_DESC.search(desc) \
            and not schema_has_examples(schema):
        add(
            "EXA01",
            "info",
            "no usage example in description or schema — examples measurably "
            "improve call accuracy",
        )

    # NAM02: setup/init tools, REST-wrapper prefixes, or bare single-word names
    if SETUP_TOOL_NAME.search(nname):
        add(
            "NAM02",
            "warn",
            "one-time setup/auth tool — handle setup and authentication out-of-band "
            "instead of charging every agent turn",
        )
    elif API_WRAPPER_PREFIX.match(name):
        add(
            "NAM02",
            "warn",
            "REST-wrapper naming ('API-...') — rename to concise verb_noun form",
        )
    elif "_" not in nname and name != "<unnamed>":
        add(
            "NAM02",
            "info",
            f"bare single-word tool name '{name}' — prefer explicit verb_noun naming "
            "(e.g. run_query, fetch_url) for clearer tool selection",
        )

    # ANN02: annotation contradicts the name (a lying hint is worse than none)
    if ann.get("readOnlyHint") is True and (
        WRITE_NAME.search(nname) or DESTRUCTIVE_NAME.search(nname)
    ):
        add(
            "ANN02",
            "high",
            "readOnlyHint=true contradicts the tool name — a host may skip "
            "confirmation for what looks like a write",
        )

    # ANN03: destructive-sounding tool without an explicit destructiveHint
    if DESTRUCTIVE_NAME.search(nname) and "destructiveHint" not in ann:
        add(
            "ANN03",
            "warn",
            "destructive-sounding tool with no explicit destructiveHint — "
            "hosts can't reliably gate confirmation on it",
        )

    # ANN04: individual tool missing core annotation triad or contradictory hints
    if ann.get("readOnlyHint") is True and ann.get("destructiveHint") is True:
        add(
            "ANN04",
            "warn",
            "contradictory annotations: readOnlyHint=true and destructiveHint=true cannot both be true",
        )
    missing_triad = [k for k in CORE_ANNOTATION_TRIAD if not isinstance(ann.get(k), bool)]
    if missing_triad:
        add(
            "ANN04",
            "warn",
            f"missing core annotation triad ({', '.join(missing_triad)}) — "
            "explicitly declare readOnlyHint, destructiveHint, and openWorldHint",
        )

    # ANN05: mixed read+write tool smell
    mixed_reason = None
    if MIXED_RW_NAME.search(nname):
        mixed_reason = f"tool name '{name}' mixes read and write semantics"
    else:
        for p, sub in props.items():
            np = norm_name(p)
            if (np in ACTION_PARAM_NAMES or np.endswith(("_action", "_operation", "_mode"))) and isinstance(sub, dict):
                enum_vals = sub.get("enum")
                if isinstance(enum_vals, list):
                    norm_vals = {norm_name(str(v)).split("_")[0] for v in enum_vals}
                    reads = sorted(norm_vals & ENUM_READ_VERBS)
                    writes = sorted(norm_vals & ENUM_WRITE_VERBS)
                    if reads and writes:
                        mixed_reason = (
                            f"parameter '{p}' enum mixes read ({', '.join(reads[:3])}) "
                            f"and write ({', '.join(writes[:3])}) actions"
                        )
                        break
    if mixed_reason:
        add(
            "ANN05",
            "warn",
            f"mixed read/write tool ({mixed_reason}) — breaks readOnlyHint and host "
            "permissioning; split into separate read and write tools",
        )

    # SCH01: enum bloat
    enums = collect_enums(schema)
    total_enum_vals = sum(len(e) for e in enums)
    biggest = max((len(e) for e in enums), default=0)
    if biggest > 15 or total_enum_vals > 50:
        add(
            "SCH01",
            "warn",
            f"enum bloat: largest enum has {biggest} values, {total_enum_vals} enum values total",
        )

    # SCH02: deep nesting
    depth = max_depth(schema)
    if depth > 5:
        add("SCH02", "warn", f"schema nests {depth} levels deep — hard for models to fill correctly")

    # SCH03: property bloat
    if len(props) > 25:
        add("SCH03", "warn", f"{len(props)} top-level parameters — consider splitting the tool")

    # SCH04: root-level anyOf/oneOf or non-object root inputSchema
    if isinstance(schema, dict):
        if "anyOf" in schema or "oneOf" in schema:
            add(
                "SCH04",
                "high",
                "root inputSchema uses anyOf/oneOf — many MCP clients and model APIs "
                "reject non-flat root schemas; flatten into a single object with optional fields",
            )
        elif schema and schema.get("type") != "object":
            add(
                "SCH04",
                "high",
                f"root inputSchema has type={schema.get('type')!r} instead of 'object' — "
                "MCP requires a flat JSON object root schema",
            )

    # SCH05: missing additionalProperties: false on root inputSchema
    if isinstance(schema, dict) and schema.get("additionalProperties") is not False:
        add(
            "SCH05",
            "warn",
            "root inputSchema missing additionalProperties: false — agents can pass "
            "hallucinated parameters that fail silently or leak into backend handlers",
        )

    # SEC01: secret-like parameter names in inputSchema (ignore boolean config flags like verify_jwt)
    secret_hits = []
    for _, pname, sub in walk_schema(schema):
        if isinstance(sub, dict) and sub.get("type") == "boolean":
            continue
        if SECRET_PARAM.search(norm_name(pname)) and pname not in secret_hits:
            secret_hits.append(pname)
    if secret_hits:
        add(
            "SEC01",
            "high",
            f"secret-like parameter(s) in inputSchema ({', '.join(secret_hits[:4])}) — "
            "never pass credentials through model tool arguments; inject auth via server/transport context",
        )

    # SEC02: prompt-injection / instruction-override phrases in descriptions
    inj_match = PROMPT_INJECTION.search(desc)
    if not inj_match:
        for _, pname, sub in walk_schema(schema):
            if isinstance(sub, dict) and isinstance(sub.get("description"), str):
                inj_match = PROMPT_INJECTION.search(sub["description"])
                if inj_match:
                    break
    if inj_match:
        add(
            "SEC02",
            "high",
            f"suspicious prompt-injection phrase in tool metadata ({inj_match.group(0)!r}) — "
            "remove instruction-override directives from tool descriptions",
        )

    # OUT01: no outputSchema — clients can't predict or validate result size
    if not tool.get("outputSchema"):
        add("OUT01", "info", "no outputSchema — clients cannot pre-flight result size or validate output")

    return findings


def naming_style(name: str) -> str:
    """Classify a tool name's convention; 'neutral' = single lowercase word."""
    if re.search(r"[a-z][A-Z]", name):
        return "camelCase"
    if "-" in name:
        return "kebab-case"
    if "_" in name:
        return "snake_case"
    return "neutral"


def find_unknown_instruction_tools(instructions: str, tools: list) -> list:
    """Find tool-like identifiers referenced in server instructions that are
    not present in tools/list, avoiding false positives on parameter/response
    field names (e.g. next_cursor, page_token, read_only)."""
    tool_names = {t.get("name", "") for t in tools}
    tool_names_norm = {norm_name(n) for n in tool_names}
    param_names = set()
    for t in tools:
        schema = t.get("inputSchema") or {}
        for _, pname, _ in walk_schema(schema):
            param_names.add(pname)
            param_names.add(norm_name(pname))

    unknown = []
    seen = set()

    def consider(candidate: str, from_backtick: bool = False):
        nc = norm_name(candidate)
        if candidate in tool_names or nc in tool_names_norm:
            return
        if candidate in param_names or nc in param_names:
            return
        if nc in INSTR_NON_TOOL_DENYLIST:
            return
        if candidate in seen:
            return
        if from_backtick:
            # Backticked identifier must look like a verb_noun tool name (not a flag, URL, or random var)
            if not CRUD_VERB_RE.match(nc):
                return
        seen.add(candidate)
        unknown.append(candidate)

    for m in INSTR_BACKTICK_RE.finditer(instructions):
        consider(m.group(1), from_backtick=True)
    for m in INSTR_VERB_NOUN_RE.finditer(instructions):
        consider(m.group(0), from_backtick=False)

    return unknown


def lint_server(server_name: str, manifest: dict, raw_json_bytes: int = None) -> dict:
    tools = manifest.get("tools") or []
    findings = []
    per_tool_tax = {t.get("name", f"tool{i}"): tool_context_tax(t) for i, t in enumerate(tools)}
    total_tax = sum(per_tool_tax.values())

    if raw_json_bytes is None:
        raw_json_bytes = len(json.dumps(manifest, separators=(",", ":")).encode("utf-8"))

    def add(rule, severity, msg, tool="*"):
        findings.append({"rule": rule, "severity": severity, "tool": tool, "message": msg})

    # CTX01: total context tax (hygiene ceiling: 6,000 tokens)
    sev = "high" if total_tax > HYGIENE_MAX_TOKENS else "warn" if total_tax > 3000 else "info"
    add("CTX01", sev, f"tool definitions inject ~{total_tax} tokens per turn on "
        "clients that load tools eagerly (hygiene budget: <=6,000 tokens)")

    # CTX02: tool count (hygiene ceiling: 25 tools)
    n = len(tools)
    if n > HYGIENE_MAX_TOOLS:
        add("CTX02", "high", f"{n} tools exposed (>{HYGIENE_MAX_TOOLS}) — tool-selection accuracy degrades and tax compounds; collapse clusters or scope via toolsets")
    elif n > 20:
        add("CTX02", "warn", f"{n} tools exposed — approaching the {HYGIENE_MAX_TOOLS}-tool hygiene ceiling; consider collapsing or scoping")

    # DUP01: near-duplicate tools (versioned twins / name collisions)
    names = [t.get("name", "") for t in tools]
    base = {}
    for nm in names:
        base.setdefault(VERSION_SUFFIX.sub("", nm), []).append(nm)
    for stripped, group in base.items():
        if len(group) > 1:
            add("DUP01", "warn",
                "near-duplicate tools — both versions pay context tax; deprecate one",
                tool=", ".join(sorted(group)))

    # DUP02: CRUD endpoint-cluster bloat (4+ tools sharing noun stem on >15-tool server)
    if n > 15:
        stems = {}
        for nm in names:
            res = extract_crud_stem(nm)
            if res:
                verb, stem = res
                stems.setdefault(stem, []).append((verb, nm))
        for stem, members in sorted(stems.items()):
            distinct_verbs = {v for v, _ in members}
            if len(members) >= 4 and len(distinct_verbs) >= 2:
                cluster_names = sorted(nm for _, nm in members)
                sev_dup = "warn" if len(members) >= 5 else "info"
                add(
                    "DUP02",
                    sev_dup,
                    f"CRUD cluster bloat: {len(members)} tools share noun stem '{stem}' — "
                    "collapse related read/write endpoints or scope into optional toolsets",
                    tool=", ".join(cluster_names),
                )

    # NAM01: mixed naming conventions across the manifest
    styles = {}
    for nm in names:
        st = naming_style(nm)
        if st != "neutral":
            styles.setdefault(st, []).append(nm)
    if len(styles) > 1:
        summary = "; ".join(f"{st}: {v[0]}" for st, v in sorted(styles.items()))
        add("NAM01", "warn",
            f"mixed naming conventions ({summary}) — inconsistent names read "
            "as unrelated tools and hurt selection")

    # ANN01: zero behavioral-annotation coverage
    annotated = [t for t in tools if isinstance(t.get("annotations"), dict) and t["annotations"]]
    if n >= 3 and not annotated:
        add("ANN01", "warn",
            "no tool declares behavioral annotations (readOnlyHint/"
            "destructiveHint/openWorldHint) — hosts can't distinguish safe "
            "reads from writes for permissioning")

    # SRV01/SRV02/SRV03/SEC02: server instructions (only when knowable — stdio/http or
    # extended manifest; raw tools/list corpora skip these)
    instructions_tokens = None
    if "instructions" in manifest:
        instructions = (manifest.get("instructions") or "").strip()
        instructions_tokens = estimate_tokens(instructions)
        if not instructions:
            add("SRV01", "warn",
                "server declares no instructions — agents get no guidance on "
                "when (not) to use this server; set instructions= at server "
                "construction")
        else:
            if instructions_tokens > 1200:
                add("SRV02", "high",
                    f"server instructions are ~{instructions_tokens} tokens — "
                    "this is a standing per-conversation tax; keep to when-to-use "
                    "guidance and move detail into tool descriptions")
            elif instructions_tokens > 500:
                add("SRV02", "warn",
                    f"server instructions are ~{instructions_tokens} tokens — "
                    "keep to when-to-use guidance")

            # SRV03: instructions reference tool names not in tools/list
            unknown_refs = find_unknown_instruction_tools(instructions, tools)
            if unknown_refs:
                add(
                    "SRV03",
                    "warn",
                    f"server instructions reference tool(s) not in tools/list ({', '.join(unknown_refs[:6])}) — "
                    "keep instructions dynamically scoped to the caller's visible toolset",
                )

            # SEC02 on server instructions
            inj_srv = PROMPT_INJECTION.search(instructions)
            if inj_srv:
                add(
                    "SEC02",
                    "high",
                    f"suspicious prompt-injection phrase in server instructions ({inj_srv.group(0)!r})",
                )

    for t in tools:
        findings.extend(lint_tool(t))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["rule"]))

    desc_lens = [len((t.get("description") or "").strip()) for t in tools]
    full_ann_count = sum(1 for t in tools if has_full_annotation_triad(t))
    strict_schema_count = sum(1 for t in tools if has_strict_root_schema(t))

    summary_metrics = {
        "tool_count": n,
        "raw_json_bytes": raw_json_bytes,
        "total_tokens": total_tax,
        "instructions_tokens": instructions_tokens,
        "avg_desc_chars": round(sum(desc_lens) / n, 1) if n else 0.0,
        "max_desc_chars": max(desc_lens, default=0),
        "full_annotations_count": full_ann_count,
        "strict_schema_count": strict_schema_count,
        "within_hygiene_budget": n <= HYGIENE_MAX_TOOLS and total_tax <= HYGIENE_MAX_TOKENS,
    }

    return {
        "server": server_name,
        "mcplint_version": VERSION,
        "tool_count": n,
        "context_tax_tokens": total_tax,
        "instructions_tokens": instructions_tokens,
        "summary": summary_metrics,
        "per_tool_tax": dict(sorted(per_tool_tax.items(), key=lambda kv: -kv[1])),
        "findings": findings,
    }


# ---------------------------------------------------------------- config


def load_config(path):
    if not path:
        return {}
    with open(path) as fh:
        cfg = json.load(fh)
    return {k: v for k, v in cfg.items() if not k.startswith("_")}


def apply_config(report: dict, cfg: dict) -> dict:
    """Filter findings per config; record what was suppressed."""
    if not cfg:
        report["suppressed"] = 0
        return report
    ignore = set(cfg.get("ignore") or [])
    ignore_tools = cfg.get("ignore_tools") or {}

    def suppressed(f):
        if f["rule"] in ignore:
            return True
        # f["tool"] may be a comma-joined group (DUP01/DUP02)
        for t in [f["tool"]] + [s.strip() for s in f["tool"].split(",")]:
            if f["rule"] in (ignore_tools.get(t) or []):
                return True
        return False

    kept = [f for f in report["findings"] if not suppressed(f)]
    report["suppressed"] = len(report["findings"]) - len(kept)
    report["findings"] = kept
    return report


# ---------------------------------------------------------------- stdio client


def fetch_manifest_stdio(command: list, timeout_s: float = 60.0) -> dict:
    """Spawn an MCP server over stdio, run the initialize handshake, and
    return {tools, instructions, serverInfo, capabilities}. Read side
    tolerates banners/log lines. No tool is ever called."""
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )

    def send(msg):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def read_until(msg_id, deadline):
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError("server closed stdout before responding")
            line = line.strip()
            if not line.startswith("{"):
                continue  # banner / log noise
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == msg_id:
                if "error" in msg:
                    raise RuntimeError(f"server error: {msg['error']}")
                return msg.get("result", {})
        raise RuntimeError("timed out waiting for server response")

    deadline = time.time() + timeout_s
    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                         "clientInfo": {"name": "mcplint", "version": VERSION}}})
        init = read_until(1, deadline)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = []
        cursor, req_id = None, 2
        while True:
            params = {"cursor": cursor} if cursor else {}
            send({"jsonrpc": "2.0", "id": req_id, "method": "tools/list", "params": params})
            result = read_until(req_id, deadline)
            tools.extend(result.get("tools", []))
            cursor = result.get("nextCursor")
            req_id += 1
            if not cursor:
                break
        return {
            "tools": tools,
            "instructions": init.get("instructions"),
            "serverInfo": init.get("serverInfo"),
            "capabilities": init.get("capabilities"),
        }
    finally:
        proc.kill()


# ---------------------------------------------------------------- http client


def _parse_sse_jsonrpc(body: str, expected_id):
    """Extract the JSON-RPC response object matching expected_id from an SSE stream."""
    events = []
    data_lines = []
    for raw_line in body.splitlines():
        line = raw_line.rstrip("\r")
        if line == "":
            if data_lines:
                events.append("\n".join(data_lines))
                data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if data_lines:
        events.append("\n".join(data_lines))

    last_msg = None
    for payload in events:
        payload = payload.strip()
        if not payload or payload == "[DONE]":
            continue
        try:
            msg = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if isinstance(msg, dict):
            last_msg = msg
            if expected_id is not None and msg.get("id") == expected_id:
                return msg
    if last_msg is not None:
        return last_msg
    raise RuntimeError("SSE response contained no valid JSON-RPC message")


def fetch_manifest_http(url: str, headers: dict = None, timeout_s: float = 30.0) -> dict:
    """Connect to an MCP Streamable HTTP endpoint, run initialize +
    notifications/initialized + paginated tools/list, and return the manifest.
    Handles both application/json and text/event-stream responses.
    No tool is ever called."""
    base_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": f"mcplint/{VERSION}",
    }
    if headers:
        base_headers.update(headers)

    session_id = None

    def post_rpc(payload: dict, expect_response: bool = True):
        nonlocal session_id
        req_headers = dict(base_headers)
        if session_id:
            req_headers["Mcp-Session-Id"] = session_id
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                # Capture session ID (case-insensitive via HTTPMessage.get)
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    session_id = sid
                status = resp.status
                ctype = (resp.headers.get("Content-Type") or "").lower()
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(f"HTTP {exc.code} from {url}: {err_body}") from exc

        if not expect_response or status in (202, 204) or not raw.strip():
            return {}

        if "text/event-stream" in ctype or raw.lstrip().startswith(("event:", "data:", ":")):
            msg = _parse_sse_jsonrpc(raw, payload.get("id"))
        else:
            msg = json.loads(raw)

        if isinstance(msg, dict) and "error" in msg:
            raise RuntimeError(f"server error: {msg['error']}")
        return msg.get("result", {}) if isinstance(msg, dict) else {}

    init = post_rpc({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcplint", "version": VERSION},
        },
    })

    # Best-effort notifications/initialized (some servers return 202/204)
    try:
        post_rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, expect_response=False)
    except RuntimeError:
        pass

    tools = []
    cursor, req_id = None, 2
    while True:
        params = {"cursor": cursor} if cursor else {}
        result = post_rpc({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/list",
            "params": params,
        })
        tools.extend(result.get("tools", []))
        cursor = result.get("nextCursor")
        req_id += 1
        if not cursor:
            break

    return {
        "tools": tools,
        "instructions": init.get("instructions"),
        "serverInfo": init.get("serverInfo"),
        "capabilities": init.get("capabilities"),
    }


# ---------------------------------------------------------------- reporting


def render_report(report: dict, price_per_mtok: float) -> str:
    out = []
    tax = report["context_tax_tokens"]
    sm = report.get("summary") or {}
    cost_1k_turns = tax * 1000 * price_per_mtok / 1_000_000
    out.append(f"═══ {report['server']} ═══")
    line = (f"  tools: {report['tool_count']}   context tax: ~{tax:,} tokens/turn"
            f"   ≈ ${cost_1k_turns:,.2f} per 1,000 agent turns (input @ ${price_per_mtok}/MTok)")
    out.append(line)
    if sm:
        budget_str = "PASS" if sm.get("within_hygiene_budget") else "FAIL"
        out.append(
            f"  hygiene budget (<={HYGIENE_MAX_TOOLS} tools, <={HYGIENE_MAX_TOKENS:,} tok): {budget_str}"
            f"   | annotations triad: {sm.get('full_annotations_count', 0)}/{report['tool_count']}"
            f"   | strict schemas: {sm.get('strict_schema_count', 0)}/{report['tool_count']}"
            f"   | desc avg/max: {sm.get('avg_desc_chars', 0)}/{sm.get('max_desc_chars', 0)} chars"
        )
    itok = report.get("instructions_tokens")
    if itok is not None:
        out.append(f"  server instructions: {'~' + format(itok, ',') + ' tokens' if itok else 'MISSING'}")
    heaviest = list(report["per_tool_tax"].items())[:5]
    out.append("  heaviest definitions: " + ", ".join(f"{n} (~{t})" for n, t in heaviest))
    out.append("")
    counts = {"high": 0, "warn": 0, "info": 0}
    for f in report["findings"]:
        counts[f["severity"]] += 1
    summary = f"  findings: {counts['high']} high, {counts['warn']} warn, {counts['info']} info"
    if report.get("suppressed"):
        summary += f" ({report['suppressed']} suppressed by config)"
    out.append(summary)
    shown_info = 0
    for f in report["findings"]:
        if f["severity"] == "info":
            shown_info += 1
            if shown_info > 3:
                continue
        marker = {"high": "✖", "warn": "▲", "info": "·"}[f["severity"]]
        out.append(f"  {marker} [{f['rule']}] {f['tool']}: {f['message']}")
    hidden = max(0, counts["info"] - 3)
    if hidden:
        out.append(f"  · … {hidden} more info-level findings (use --json for all)")
    out.append("")
    return "\n".join(out)


def load_manifest_file(path: str):
    with open(path, "rb") as fh:
        raw_bytes = fh.read()
    data = json.loads(raw_bytes.decode("utf-8"))
    if isinstance(data, list):
        return {"tools": data}, len(raw_bytes)
    if "tools" in data:
        # extended manifest keeps instructions/serverInfo if present
        return data, len(raw_bytes)
    if "result" in data and "tools" in data["result"]:
        return data["result"], len(raw_bytes)
    raise ValueError(f"{path}: unrecognized format")


def main(argv):
    args = list(argv)
    as_json = "--json" in args
    if as_json:
        args.remove("--json")
    price = DEFAULT_PRICE_PER_MTOK
    if "--price" in args:
        i = args.index("--price")
        price = float(args[i + 1])
        del args[i:i + 2]
    fail_on = "high"
    if "--fail-on" in args:
        i = args.index("--fail-on")
        fail_on = args[i + 1]
        del args[i:i + 2]
        if fail_on not in ("high", "warn"):
            print(f"--fail-on must be 'high' or 'warn', got {fail_on!r}")
            return 2
    config_path = None
    if "--config" in args:
        i = args.index("--config")
        config_path = args[i + 1]
        del args[i:i + 2]
    elif os.path.exists(".mcplintrc"):
        config_path = ".mcplintrc"
    cfg = load_config(config_path)

    if not args:
        print(__doc__)
        return 2

    reports = []
    mode, rest = args[0], args[1:]
    if mode == "stdio":
        if rest and rest[0] == "--":
            rest = rest[1:]
        manifest = fetch_manifest_stdio(rest)
        reports.append(apply_config(lint_server(" ".join(rest), manifest), cfg))
    elif mode == "http":
        http_headers = {}
        timeout_s = 30.0
        urls = []
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--header":
                hdr = rest[i + 1]
                if ":" not in hdr:
                    print(f"--header must be 'Name: Value', got {hdr!r}")
                    return 2
                k, v = hdr.split(":", 1)
                http_headers[k.strip()] = v.strip()
                i += 2
            elif tok == "--timeout":
                timeout_s = float(rest[i + 1])
                i += 2
            else:
                urls.append(tok)
                i += 1
        if not urls:
            print("http mode requires a URL")
            return 2
        for url in urls:
            manifest = fetch_manifest_http(url, headers=http_headers, timeout_s=timeout_s)
            reports.append(apply_config(lint_server(url, manifest), cfg))
    elif mode == "file":
        for path in rest:
            manifest, raw_bytes = load_manifest_file(path)
            reports.append(apply_config(lint_server(path, manifest, raw_json_bytes=raw_bytes), cfg))
    else:
        print(f"unknown mode: {mode}\n{__doc__}")
        return 2

    if as_json:
        print(json.dumps(reports, indent=2))
    else:
        for r in reports:
            print(render_report(r, price))
    worst = min(
        (SEVERITY_ORDER[f["severity"]] for r in reports for f in r["findings"]),
        default=2,
    )
    threshold = SEVERITY_ORDER[fail_on]
    return 1 if worst <= threshold else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
