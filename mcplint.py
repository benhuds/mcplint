#!/usr/bin/env python3
"""
mcplint — a static linter for MCP servers.

Analyzes what an MCP server DECLARES — tool definitions, annotations, and
server instructions — for context-window cost, agent-loop amplification, and
agent-ergonomics defects, WITHOUT executing any tools. Every rule is grounded
in the MCP spec or published tool-design guidance (see README).

Usage:
    mcplint.py stdio [opts] -- <command to launch MCP server over stdio>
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
         i.e. stdio mode or an extended tools file)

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

VERSION = "0.2.0"

# Reference input price used for $ projections (configurable via --price).
DEFAULT_PRICE_PER_MTOK = 3.00  # USD per million input tokens

SEVERITY_ORDER = {"high": 0, "warn": 1, "info": 2}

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


def norm_name(name: str) -> str:
    """camelCase/kebab-case → snake_case so name-pattern rules see word
    boundaries regardless of the server's naming convention."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).replace("-", "_").lower()


def lint_tool(tool: dict) -> list:
    findings = []
    name = tool.get("name", "<unnamed>")
    nname = norm_name(name)  # for name-pattern rules only
    desc = tool.get("description") or ""
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {}
    ann = tool.get("annotations") or {}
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
    if len(desc.strip()) < 10:
        add("DSC01", "warn", "missing or trivial description — agents will guess, then retry (each retry re-pays the whole context)")

    # DSC03: verbose description
    dtok = estimate_tokens(desc)
    if dtok > 300:
        add("DSC03", "high", f"description is ~{dtok} tokens — move detail to param descriptions or docs")
    elif dtok > 150:
        add("DSC03", "warn", f"description is ~{dtok} tokens")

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


def lint_server(server_name: str, manifest: dict) -> dict:
    tools = manifest.get("tools") or []
    findings = []
    per_tool_tax = {t.get("name", f"tool{i}"): tool_context_tax(t) for i, t in enumerate(tools)}
    total_tax = sum(per_tool_tax.values())

    def add(rule, severity, msg, tool="*"):
        findings.append({"rule": rule, "severity": severity, "tool": tool, "message": msg})

    # CTX01: total context tax
    sev = "high" if total_tax > 8000 else "warn" if total_tax > 3000 else "info"
    add("CTX01", sev, f"tool definitions inject ~{total_tax} tokens per turn on "
        "clients that load tools eagerly (most do; some defer — see docs)")

    # CTX02: tool count
    n = len(tools)
    if n > 40:
        add("CTX02", "high", f"{n} tools — tool-selection accuracy degrades and tax compounds; split or defer-load")
    elif n > 20:
        add("CTX02", "warn", f"{n} tools exposed — consider splitting or deferred loading")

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
            "destructiveHint/idempotentHint) — hosts can't distinguish safe "
            "reads from writes for permissioning")

    # SRV01/SRV02: server instructions (only when knowable — stdio or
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
        elif instructions_tokens > 1200:
            add("SRV02", "high",
                f"server instructions are ~{instructions_tokens} tokens — "
                "this is a standing per-conversation tax; keep to when-to-use "
                "guidance and move detail into tool descriptions")
        elif instructions_tokens > 500:
            add("SRV02", "warn",
                f"server instructions are ~{instructions_tokens} tokens — "
                "keep to when-to-use guidance")

    for t in tools:
        findings.extend(lint_tool(t))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["rule"]))
    return {
        "server": server_name,
        "mcplint_version": VERSION,
        "tool_count": len(tools),
        "context_tax_tokens": total_tax,
        "instructions_tokens": instructions_tokens,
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
        # f["tool"] may be a comma-joined group (DUP01)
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


# ---------------------------------------------------------------- reporting


def render_report(report: dict, price_per_mtok: float) -> str:
    out = []
    tax = report["context_tax_tokens"]
    cost_1k_turns = tax * 1000 * price_per_mtok / 1_000_000
    out.append(f"═══ {report['server']} ═══")
    line = (f"  tools: {report['tool_count']}   context tax: ~{tax:,} tokens/turn"
            f"   ≈ ${cost_1k_turns:,.2f} per 1,000 agent turns (input @ ${price_per_mtok}/MTok)")
    out.append(line)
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


def load_manifest_file(path: str) -> dict:
    with open(path) as fh:
        data = json.load(fh)
    if isinstance(data, list):
        return {"tools": data}
    if "tools" in data:
        # extended manifest keeps instructions/serverInfo if present
        return data
    if "result" in data and "tools" in data["result"]:
        return data["result"]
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
    elif mode == "file":
        for path in rest:
            reports.append(apply_config(lint_server(path, load_manifest_file(path)), cfg))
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
