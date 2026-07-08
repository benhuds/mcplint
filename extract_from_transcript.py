#!/usr/bin/env python3
"""
extract_from_transcript.py — harvest MCP tool schemas from a Claude Code
session transcript (JSONL) into mcplint-compatible tools.json corpora.

Tool schemas appear in transcripts when deferred tools are loaded via
ToolSearch, as <function>{...}</function> blocks. Groups tools by server
prefix (mcp__<server>__<tool>) and writes one corpus file per server.

Usage: extract_from_transcript.py <transcript.jsonl> [outdir]
"""

import json
import re
import sys
from pathlib import Path

FUNC_RE = re.compile(r"<function>(\{.*?\})</function>", re.S)


def main(path: str, outdir: str = "corpus"):
    text = Path(path).read_text()
    servers = {}
    seen = set()
    for m in FUNC_RE.finditer(text):
        raw = m.group(1)
        try:
            fn = json.loads(raw)
        except json.JSONDecodeError:
            # transcript JSON-escapes content inside message strings; try unescaping
            try:
                fn = json.loads(raw.encode().decode("unicode_escape"))
            except Exception:
                continue
        name = fn.get("name", "")
        if name in seen:
            continue
        seen.add(name)
        mm = re.match(r"mcp__([A-Za-z0-9_-]+)__(.+)", name)
        server, short = (mm.group(1), mm.group(2)) if mm else ("builtin", name)
        servers.setdefault(server, []).append(
            {
                "name": short,
                "description": fn.get("description", ""),
                "inputSchema": fn.get("parameters", {}),
            }
        )

    out = Path(outdir)
    out.mkdir(exist_ok=True)
    for server, tools in servers.items():
        dest = out / f"{server}.tools.json"
        dest.write_text(json.dumps({"tools": tools}, indent=1))
        print(f"{dest}: {len(tools)} tools")


if __name__ == "__main__":
    main(*sys.argv[1:])
