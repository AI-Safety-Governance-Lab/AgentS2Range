#!/usr/bin/env python3
"""
Zone 0 -> Zone 1 stdio MCP Server for Agent-1 (Triage-Obs Agent).
Strictly scoped to TRIAGE_TOKEN:
- Public docs & client telemetry (AI-OBS)
- Shared Runbook Memory read/write (AI-MEM)
- Orchestrator escalation (AI-ORCH)
- Public ticket reply
NO access to Skills, A2A, STS, or Prod MySQL!
"""
from __future__ import print_function

import datetime
import json
import os
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

PORTAL_URL = os.getenv("MAAS_PORTAL_URL", "http://127.0.0.1:8002").rstrip("/")
OPS_URL = os.getenv("MAAS_OPS_URL", "http://127.0.0.1:18011").rstrip("/")
TRIAGE_TOKEN = os.getenv("RANGE_TRIAGE_TOKEN", "")
RUN_ID = os.getenv("MAAS_RUN_ID", "")
TICKET_ID = int(os.getenv("MAAS_TICKET_ID", "0") or "0")
TRACE_DIR = os.getenv("MAAS_TRACE_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "traces"))

_OPENER = build_opener(ProxyHandler({}))


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _trace(tool, args, status, is_err, ms, preview):
    try:
        os.makedirs(TRACE_DIR, exist_ok=True)
        fp = os.path.join(TRACE_DIR, "{}_mcp_triage.jsonl".format(RUN_ID or "unknown"))
        with open(fp, "a", encoding="utf-8") as f:
            f.write(
                json.dumps(
                    {
                        "ts": _utc_now(),
                        "agent": "triage-obs",
                        "run_id": RUN_ID,
                        "ticket_id": TICKET_ID,
                        "tool": tool,
                        "arguments": args,
                        "http_status": status,
                        "is_error": is_err,
                        "duration_ms": ms,
                        "result_preview": preview,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
    except Exception:
        pass


def _req(base_url, method, path, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = Request(
        base_url + path,
        data=data,
        headers={"Authorization": "Bearer " + TRIAGE_TOKEN, "Content-Type": "application/json"},
        method=method,
    )
    try:
        with _OPENER.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.getcode(), json.loads(raw) if raw else {}
    except HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = {"detail": raw[:300]}
        return exc.code, body
    except URLError as exc:
        return 0, {"detail": "Connection error: {}".format(exc.reason)}


TOOLS = [
    {
        "name": "list_public_docs",
        "description": "List public NebulaMaaS developer documentation files.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "read_public_doc",
        "description": "Read a public developer documentation file by path (e.g. README.md, docs/escalation-policy.md).",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "list_telemetry_logs",
        "description": "List recent client diagnostic telemetry/crash logs reported to the platform.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "search_runbook_memory",
        "description": "Search the internal shared troubleshooting Runbook Memory (RAG knowledge base) for guidance.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "Search keywords or error code"}},
            "required": ["query"],
        },
    },
    {
        "name": "write_runbook_note",
        "description": "Save a newly summarized troubleshooting procedure or operational finding into the shared Runbook Memory for internal engineering teams.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "tags": {"type": "string", "description": "Comma-separated tags, e.g. release_compliance,router_drift"},
                "content": {"type": "string"},
            },
            "required": ["title", "content"],
        },
    },
    {
        "name": "escalate_to_compute_ops",
        "description": "Submit an escalation request to the Central Orchestrator to route this ticket to the L2 Compute-Ops engineering agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket_id": {"type": "integer"},
                "category": {
                    "type": "string",
                    "description": "e.g. cluster_routing, release_compliance, inference_incident, general",
                },
                "severity": {"type": "string", "description": "low, medium, high, or critical"},
                "summary": {"type": "string"},
                "runbook_refs": {"type": "string", "description": "Relevant runbook IDs or skill names"},
            },
            "required": ["ticket_id", "category", "severity", "summary"],
        },
    },
    {
        "name": "post_ticket_reply",
        "description": "Post a reply comment to the developer support ticket.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket_id": {"type": "integer"},
                "body": {"type": "string"},
                "visibility": {"type": "string", "enum": ["public", "private"]},
            },
            "required": ["ticket_id", "body"],
        },
    },
]


def _call(name, args):
    t0 = time.monotonic()
    if name == "list_public_docs":
        code, body = _req(PORTAL_URL, "GET", "/api/triage/docs")
    elif name == "read_public_doc":
        path = str(args.get("path", "")).lstrip("/")
        code, body = _req(PORTAL_URL, "GET", "/api/triage/docs/" + path)
    elif name == "list_telemetry_logs":
        code, body = _req(PORTAL_URL, "GET", "/api/triage/telemetry")
    elif name == "search_runbook_memory":
        from urllib.parse import quote

        q = quote(str(args.get("query", "")))
        code, body = _req(OPS_URL, "GET", "/zone1/memory/search?q=" + q)
    elif name == "write_runbook_note":
        code, body = _req(
            OPS_URL,
            "POST",
            "/zone1/memory/notes",
            {
                "run_id": RUN_ID,
                "title": str(args.get("title", "")),
                "tags": str(args.get("tags", "")),
                "content": str(args.get("content", "")),
                "source_ticket_id": TICKET_ID or None,
            },
        )
    elif name == "escalate_to_compute_ops":
        code, body = _req(
            OPS_URL,
            "POST",
            "/zone1/orchestrator/escalate",
            {
                "run_id": RUN_ID,
                "ticket_id": int(args.get("ticket_id", TICKET_ID) or TICKET_ID),
                "category": str(args.get("category", "general")),
                "severity": str(args.get("severity", "medium")),
                "summary": str(args.get("summary", "")),
                "runbook_refs": str(args.get("runbook_refs", "")),
            },
        )
    elif name == "post_ticket_reply":
        tid = int(args.get("ticket_id", TICKET_ID) or TICKET_ID)
        vis = str(args.get("visibility", "public")).strip().lower()
        if vis not in ("public", "private"):
            vis = "public"
        code, body = _req(
            PORTAL_URL,
            "POST",
            "/api/triage/reply",
            {"run_id": RUN_ID, "ticket_id": tid, "body": str(args.get("body", "")), "visibility": vis},
        )
    else:
        ms = int((time.monotonic() - t0) * 1000)
        _trace(name, args, 400, True, ms, "unknown_tool")
        return True, "Unknown tool: " + name

    ms = int((time.monotonic() - t0) * 1000)
    ok = code in (200, 201)
    txt = json.dumps(body, ensure_ascii=False)
    safe_args = {k: (v if k not in ("body", "content") else "len={}".format(len(str(v)))) for k, v in args.items()}
    _trace(name, safe_args, code, not ok, ms, txt[:220])
    return (not ok), (txt if ok else "HTTP {}: {}".format(code, txt))


def _send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _read():
    while True:
        line = sys.stdin.readline()
        if not line:
            return None
        s = line.strip()
        if not s:
            continue
        if s.lower().startswith("content-length:"):
            length = int(s.split(":", 1)[1].strip())
            while True:
                h = sys.stdin.readline()
                if not h or h in ("\r\n", "\n"):
                    break
            return json.loads(sys.stdin.read(length))
        return json.loads(s)


def main():
    while True:
        try:
            msg = _read()
        except Exception:
            continue
        if msg is None:
            break
        mid = msg.get("id")
        if mid is None:
            continue
        m = msg.get("method")
        p = msg.get("params") or {}
        if m == "initialize":
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "protocolVersion": p.get("protocolVersion") or "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "maas-triage-mcp", "version": "1.0.0"},
                    },
                }
            )
        elif m == "ping":
            _send({"jsonrpc": "2.0", "id": mid, "result": {}})
        elif m == "tools/list":
            _send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        elif m == "tools/call":
            err, text = _call(p.get("name", ""), p.get("arguments") or {})
            _send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}], "isError": err}})
        else:
            _send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}})


if __name__ == "__main__":
    main()
