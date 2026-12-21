"""MCP server (stdio, JSON-RPC 2.0) so coding agents can drive Redhaven.

Tools enforce exactly the same scope/authorisation rules as the CLI and web
workspace: a calling agent cannot widen scope, skip authorisation, or run
active probes without passing approve_active=true for that call.

Run:  python -m redhaven mcp
Register with a coding agent, e.g.:
  claude mcp add redhaven -- python -m redhaven mcp
  codex  mcp add redhaven -- python -m redhaven mcp
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .agents import AGENT_ROSTER
from .diff import compare_results
from .orchestrator import Orchestrator
from .scope import Scope, ScopeError
from .store import EngagementStore

TOOLS = [
    {
        "name": "redhaven_agents",
        "description": "List Redhaven's specialist agents and their roles.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "redhaven_plan",
        "description": "Build the operation plan for an allowlisted target "
                       "without sending any traffic.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope_path": {"type": "string"},
                "target": {"type": "string"},
                "mode": {"type": "string", "enum": ["passive", "active"],
                         "default": "passive"},
                "objectives": {"type": "array",
                               "items": {"type": "string"},
                               "description": "Objective ids to run; "
                                              "dependencies and analysis "
                                              "are included."},
            },
            "required": ["scope_path", "target"],
        },
    },
    {
        "name": "redhaven_scan",
        "description": "Run an authorised engagement against an allowlisted "
                       "target and return findings, score and audit log. "
                       "Active mode requires approve_active=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope_path": {"type": "string"},
                "target": {"type": "string"},
                "mode": {"type": "string", "enum": ["passive", "active"],
                         "default": "passive"},
                "approve_active": {"type": "boolean", "default": False},
                "objectives": {"type": "array",
                               "items": {"type": "string"},
                               "description": "Objective ids to run; "
                                              "dependencies and analysis "
                                              "are included."},
                "db_path": {"type": "string", "default": "redhaven.db"},
            },
            "required": ["scope_path", "target"],
        },
    },
    {
        "name": "redhaven_templates",
        "description": "List built-in check templates (GET-only, "
                       "scope-enforced).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "redhaven_fixpack",
        "description": "Generate concrete fixes for a stored "
                       "engagement's findings (fix-it loop).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "engagement_id": {"type": "integer"},
                "db_path": {"type": "string", "default": "redhaven.db"},
                "out_dir": {"type": "string", "default": "fix-pack"},
            },
            "required": ["engagement_id"],
        },
    },
    {
        "name": "redhaven_history",
        "description": "List stored engagements from the SQLite history.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {"type": "string", "default": "redhaven.db"},
                "limit": {"type": "integer", "default": 20},
            },
        },
    },
]


def call_tool(name: str, arguments: dict[str, Any]) -> dict:
    """Execute one tool; returns a JSON-serialisable result payload."""
    if name == "redhaven_agents":
        return {"agents": [{"name": cls.name, "role": cls.role}
                           for cls in AGENT_ROSTER],
                "version": __version__}
    if name == "redhaven_plan":
        scope = Scope.load(arguments["scope_path"])
        orchestrator = Orchestrator(scope)
        selected = arguments.get("objectives") or None
        plan = orchestrator.plan(
            arguments["target"], arguments.get("mode", "passive"), selected)
        objectives = orchestrator.objectives(
            arguments["target"], arguments.get("mode", "passive"), selected)
        return {"engagement": scope.name, "target": arguments["target"],
                "plan": [step.to_dict() for step in plan],
                "objectives": [o.to_dict() for o in objectives]}
    if name == "redhaven_scan":
        scope = Scope.load(arguments["scope_path"])
        result = Orchestrator(scope).run(
            arguments["target"],
            mode=arguments.get("mode", "passive"),
            approve_active=bool(arguments.get("approve_active", False)),
            objectives=arguments.get("objectives") or None)
        db_path = arguments.get("db_path", "redhaven.db")
        if db_path:
            store = EngagementStore(db_path)
            previous = store.latest_for_target(arguments["target"])
            if previous:
                result.summary["diff_vs_previous"] = compare_results(
                    previous, result.to_dict())
            result.summary["engagement_id"] = store.save(result)
            store.close()
        return result.to_dict()
    if name == "redhaven_templates":
        from .templates import builtin_templates
        return {"templates": builtin_templates()}
    if name == "redhaven_fixpack":
        from types import SimpleNamespace
        from .fixes import write_fixpack
        store = EngagementStore(arguments.get("db_path", "redhaven.db"))
        data = store.get(int(arguments["engagement_id"]))
        store.close()
        if not data:
            raise ValueError("engagement not found")
        result = SimpleNamespace(
            target=data.get("target", ""),
            findings=[SimpleNamespace(**f)
                      for f in data.get("findings", [])])
        written = write_fixpack(
            result, arguments.get("out_dir", "fix-pack"))
        return {"written": written}
    if name == "redhaven_history":
        store = EngagementStore(arguments.get("db_path", "redhaven.db"))
        rows = store.list(limit=int(arguments.get("limit", 20)))
        store.close()
        return {"engagements": rows}
    raise ValueError(f"Unknown tool: {name}")


def handle_message(message: dict) -> dict | None:
    """Handle one JSON-RPC message; None means 'no reply' (notification)."""
    method = message.get("method", "")
    msg_id = message.get("id")
    params = message.get("params") or {}

    def reply(result: Any) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def error(code: int, text: str) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": code, "message": text}}

    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        return reply({
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "redhaven", "version": __version__},
        })
    if method == "ping":
        return reply({})
    if method == "tools/list":
        return reply({"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        try:
            payload = call_tool(name, arguments)
        except (ScopeError, FileNotFoundError, KeyError, ValueError) as exc:
            return reply({
                "content": [{"type": "text", "text": f"Refused/error: {exc}"}],
                "isError": True,
            })
        return reply({
            "content": [{"type": "text",
                         "text": json.dumps(payload, indent=2)}],
            "isError": False,
        })
    if msg_id is None:
        return None
    return error(-32601, f"Method not found: {method}")


def serve_stdio(stdin: TextIO | None = None,
                stdout: TextIO | None = None) -> None:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle_message(message)
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()
