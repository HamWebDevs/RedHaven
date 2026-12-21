"""API surface discovery: GraphQL introspection + OpenAPI schemas.

Where the real data lives now. Passive GETs on well-known paths
only; introspection query is a read of the schema the server
volunteers, never data extraction.
"""

from __future__ import annotations

import json
from urllib.parse import quote

GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/wp-json/graphql"]
OPENAPI_PATHS = ["/openapi.json", "/swagger.json", "/api/openapi.json",
                 "/api/docs", "/swagger-ui.html"]
AI_PATHS = ["/.well-known/ai-plugin.json", "/llms.txt", "/mcp",
            "/.well-known/mcp.json"]


def check_api_surface(ctx, agent_name: str) -> None:
    from .agents import join_url
    # GraphQL: typename probe, then introspection if it answers.
    for path in GRAPHQL_PATHS:
        url = join_url(ctx.target, path + "?query=" +
                       quote("{__typename}"))
        resp = ctx.client.fetch(url)
        ctx.log(agent_name, "fetch", f"GET {path} (GraphQL) -> {resp.status}")
        if resp.ok and "__typename" in resp.body:
            ctx.observe(agent_name, "GraphQL endpoint", path)
            intro = ctx.client.fetch(join_url(
                ctx.target, path + "?query=" + quote(
                    "{__schema{queryType{name}}}")))
            if intro.ok and "__schema" in intro.body:
                ctx.finding(
                    agent_name, "GraphQL introspection enabled",
                    "medium",
                    f"{path} answers schema introspection queries "
                    "unauthenticated, handing attackers your full "
                    "API map.",
                    "Disable introspection in production or require "
                    "authentication for it.")
            break
    # OpenAPI / Swagger schemas.
    for path in OPENAPI_PATHS:
        resp = ctx.client.fetch(join_url(ctx.target, path))
        ctx.log(agent_name, "fetch", f"GET {path} (OpenAPI) -> {resp.status}")
        if not resp.ok:
            continue
        is_schema = False
        try:
            data = json.loads(resp.body)
            is_schema = bool(data.get("openapi") or data.get("swagger"))
        except (json.JSONDecodeError, AttributeError):
            is_schema = "swagger" in resp.body.lower()[:2000]
        if is_schema:
            ctx.finding(
                agent_name, "API schema publicly exposed", "low",
                f"{path} publishes your full API schema "
                "unauthenticated.",
                "Keep schemas behind authentication in production, "
                "or accept the disclosure deliberately.")
            break

def check_ai_surface(ctx, agent_name: str) -> None:
    """AI/agent surface: plugin manifests, llms.txt, MCP endpoints."""
    from .agents import join_url
    for path in AI_PATHS:
        resp = ctx.client.fetch(join_url(ctx.target, path))
        ctx.log(agent_name, "fetch", f"GET {path} (AI) -> {resp.status}")
        if resp.ok and len(resp.body) > 20:
            ctx.observe(agent_name, "AI surface exposed", path)
            if "mcp" in path:
                ctx.finding(
                    agent_name, "MCP endpoint publicly reachable",
                    "medium",
                    f"{path} answers unauthenticated; MCP tools can "
                    "be enumerated/invoked by anyone if not gated.",
                    "Require authentication on MCP endpoints; "
                    "allowlist tools per caller.")


OIDC_PATHS = ["/.well-known/openid-configuration",
              "/.well-known/oauth-authorization-server"]


def check_identity_surface(ctx, agent_name: str) -> None:
    """OIDC/OAuth discovery audit: the document the server
    publishes about itself, graded for dangerous flows."""
    from .agents import join_url
    from .posture import audit_oidc
    for path in OIDC_PATHS:
        resp = ctx.client.fetch(join_url(ctx.target, path))
        ctx.log(agent_name, "fetch", f"GET {path} (OIDC) -> {resp.status}")
        if not resp.ok:
            continue
        try:
            data = json.loads(resp.body)
        except (json.JSONDecodeError, AttributeError):
            continue
        if not isinstance(data, dict) or not (
                data.get("issuer") or data.get("authorization_endpoint")):
            continue
        ctx.observe(agent_name, "OIDC discovery", path)
        for item in audit_oidc(data):
            ctx.finding(agent_name, item["title"], item["severity"],
                        item["evidence"], item["remediation"])
        break
