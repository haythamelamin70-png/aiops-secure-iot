"""Local-only MCP tools for authorised operators. Run through SSH/docker exec -i.

The transport is stdio: no listener or public network endpoint. Only bounded data
and curated references, no credentials, actions, shell or arbitrary database access.
"""
from typing import Literal

from mcp.server.fastmcp import FastMCP

from .agents import intelligence
from . import iot_discovery
from .database import session_scope
from .workspace import _snapshot

mcp = FastMCP("AIOps read-only evidence")


@mcp.tool()
def fleet_evidence() -> dict:
    """Current warehouse aggregate counts and reporting status."""
    with session_scope() as db:
        return _snapshot(db)


@mcp.tool()
def historical_evidence() -> dict:
    """Bounded validated snapshots and trends for the previous 30 days."""
    with session_scope() as db:
        return intelligence.memory(db)


@mcp.tool()
def retrieve_knowledge(query: str, domain: Literal["warehouse", "manufacturing", "data_center"] = "warehouse") -> dict:
    """Retrieve curated safety-aware reference cards, not operating instructions."""
    return {"references": intelligence.retrieve(query[:600], domain)}


@mcp.tool()
def iot_detection_evidence() -> dict:
    """Aggregate passive discovery, registered-device and gateway coverage; no raw identifiers."""
    with session_scope() as db:
        return iot_discovery.summary(db)


if __name__ == "__main__":
    mcp.run(transport="stdio")
