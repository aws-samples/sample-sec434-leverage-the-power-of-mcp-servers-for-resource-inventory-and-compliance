"""MCP client wiring. Two servers, three lines each — the point is how little is here.

aws:        the managed AWS MCP Server (Agent Toolkit for AWS), reached through the open-source
            SigV4 proxy `mcp-proxy-for-aws-cli`. If it is unreachable, use --replay.
posture:    our thin policy server (posture_mcp/server.py), spawned as a subprocess.

Approval requests from the posture server arrive here as MCP *elicitations*; the agent
process answers them by asking the human at the terminal. The model never sees that prompt.
"""

from __future__ import annotations

import os

from mcp import StdioServerParameters
from mcp.client.stdio import stdio_client
from strands.tools.mcp import MCPClient

AWS_MCP_ENDPOINT = os.environ.get("AWS_MCP_ENDPOINT", "https://aws-mcp.us-east-1.api.aws/mcp")


def aws_mcp_client(region: str, *, profile: str | None = None) -> MCPClient:
    """Standard AWS API surface: the managed AWS MCP Server, via the local SigV4 proxy."""
    raise NotImplementedError("TODO live-build: aws_mcp_client")
