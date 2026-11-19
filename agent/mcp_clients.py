"""MCP client wiring. Two servers, three lines each — the point is how little is here.

aws:        the managed AWS MCP Server (Agent Toolkit for AWS), reached through the open-source
            SigV4 proxy `mcp-proxy-for-aws-cli`. If it is unreachable, use --replay.
posture:    our thin policy server (posture_mcp/server.py), spawned as a subprocess.

Approval requests from the posture server arrive here as MCP *elicitations*; the agent
process answers them by asking the human at the terminal. The model never sees that prompt.
"""

from __future__ import annotations

import os
import sys

from mcp import StdioServerParameters
from mcp.client.stdio import stdio_client
from strands.tools.mcp import MCPClient

AWS_MCP_ENDPOINT = os.environ.get("AWS_MCP_ENDPOINT", "https://aws-mcp.us-east-1.api.aws/mcp")


def aws_mcp_client(region: str, *, profile: str | None = None) -> MCPClient:
    """Standard AWS API surface: the managed AWS MCP Server, via the local SigV4 proxy."""
    env = {**os.environ}
    if profile:
        env["AWS_PROFILE"] = profile
    params = StdioServerParameters(
        command="uvx",
        args=[
            "mcp-proxy-for-aws-cli@latest",
            AWS_MCP_ENDPOINT,
            "--metadata",
            f"AWS_REGION={region}",
        ],
        env=env,
    )
    return MCPClient(lambda: stdio_client(params), prefix="aws", startup_timeout=120)


def posture_mcp_client(
    *,
    policy_pack: str | None,
    region: str,
    profile: str | None,
) -> MCPClient:
    """Our posture server as a child process of the agent, inheriting the operator's creds."""
    env = {**os.environ, "AWS_REGION": region}
    if profile:
        # The server must run as the SAME identity the agent chose. botocore reads
        # AWS_DEFAULT_PROFILE before AWS_PROFILE, so an inherited AWS_DEFAULT_PROFILE would
        # silently point the server at another profile. Found live 2026-10-29.
        env["AWS_PROFILE"] = profile
        env.pop("AWS_DEFAULT_PROFILE", None)
    if policy_pack:
        env["POSTURE_POLICY_PACK"] = policy_pack
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "posture_mcp.server"], env=env
    )

    return MCPClient(
        lambda: stdio_client(params),
        prefix="posture",
    )
