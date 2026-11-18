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
from collections.abc import Awaitable, Callable

from mcp import StdioServerParameters, types
from mcp.client.stdio import stdio_client
from strands.tools.mcp import MCPClient

AWS_MCP_ENDPOINT = os.environ.get("AWS_MCP_ENDPOINT", "https://aws-mcp.us-east-1.api.aws/mcp")

ElicitHandler = Callable[[types.ElicitRequestParams], Awaitable[types.ElicitResult]]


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
    allow_write: bool,
    policy_pack: str | None,
    region: str,
    profile: str | None,
    on_elicit: ElicitHandler,
    approval_secret: str | None = None,
    mode: str = "reactive",
) -> MCPClient:
    """Our posture server as a child process of the agent, inheriting the operator's creds.

    `approval_secret` is shared with the server so it can verify approval tokens attached by the
    agent's ApprovalGate hook (see agent/hooks.py). Elicitation is also wired for hosts that
    support server-initiated requests. `mode` (reactive|proactive) selects which posture tools the
    server registers — proactive adds evaluate_proposed.
    """
    env = {**os.environ, "AWS_REGION": region, "POSTURE_MODE": mode}
    if profile:
        # The server must run as the SAME identity the agent chose. botocore reads
        # AWS_DEFAULT_PROFILE before AWS_PROFILE, so an inherited AWS_DEFAULT_PROFILE would
        # silently point the server at another profile. Found live 2026-10-29.
        env["AWS_PROFILE"] = profile
        env.pop("AWS_DEFAULT_PROFILE", None)
    if allow_write:
        env["POSTURE_ALLOW_WRITE"] = "1"
    else:
        env.pop("POSTURE_ALLOW_WRITE", None)
    if policy_pack:
        env["POSTURE_POLICY_PACK"] = policy_pack
    if approval_secret:
        env["POSTURE_APPROVAL_SECRET"] = approval_secret
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "posture_mcp.server"], env=env
    )

    async def _elicitation_callback(context, params_: types.ElicitRequestParams):
        return await on_elicit(params_)

    return MCPClient(
        lambda: stdio_client(params),
        prefix="posture",
        elicitation_callback=_elicitation_callback,
    )
