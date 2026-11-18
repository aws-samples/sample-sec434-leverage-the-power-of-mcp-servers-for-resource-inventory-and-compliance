"""Operator-attested approval tokens.

Why this exists: with MCP protocol 2026-07-28, a server can no longer open a back-channel to the
client mid-tool-call, so `ctx.elicit` is not available from every host (the Strands MCPClient
negotiates 2026-07-28). The human decision therefore travels *in* the tool call — but attached by
the agent harness, not by the model:

    model calls   posture_request_approval(plan_id=...)
    harness hook  asks the human at the terminal, adds approval_token=HMAC(secret, plan, decision)
    server        verifies the token with the secret it received at spawn time

The model never sees the secret, so a token it invents fails verification and is logged as forged.
The secret is per-process, random, and passed to the server as POSTURE_APPROVAL_SECRET.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from dataclasses import dataclass

ENV_SECRET = "POSTURE_APPROVAL_SECRET"  # nosec B105  (the env var's NAME; the value is random per run)
_MAX_AGE_S = 600


@dataclass(frozen=True)
class Decision:
    plan_id: str
    approved: bool
    actor: str
    note: str = ""


def new_secret() -> str:
    return secrets.token_hex(32)


def _sig(secret: str, plan_id: str, decision: str, ts: str, actor: str) -> str:
    msg = "\n".join([plan_id, decision, ts, actor]).encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def make_token(secret: str, plan_id: str, approved: bool, actor: str, note: str = "") -> str:
    decision = "approve" if approved else "deny"
    ts = str(int(time.time()))
    actor = actor.replace("|", "/")
    note = note.replace("|", "/")
    return "|".join(
        [plan_id, decision, ts, actor, note, _sig(secret, plan_id, decision, ts, actor)]
    )


def verify_token(secret: str | None, token: str, expected_plan_id: str) -> Decision | None:
    """Return the Decision if the token is authentic, fresh, and for this plan; else None."""
    if not secret:
        return None
    try:
        plan_id, decision, ts, actor, note, sig = token.split("|", 5)
    except ValueError:
        return None
    if plan_id != expected_plan_id or decision not in ("approve", "deny"):
        return None
    if not hmac.compare_digest(sig, _sig(secret, plan_id, decision, ts, actor)):
        return None
    try:
        if abs(time.time() - int(ts)) > _MAX_AGE_S:
            return None
    except ValueError:
        return None
    return Decision(plan_id=plan_id, approved=decision == "approve", actor=actor, note=note)


def secret_from_env() -> str | None:
    return os.environ.get(ENV_SECRET) or None
