"""Strands hooks — the agent-side guardrails. Three concerns, three small classes.

ToolAllowList   The model only gets to call tools we name. Not a prompt instruction; a hook that
                cancels the call before it reaches the server. (Strands: BeforeToolCallEvent.)

WriteGate       Inspects what the model is about to ask the *AWS* server to do. In read-only mode
                anything that is not a Describe/Get/List/Select/BatchGet call is cancelled with a
                message the model can read and explain. Defense in depth: the posture server
                has its own gate, and IAM on the role is the real boundary underneath both.

ReplayCache     Records every tool result to replay/<session>.jsonl; with --replay, serves the
                recorded result instead of calling the tool. Insurance against model
                nondeterminism on stage, and a legitimate test fixture generator.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import time
from collections.abc import AsyncGenerator, Callable
from pathlib import Path
from typing import Any

from strands.hooks import AfterToolCallEvent, BeforeToolCallEvent, HookProvider, HookRegistry
from strands.types.tools import AgentTool, ToolResult, ToolSpec, ToolUse

from posture_mcp import approval

# --------------------------------------------------------------------------- allow-list

# Tool names served by the managed AWS MCP Server (MCP `tools/list` is the live source of truth):
# https://docs.aws.amazon.com/agent-toolkit/latest/userguide/understanding-mcp-server-tools.html
DEFAULT_ALLOWED = [
    "aws_aws___run_script",  # the managed server's API executor
    "aws_aws___get_tasks",
    "aws_aws___list_regions",
    "aws_aws___search_documentation",
    "aws_aws___read_documentation",
    "posture_*",
]


class ToolAllowList(HookProvider):
    def __init__(self, patterns: list[str] | None = None):
        self.patterns = patterns or DEFAULT_ALLOWED
        self.denied: list[str] = []

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeToolCallEvent, self._before)

    def _before(self, event: BeforeToolCallEvent) -> None:
        name = event.tool_use["name"]
        if not any(fnmatch.fnmatch(name, p) for p in self.patterns):
            self.denied.append(name)
            event.cancel_tool = (
                f"Tool '{name}' is not on this agent's allow-list. "
                "Explain to the user what you wanted to do instead of retrying."
            )


# --------------------------------------------------------------------------- write gate

# What the model hands the AWS MCP Server: `aws___run_script` takes Python using boto3, which
# is inspected as text.
_READ_ONLY_BOTO = re.compile(
    r"\.(describe|get|list|select|batch_get|lookup|search|query|scan|head|check|estimate|"
    r"generate|test|validate|preview|simulate|detect|retrieve|summarize)_?\w*\s*\(",
    re.IGNORECASE,
)
_ANY_BOTO_CALL = re.compile(r"[\w\)\]]\.([a-z_][a-z0-9_]*)\s*\(")


class WriteGate(HookProvider):
    """Cancel AWS tool calls that look like writes unless writes were enabled by the operator."""

    def __init__(self, allow_write: bool, aws_tool_prefix: str = "aws_"):
        self.allow_write = allow_write
        self.prefix = aws_tool_prefix
        self.blocked: list[dict[str, Any]] = []

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeToolCallEvent, self._before)

    def _before(self, event: BeforeToolCallEvent) -> None:
        if self.allow_write:
            return
        name = event.tool_use["name"]
        if not name.startswith(self.prefix):
            return
        verdict = classify(name, event.tool_use.get("input") or {})
        if verdict is not None:
            self.blocked.append({"tool": name, "reason": verdict})
            event.cancel_tool = (
                f"Blocked: this agent is read-only and the call looks like a write ({verdict}). "
                "Writes go through posture_propose_remediation -> posture_request_approval. "
                "Tell the user what you were about to do."
            )


_HELPERS = {
    "client",
    "resource",
    "Session",
    "session",
    "get_paginator",
    "can_paginate",
    "paginate",
    "build_full_result",
    "search",
    "get_waiter",
    "wait",
    "dumps",
    "loads",
    "append",
    "extend",
    "items",
    "keys",
    "values",
    "get",
    "join",
    "split",
    "strip",
    "format",
    "print",
    "sort",
    "update",
    "isoformat",
    "strftime",
    "now",
    "utcnow",
    "replace",
    "lower",
    "upper",
    "startswith",
    "endswith",
    "add",
    "pop",
    "copy",
    "setdefault",
}
_API_METHOD = re.compile(r"^[a-z]+(_[a-z0-9]+)+$")  # snake_case with >=2 words, like boto3 APIs


def classify(tool_name: str, tool_input: dict[str, Any]) -> str | None:
    """Return a reason string if the call looks like a write, else None (allowed)."""
    text = json.dumps(tool_input)
    if tool_name.endswith("run_script"):
        code = tool_input.get("code") or tool_input.get("script") or text
        for m in _ANY_BOTO_CALL.finditer(code):
            method = m.group(1)
            if method in _HELPERS or not _API_METHOD.match(method):
                continue
            if not _READ_ONLY_BOTO.match("." + method + "("):
                return f"boto3 method '{method}' is not a read operation"
        return None
    return None  # documentation / list_regions tools: harmless


# --------------------------------------------------------------------------- approval gate


class ApprovalGate(HookProvider):
    """Human-in-the-loop as a hook: intercept `posture_request_approval`, ask the human,
    attach proof.

    The model calls the tool with just `plan_id`. Before the call leaves the process this hook
    asks the human at the terminal and adds `approval_token` = HMAC(secret, plan_id, decision).
    The posture server verifies it with the same secret (handed to it at spawn). If the model
    tries to supply its own token, it is overwritten here — and would fail verification anyway.

    What the human sees: the plan exactly as the posture SERVER returned it from
    `propose_remediation` (captured here from the tool result, keyed by plan_id) — never the
    model's paraphrase. A plan_id the harness never saw proposed is shown as unknown.
    """

    def __init__(
        self,
        secret: str,
        ask: Callable[[str, dict[str, Any] | None], tuple[bool, str]],
        actor: str = "operator",
    ):
        self.secret = secret
        self.ask = ask  # (plan_id, plan or None) -> (approved, note)
        self.actor = actor
        self.decisions: list[dict[str, Any]] = []
        self.plans: dict[str, dict[str, Any]] = {}  # plan_id -> plan, from the server's result

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeToolCallEvent, self._before)
        registry.add_callback(AfterToolCallEvent, self._after)

    def _after(self, event: AfterToolCallEvent) -> None:
        """Remember each plan the posture server proposed, so the approval prompt can show it."""
        if not event.tool_use["name"].endswith("propose_remediation") or event.result is None:
            return
        plan = _result_json(event.result)
        if isinstance(plan, dict) and plan.get("plan_id"):
            self.plans[str(plan["plan_id"])] = plan

    def _before(self, event: BeforeToolCallEvent) -> None:
        tu = event.tool_use
        if not tu["name"].endswith("request_approval"):
            return
        inp = dict(tu.get("input") or {})
        plan_id = str(inp.get("plan_id", ""))
        if inp.get("approval_token"):
            inp.pop("approval_token")  # the model does not get to pre-fill this
        approved, note = self.ask(plan_id, self.plans.get(plan_id))
        inp["approval_token"] = approval.make_token(
            self.secret, plan_id, approved, actor=self.actor, note=note
        )
        tu["input"] = inp
        self.decisions.append({"plan_id": plan_id, "approved": approved, "note": note})


def _result_json(result: ToolResult) -> Any:
    """First JSON payload in a tool result (MCP tools return their dict as JSON text)."""
    for item in result.get("content") or []:
        if "json" in item:
            return item["json"]
        if "text" in item:
            try:
                return json.loads(item["text"])
            except (TypeError, ValueError):
                continue
    return None


# --------------------------------------------------------------------------- replay cache


def _key(tool_use: ToolUse) -> str:
    body = json.dumps(
        {"name": tool_use["name"], "input": tool_use.get("input", {})}, sort_keys=True
    )
    return hashlib.sha256(body.encode()).hexdigest()[:24]


class ReplayCache(HookProvider):
    """Record tool results; in replay mode, substitute a tool that serves the recorded result.

    Replay substitutes `event.selected_tool` with a `_RecordedTool` whose stream yields the
    cached ToolResult — Strands' documented extension point for swapping tool implementations.
    Keys are a hash of (tool name, input); when the model phrases a call differently, the
    fallback is the most recent recorded result for that *tool name* (flagged in the output).
    """

    def __init__(
        self, path: Path, mode: str = "record", only_prefixes: tuple[str, ...] = ("aws_",)
    ):
        self.path = Path(path)
        self.mode = mode  # record | replay | off
        # Replay only the remote/nondeterministic surface by default. Posture tools are local
        # and deterministic; replaying them would hide the very thing the demo shows.
        self.only_prefixes = only_prefixes
        self.hits = 0
        self.misses = 0
        self._by_key: dict[str, ToolResult] = {}
        self._by_name: dict[str, ToolResult] = {}
        if mode == "replay":
            self._load()

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeToolCallEvent, self._before)
        registry.add_callback(AfterToolCallEvent, self._after)

    def _load(self) -> None:
        if not self.path.exists():
            return
        for line in self.path.read_text().splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            self._by_key[rec["key"]] = rec["result"]
            self._by_name[rec["name"]] = rec["result"]

    def _before(self, event: BeforeToolCallEvent) -> None:
        if self.mode != "replay" or event.selected_tool is None:
            return
        tu = event.tool_use
        if self.only_prefixes and not tu["name"].startswith(self.only_prefixes):
            return
        result = self._by_key.get(_key(tu))
        fuzzy = False
        if result is None:
            result = self._by_name.get(tu["name"])
            fuzzy = result is not None
        if result is None:
            self.misses += 1
            return
        self.hits += 1
        event.selected_tool = _RecordedTool(event.selected_tool, result, fuzzy=fuzzy)

    def _after(self, event: AfterToolCallEvent) -> None:
        if self.mode != "record" or event.result is None:
            return
        if isinstance(event.selected_tool, _RecordedTool):
            return
        rec = {
            "ts": time.time(),
            "key": _key(event.tool_use),
            "name": event.tool_use["name"],
            "input": event.tool_use.get("input", {}),
            "result": event.result,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")


class _RecordedTool(AgentTool):
    """An AgentTool that returns a recorded result instead of calling the real tool."""

    def __init__(self, original: AgentTool, result: ToolResult, *, fuzzy: bool):
        super().__init__()
        self._original = original
        self._result = result
        self._fuzzy = fuzzy

    @property
    def tool_name(self) -> str:
        return self._original.tool_name

    @property
    def tool_spec(self) -> ToolSpec:
        return self._original.tool_spec

    @property
    def tool_type(self) -> str:
        return "replay"

    async def stream(
        self, tool_use: ToolUse, invocation_state: dict[str, Any], **kwargs: Any
    ) -> AsyncGenerator[Any, None]:
        result: ToolResult = {
            "toolUseId": tool_use["toolUseId"],
            "status": self._result.get("status", "success"),
            "content": list(self._result.get("content", [])),
        }
        if self._fuzzy:
            result["content"].append(
                {"text": "[replay: served most recent recorded result for this tool name]"}
            )
        yield result
