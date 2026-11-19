"""Strands hooks — the agent-side guardrails. Two concerns for now: the allow-list, and the
replay cache (stage plumbing). The write gate and the approval gate arrive in Build 3.

ToolAllowList   The model only gets to call tools we name. Not a prompt instruction; a hook that
                cancels the call before it reaches the server. (Strands: BeforeToolCallEvent.)

ReplayCache     Records every tool result to replay/<session>.jsonl; with --replay, serves the
                recorded result instead of calling the tool. Insurance against model
                nondeterminism on stage, and a legitimate test fixture generator.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import time
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

from strands.hooks import AfterToolCallEvent, BeforeToolCallEvent, HookProvider, HookRegistry
from strands.types.tools import AgentTool, ToolResult, ToolSpec, ToolUse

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
