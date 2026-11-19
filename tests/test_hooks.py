"""Hook tests. A scripted model drives a real Strands Agent offline; tools are local @tool stubs
named like the MCP tools would be, so the hooks see the same names they see on stage."""

from __future__ import annotations

import json
from collections.abc import AsyncIterable
from typing import Any

import pytest
from strands import Agent, tool
from strands.models.model import Model

from agent.hooks import ReplayCache, ToolAllowList

# --------------------------------------------------------------------------- scripted model


class ScriptedModel(Model):
    """Emits a Converse-shaped stream: one tool call per 'turn', then a final text."""

    def __init__(self, tool_calls: list[tuple[str, dict]]):
        self.calls = list(tool_calls)
        self.turn = 0
        self.seen_tool_results: list[Any] = []

    def get_config(self):
        return {}

    def update_config(self, **cfg):
        pass

    async def structured_output(self, *a, **k):  # pragma: no cover
        raise NotImplementedError

    async def stream(
        self, messages, tool_specs=None, system_prompt=None, **kw
    ) -> AsyncIterable[dict]:
        # capture tool results the agent fed back to us
        seen_ids = {r["toolUseId"] for r in self.seen_tool_results}
        for m in messages:
            for c in m.get("content", []):
                tr = c.get("toolResult")
                if tr and tr["toolUseId"] not in seen_ids:
                    self.seen_tool_results.append(tr)
                    seen_ids.add(tr["toolUseId"])
        yield {"messageStart": {"role": "assistant"}}
        if self.turn < len(self.calls):
            name, inp = self.calls[self.turn]
            self.turn += 1
            yield {
                "contentBlockStart": {
                    "start": {"toolUse": {"toolUseId": f"t{self.turn}", "name": name}}
                }
            }
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(inp)}}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {"contentBlockDelta": {"delta": {"text": "done"}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "end_turn"}}
        yield {
            "metadata": {
                "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
                "metrics": {"latencyMs": 1},
            }
        }


# --------------------------------------------------------------------------- stub tools

CALLS: list[tuple[str, dict]] = []


@tool(name="aws_aws___run_script")
def aws_run_script(code: str) -> str:
    """Run a script."""
    CALLS.append(("aws_aws___run_script", {"code": code}))
    return json.dumps({"Results": ["bucket-a"]})


@tool(name="aws_aws___delete_everything")
def aws_delete_everything(target: str) -> str:
    """A tool that must never be reachable."""
    CALLS.append(("aws_aws___delete_everything", {"target": target}))
    return "deleted"


@tool(name="posture_evaluate_policy")
def posture_evaluate_policy(configuration_items: str) -> str:
    """Evaluate."""
    CALLS.append(("posture_evaluate_policy", {}))
    return json.dumps({"finding_count": 0})


TOOLS = [aws_run_script, aws_delete_everything, posture_evaluate_policy]


@pytest.fixture(autouse=True)
def _reset_calls():
    CALLS.clear()


def _last_tool_result_text(model: ScriptedModel) -> str:
    return model.seen_tool_results[-1]["content"][0]["text"]


# --------------------------------------------------------------------------- allow-list


def test_allow_list_cancels_unlisted_tool():
    model = ScriptedModel([("aws_aws___delete_everything", {"target": "prod"})])
    allow = ToolAllowList()
    agent = Agent(model=model, tools=TOOLS, hooks=[allow], callback_handler=None)
    agent("go")
    assert CALLS == []  # tool function never ran
    assert allow.denied == ["aws_aws___delete_everything"]
    assert model.seen_tool_results[-1]["status"] == "error"
    assert "allow-list" in _last_tool_result_text(model)


def test_allow_list_passes_posture_and_run_script():
    model = ScriptedModel(
        [
            ("posture_evaluate_policy", {"configuration_items": "{}"}),
            ("aws_aws___run_script", {"code": "x"}),
        ]
    )
    agent = Agent(
        model=model,
        tools=TOOLS,
        hooks=[ToolAllowList()],
        callback_handler=None,
    )
    agent("go")
    assert [c[0] for c in CALLS] == ["posture_evaluate_policy", "aws_aws___run_script"]


# --------------------------------------------------------------------------- replay


def test_record_then_replay_serves_cached_result_without_calling_tool(tmp_path):
    path = tmp_path / "rec.jsonl"
    call = ("aws_aws___run_script", {"code": "boto3.client('s3').list_buckets()"})

    rec = ReplayCache(path, mode="record")
    agent = Agent(model=ScriptedModel([call]), tools=TOOLS, hooks=[rec], callback_handler=None)
    agent("go")
    assert len(CALLS) == 1
    recs = [json.loads(line) for line in path.read_text().splitlines()]
    assert recs[0]["name"] == call[0] and recs[0]["result"]["status"] == "success"

    CALLS.clear()
    rep = ReplayCache(path, mode="replay")
    model = ScriptedModel([call])
    agent = Agent(model=model, tools=TOOLS, hooks=[rep], callback_handler=None)
    agent("go")
    assert CALLS == []  # real tool not invoked
    assert rep.hits == 1 and rep.misses == 0
    assert "bucket-a" in _last_tool_result_text(model)


def test_replay_fuzzy_fallback_by_tool_name(tmp_path):
    path = tmp_path / "rec.jsonl"
    rec = ReplayCache(path, mode="record")
    agent = Agent(
        model=ScriptedModel([("aws_aws___run_script", {"code": "A"})]),
        tools=TOOLS,
        hooks=[rec],
        callback_handler=None,
    )
    agent("go")
    CALLS.clear()
    rep = ReplayCache(path, mode="replay")
    model = ScriptedModel([("aws_aws___run_script", {"code": "B-different-phrasing"})])
    agent = Agent(model=model, tools=TOOLS, hooks=[rep], callback_handler=None)
    agent("go")
    assert CALLS == [] and rep.hits == 1
    text = " ".join(c.get("text", "") for c in model.seen_tool_results[-1]["content"])
    assert "replay:" in text


def test_replay_miss_falls_through_to_real_tool(tmp_path):
    rep = ReplayCache(tmp_path / "empty.jsonl", mode="replay")
    agent = Agent(
        model=ScriptedModel([("aws_aws___run_script", {"code": "x"})]),
        tools=TOOLS,
        hooks=[rep],
        callback_handler=None,
    )
    agent("go")
    assert len(CALLS) == 1 and rep.misses == 1
