"""End-to-end offline: a Strands Agent with a scripted model, the REAL posture MCP server over
stdio, the ApprovalGate hook answering for the human, and the replay cache standing in for AWS.

This is the stage path minus Bedrock and the AWS MCP Server.

Note: Strands' MCPClient negotiates MCP 2026-07-28, where a server cannot open a back-channel
mid-call, so `ctx.elicit` is unavailable; approval therefore rides a harness-attested token (see
posture_mcp/approval.py). The elicitation path is still tested in test_server_mcp.py for
hosts that negotiate 2025-11-25.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
from mcp import types
from strands import Agent, tool

from agent.hooks import ApprovalGate, ReplayCache, ToolAllowList, WriteGate
from agent.mcp_clients import posture_mcp_client
from posture_mcp import approval
from tests.test_hooks import ScriptedModel

ROOT = Path(__file__).resolve().parent.parent
SYNTH = ROOT / "replay" / "synthetic.jsonl"


@pytest.fixture(scope="module", autouse=True)
def _synthetic_fixture():
    if not SYNTH.exists():
        import subprocess  # nosec B404

        # Fixed argv (this interpreter, our own module), no shell.
        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
        subprocess.run(  # nosec B603
            [sys.executable, "-m", "replay.make_synthetic"], cwd=ROOT, check=True
        )


@pytest.fixture
def posture_env(tmp_path, monkeypatch):
    monkeypatch.setenv("POSTURE_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("PYTHONPATH", str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    monkeypatch.chdir(ROOT)


async def _no_elicit(_p: types.ElicitRequestParams) -> types.ElicitResult:  # pragma: no cover
    return types.ElicitResult(action="decline")


def _text(result: dict) -> str:
    return " ".join(c.get("text", "") for c in result["content"])


def test_posture_server_runs_as_the_profile_the_agent_chose(monkeypatch):
    """botocore reads AWS_DEFAULT_PROFILE before AWS_PROFILE. If the operator's shell exports
    one, the server would silently run as a different identity than the agent (found live
    2026-10-29: the agent reached Bedrock, the server said 'Unable to locate credentials')."""
    from agent import mcp_clients

    seen: dict = {}

    def _capture(**kwargs):
        seen.update(kwargs)
        return object()

    monkeypatch.setattr(mcp_clients, "StdioServerParameters", _capture)
    monkeypatch.setattr(mcp_clients, "MCPClient", lambda *a, **k: None)
    monkeypatch.setenv("AWS_DEFAULT_PROFILE", "default")
    posture_mcp_client(
        allow_write=False,
        policy_pack=None,
        region="eu-west-1",
        profile="sec434-agent",
        on_elicit=_no_elicit,
    )
    env = seen["env"]
    assert env["AWS_PROFILE"] == "sec434-agent" and "AWS_DEFAULT_PROFILE" not in env
    assert env["AWS_REGION"] == "eu-west-1" and "POSTURE_ALLOW_WRITE" not in env


def _gov(secret: str | None):
    return posture_mcp_client(
        allow_write=False,
        policy_pack=None,
        region="us-east-1",
        profile=None,
        on_elicit=_no_elicit,
        approval_secret=secret,
    )


def test_replay_inventory_then_real_evaluate(posture_env, tmp_path, monkeypatch):
    """Inventory comes from the replay file (no AWS); evaluation reads Config compliance from a
    fixture the spawned posture server loads via POSTURE_COMPLIANCE_FIXTURE."""
    recs = [json.loads(line) for line in SYNTH.read_text().splitlines()]
    run_script = next(r for r in recs if r["name"] == "aws_aws___run_script")

    s3_rule = "sec434-s3-bucket-level-public-access-prohibited"
    fixture = tmp_path / "compliance.json"
    fixture.write_text(
        json.dumps(
            {
                s3_rule: [
                    {
                        "EvaluationResultIdentifier": {
                            "EvaluationResultQualifier": {
                                "ConfigRuleName": s3_rule,
                                "ResourceType": "AWS::S3::Bucket",
                                "ResourceId": "acme-marketing-assets-3333",
                                "EvaluationMode": "DETECTIVE",
                            }
                        },
                        "ComplianceType": "NON_COMPLIANT",
                        "Annotation": "blockPublicAcls is false",
                    }
                ]
            }
        )
    )
    monkeypatch.setenv("POSTURE_COMPLIANCE_FIXTURE", str(fixture))

    model = ScriptedModel(
        [
            ("aws_aws___run_script", run_script["input"]),
            ("posture_evaluate_policy", {"rule_ids": ["S3-001"], "only_non_compliant": True}),
        ]
    )

    @tool(name="aws_aws___run_script")
    def aws_stub(code: str) -> str:
        """Stands in for the AWS MCP Server; replay must prevent this from ever running."""
        raise AssertionError("replay should have intercepted this call")

    replay = ReplayCache(SYNTH, mode="replay")
    agent = Agent(
        model=model,
        tools=[aws_stub, _gov(None)],
        hooks=[ToolAllowList(), WriteGate(allow_write=False), replay],
        callback_handler=None,
    )
    try:
        assert "posture_evaluate_policy" in agent.tool_names
        agent("Which buckets are public?")
    finally:
        agent.cleanup()

    inv, ev = model.seen_tool_results[0], model.seen_tool_results[1]
    assert inv["status"] == "success" and "acme-marketing-assets" in _text(inv)
    out = json.loads(_text(ev))
    assert out["finding_count"] == 1  # one NON_COMPLIANT S3 result from Config
    assert out["findings"][0]["rule_id"] == "S3-001"
    assert replay.hits >= 1


def _approval_flow(posture_env, public_bucket, decide, forged_token=None, *, tmp_path, monkeypatch):
    secret = approval.new_secret()
    asked: list[str] = []
    shown: list[dict | None] = []

    s3_rule = "sec434-s3-bucket-level-public-access-prohibited"
    fixture = tmp_path / "compliance.json"
    fixture.write_text(
        json.dumps(
            {
                s3_rule: [
                    {
                        "EvaluationResultIdentifier": {
                            "EvaluationResultQualifier": {
                                "ConfigRuleName": s3_rule,
                                "ResourceType": "AWS::S3::Bucket",
                                "ResourceId": "acme-marketing-assets",
                                "EvaluationMode": "DETECTIVE",
                            }
                        },
                        "ComplianceType": "NON_COMPLIANT",
                        "Annotation": "blockPublicAcls is false",
                    }
                ]
            }
        )
    )
    monkeypatch.setenv("POSTURE_COMPLIANCE_FIXTURE", str(fixture))

    def ask(plan_id: str, plan: dict | None) -> tuple[bool, str]:
        asked.append(plan_id)
        shown.append(plan)
        return decide

    # One server process for the whole flow: the plan ledger is in-memory on the server, so the
    # propose and approve calls must hit the same process. The Agent owns the client lifecycle.
    gov = _gov(secret)
    hooks = [ToolAllowList(), WriteGate(allow_write=False)]
    if decide is not None:
        hooks.append(ApprovalGate(secret, ask=ask, actor="tester"))
    model = ScriptedModel([])
    agent = Agent(model=model, tools=[gov], hooks=hooks, callback_handler=None)
    try:
        ev = gov.call_tool_sync("t1", "evaluate_policy", {"rule_ids": ["S3-001"]})
        s3 = next(f for f in json.loads(_text(ev))["findings"] if f["rule_id"] == "S3-001")
        plan = json.loads(_text(gov.call_tool_sync("t2", "propose_remediation", {"finding": s3})))

        call_input = {"plan_id": plan["plan_id"]}
        if forged_token is not None:
            call_input["approval_token"] = forged_token
        # propose goes through the agent too, so ApprovalGate sees the server's plan and can
        # show it to the human (same plan_id: plans are content-addressed).
        model.calls = [
            ("posture_propose_remediation", {"finding": s3}),
            ("posture_request_approval", call_input),
        ]
        agent("approve it")
    finally:
        agent.cleanup()
    return plan, asked, json.loads(_text(model.seen_tool_results[-1])), shown


def test_human_approves_via_hook(posture_env, public_bucket, tmp_path, monkeypatch):
    plan, asked, dec, shown = _approval_flow(
        posture_env, public_bucket, decide=(True, "ok"), tmp_path=tmp_path, monkeypatch=monkeypatch
    )
    assert asked == [plan["plan_id"]]
    # the human was shown the server's plan, not just its id
    (seen,) = shown
    assert seen is not None and seen["summary"] == plan["summary"]
    assert seen["document"] == plan["document"] and seen["parameters"] == plan["parameters"]
    assert dec["status"] == "APPROVED" and dec["executed"] is False
    assert dec["actor"] == "human (tester)"


def test_human_denies_via_hook(posture_env, public_bucket, tmp_path, monkeypatch):
    plan, asked, dec, _ = _approval_flow(
        posture_env,
        public_bucket,
        decide=(False, "not now"),
        tmp_path=tmp_path,
        monkeypatch=monkeypatch,
    )
    assert asked == [plan["plan_id"]]
    assert dec["status"] == "DENIED" and dec["note"] == "not now"


def test_model_forged_token_is_rejected(posture_env, public_bucket, tmp_path, monkeypatch):
    """No ApprovalGate hook; the model supplies its own token -> denied as forged."""
    forged = approval.make_token("wrong-secret", "whatever", True, actor="model")
    _, asked, dec, _ = _approval_flow(
        posture_env,
        public_bucket,
        decide=None,
        forged_token=forged,
        tmp_path=tmp_path,
        monkeypatch=monkeypatch,
    )
    assert asked == []
    assert dec["status"] == "DENIED" and "forged" in dec["actor"]


def test_no_hook_no_token_fails_closed(posture_env, public_bucket, tmp_path, monkeypatch):
    _, _, dec, _ = _approval_flow(
        posture_env, public_bucket, decide=None, tmp_path=tmp_path, monkeypatch=monkeypatch
    )
    assert dec["status"] == "DENIED" and "no approval channel" in dec["actor"]
