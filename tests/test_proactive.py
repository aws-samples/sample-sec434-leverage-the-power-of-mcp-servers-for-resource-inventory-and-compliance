"""Tests for proactive (pre-deployment) evaluation.

Unit tests drive posture_mcp/proactive.py with a fake Config client (no AWS, no real sleeping).
One stdio contract test checks that POSTURE_MODE=proactive registers evaluate_proposed and that
reactive mode does not.
"""

from __future__ import annotations

import json
import os
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from posture_mcp import proactive


class FakeProactiveClient:
    """Stand-in for the boto3 config client's proactive-evaluation APIs.

    `statuses` is the sequence of GetResourceEvaluationSummary Status values to return on
    successive polls; the final one should be terminal. `compliance` is the verdict at the end.
    """

    def __init__(self, statuses, compliance="COMPLIANT", fail_start=False):
        self.statuses = list(statuses)
        self.compliance = compliance
        self.fail_start = fail_start
        self.started = []
        self._i = 0

    def start_resource_evaluation(self, **kwargs):
        if self.fail_start:
            raise RuntimeError("InvalidParameterValueException: bad ResourceConfiguration")
        self.started.append(kwargs)
        return {"ResourceEvaluationId": "eval-xyz"}

    def get_resource_evaluation_summary(self, **kwargs):
        status = self.statuses[min(self._i, len(self.statuses) - 1)]
        self._i += 1
        return {
            "ResourceEvaluationId": kwargs["ResourceEvaluationId"],
            "EvaluationStatus": {"Status": status},
            "Compliance": self.compliance,
        }


def _no_sleep(_):
    pass


def test_proposed_compliant_config_would_deploy():
    client = FakeProactiveClient(statuses=["IN_PROGRESS", "SUCCEEDED"], compliance="COMPLIANT")
    out = proactive.evaluate_proposed_config(
        client,
        resource_type="AWS::EC2::SecurityGroup",
        resource_configuration={"GroupDescription": "web", "SecurityGroupIngress": []},
        _sleep=_no_sleep,
    )
    assert out["compliance"] == "COMPLIANT"
    assert out["would_deploy"] is True
    assert out["evaluation_id"] == "eval-xyz"
    # the proposed configuration was passed as a JSON string, PROACTIVE mode
    started = client.started[0]
    assert started["EvaluationMode"] == "PROACTIVE"
    assert isinstance(started["ResourceDetails"]["ResourceConfiguration"], str)


def test_proposed_non_compliant_config_would_not_deploy():
    client = FakeProactiveClient(statuses=["SUCCEEDED"], compliance="NON_COMPLIANT")
    out = proactive.evaluate_proposed_config(
        client,
        resource_type="AWS::EC2::SecurityGroup",
        resource_configuration={"SecurityGroupIngress": [{"FromPort": 22, "CidrIp": "0.0.0.0/0"}]},
        _sleep=_no_sleep,
    )
    assert out["compliance"] == "NON_COMPLIANT"
    assert out["would_deploy"] is False


def test_failed_evaluation_raises():
    client = FakeProactiveClient(statuses=["FAILED"])
    with pytest.raises(proactive.ProactiveError, match="FAILED"):
        proactive.evaluate_proposed_config(
            client,
            resource_type="AWS::EC2::SecurityGroup",
            resource_configuration={},
            _sleep=_no_sleep,
        )


def test_start_failure_raises():
    client = FakeProactiveClient(statuses=["SUCCEEDED"], fail_start=True)
    with pytest.raises(proactive.ProactiveError, match="StartResourceEvaluation"):
        proactive.evaluate_proposed_config(
            client,
            resource_type="AWS::EC2::SecurityGroup",
            resource_configuration={},
            _sleep=_no_sleep,
        )


def test_timeout_raises_before_terminal():
    # Never terminal; a monotonic clock that jumps past the deadline forces a timeout.
    client = FakeProactiveClient(statuses=["IN_PROGRESS"])
    clock = iter([0, 0, 100])  # start, first check, second check (past 60s deadline)
    with pytest.raises(proactive.ProactiveError, match="did not finish"):
        proactive.evaluate_proposed_config(
            client,
            resource_type="AWS::EC2::SecurityGroup",
            resource_configuration={},
            timeout_seconds=60,
            _now=lambda: next(clock),
            _sleep=_no_sleep,
        )


# ------------------------------------------------------------------ stdio contract


def _params(tmp_path, **env):
    base = {**os.environ, "POSTURE_STATE_DIR": str(tmp_path), "PYTHONPATH": os.getcwd(), **env}
    return StdioServerParameters(
        command=sys.executable, args=["-m", "posture_mcp.server"], env=base
    )


@pytest.fixture
def proactive_fixture(tmp_path):
    path = tmp_path / "proactive.json"
    path.write_text(json.dumps({"status": "SUCCEEDED", "compliance": "NON_COMPLIANT"}))
    return str(path)


@pytest.mark.asyncio
async def test_proactive_mode_registers_evaluate_proposed(tmp_path, proactive_fixture):
    env = {"POSTURE_MODE": "proactive", "POSTURE_PROACTIVE_FIXTURE": proactive_fixture}
    async with stdio_client(_params(tmp_path, **env)) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            names = sorted(t.name for t in (await s.list_tools()).tools)
            assert "evaluate_proposed" in names

            res = await s.call_tool(
                "evaluate_proposed",
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_configuration": {
                        "SecurityGroupIngress": [{"FromPort": 22, "CidrIp": "0.0.0.0/0"}]
                    },
                },
            )
            out = json.loads(res.content[0].text)
            assert out["compliance"] == "NON_COMPLIANT"
            assert out["would_deploy"] is False
            # names the pre-deployed rule that produced the verdict
            assert out["rules_evaluated"] == [
                {
                    "config_rule": "sec434-proactive-s3-public-access",
                    "compliance": "NON_COMPLIANT",
                    "annotation": None,
                }
            ]


@pytest.mark.asyncio
async def test_reactive_mode_does_not_register_evaluate_proposed(tmp_path):
    async with stdio_client(_params(tmp_path)) as (r, w):  # POSTURE_MODE unset -> reactive
        async with ClientSession(r, w) as s:
            await s.initialize()
            names = sorted(t.name for t in (await s.list_tools()).tools)
            assert "evaluate_proposed" not in names
            assert "evaluate_policy" in names


def test_rules_evaluated_names_each_rule():
    class C:
        def get_compliance_details_by_resource(self, **kw):
            assert kw == {"ResourceEvaluationId": "eval-1"}
            q = {"ConfigRuleName": "sec434-proactive-s3-public-access"}
            return {
                "EvaluationResults": [
                    {
                        "EvaluationResultIdentifier": {"EvaluationResultQualifier": q},
                        "ComplianceType": "NON_COMPLIANT",
                        "Annotation": "blockPublicAcls is false",
                    }
                ]
            }

    assert proactive.rules_evaluated(C(), "eval-1") == [
        {
            "config_rule": "sec434-proactive-s3-public-access",
            "compliance": "NON_COMPLIANT",
            "annotation": "blockPublicAcls is false",
        }
    ]


def test_rules_evaluated_never_hides_the_verdict():
    class C:
        def get_compliance_details_by_resource(self, **kw):
            raise RuntimeError("AccessDenied")

    (only,) = proactive.rules_evaluated(C(), "eval-1")
    assert "AccessDenied" in only["error"]
