"""Contract test: talk to posture-mcp over real MCP stdio, the way the agent will.

evaluate_policy now reads AWS Config compliance; the server process is pointed at a JSON fixture
via POSTURE_COMPLIANCE_FIXTURE so these stay offline and deterministic.
"""

from __future__ import annotations

import json
import os
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

S3_RULE = "sec434-s3-bucket-level-public-access-prohibited"
SSH_RULE = "sec434-restricted-ssh"


def _result(rule_name, rtype, rid, compliance, annotation=""):
    return {
        "EvaluationResultIdentifier": {
            "EvaluationResultQualifier": {
                "ConfigRuleName": rule_name,
                "ResourceType": rtype,
                "ResourceId": rid,
                "EvaluationMode": "DETECTIVE",
            }
        },
        "ComplianceType": compliance,
        "Annotation": annotation,
    }


@pytest.fixture
def compliance_fixture(tmp_path):
    """A JSON {config_rule: [EvaluationResult]} file with one NON_COMPLIANT S3 bucket and two
    SSH-open security groups, one of them tagged with the org's exception."""
    data = {
        S3_RULE: [
            _result(
                S3_RULE,
                "AWS::S3::Bucket",
                "acme-marketing-assets",
                "NON_COMPLIANT",
                "blockPublicAcls is false",
            ),
        ],
        SSH_RULE: [
            _result(SSH_RULE, "AWS::EC2::SecurityGroup", "sg-web", "NON_COMPLIANT"),
            _result(SSH_RULE, "AWS::EC2::SecurityGroup", "sg-bastion", "NON_COMPLIANT"),
        ],
        "_tags": {"sg-bastion": {"PostureException": "EC2-SG-001", "Owner": "platform-team"}},
    }
    path = tmp_path / "compliance.json"
    path.write_text(json.dumps(data))
    return str(path)


def _params(tmp_path, **env):
    base = {
        **os.environ,
        "POSTURE_STATE_DIR": str(tmp_path),
        "PYTHONPATH": os.getcwd(),
        **env,
    }
    return StdioServerParameters(
        command=sys.executable, args=["-m", "posture_mcp.server"], env=base
    )


def _text(result) -> dict:
    return json.loads(result.content[0].text)


@pytest.mark.asyncio
async def test_four_tools_over_stdio(tmp_path, compliance_fixture):
    env = {"POSTURE_APPROVAL_MODE": "auto-deny", "POSTURE_COMPLIANCE_FIXTURE": compliance_fixture}
    async with stdio_client(_params(tmp_path, **env)) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            names = sorted(t.name for t in (await s.list_tools()).tools)
            assert names == [
                "diff_config",
                "evaluate_policy",
                "propose_remediation",
                "request_approval",
            ]

            ev = _text(await s.call_tool("evaluate_policy", {"rule_ids": ["S3-001"]}))
            assert ev["finding_count"] == 1
            s3 = next(f for f in ev["findings"] if f["rule_id"] == "S3-001")
            assert s3["status"] == "NON_COMPLIANT"

            plan = _text(await s.call_tool("propose_remediation", {"finding": s3}))
            assert plan["status"] == "PROPOSED"
            assert plan["parameters"]["BucketName"] == "acme-marketing-assets"
            assert "Block Public Access" in plan["change"]

            dec = _text(await s.call_tool("request_approval", {"plan_id": plan["plan_id"]}))
            assert dec["status"] == "DENIED"

            again = _text(await s.call_tool("request_approval", {"plan_id": plan["plan_id"]}))
            assert again["status"] == "DENIED" and "already decided" in again["error"]


@pytest.mark.asyncio
async def test_tagged_exception_is_reported_not_remediated(tmp_path, compliance_fixture):
    """Two SGs fail the SSH rule; the bastion carries PostureException=EC2-SG-001. It comes
    back EXCEPTED (still visible), and propose_remediation refuses it."""
    env = {"POSTURE_COMPLIANCE_FIXTURE": compliance_fixture}
    async with stdio_client(_params(tmp_path, **env)) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            ev = _text(await s.call_tool("evaluate_policy", {"rule_ids": ["EC2-SG-001"]}))
            assert ev["finding_count"] == 1 and ev["excepted_count"] == 1
            by_id = {f["resource_id"]: f for f in ev["findings"]}
            assert by_id["sg-web"]["status"] == "NON_COMPLIANT"
            assert by_id["sg-bastion"]["status"] == "EXCEPTED"
            assert by_id["sg-bastion"]["exception"] == "PostureException=EC2-SG-001"

            refused = _text(
                await s.call_tool("propose_remediation", {"finding": by_id["sg-bastion"]})
            )
            assert "EXCEPTED" in refused["error"]
            plan = _text(await s.call_tool("propose_remediation", {"finding": by_id["sg-web"]}))
            assert plan["status"] == "PROPOSED" and "sg-web" in plan["change"]

            # Compliance is per Region: the answer says which one it read, on the whole and on
            # each finding, so the model can call once per Region and never drop a resource.
            assert ev["region"] == os.environ.get("AWS_REGION", "us-east-1")
            assert by_id["sg-web"]["region"] == ev["region"]
            eu = _text(
                await s.call_tool(
                    "evaluate_policy", {"rule_ids": ["EC2-SG-001"], "region": "eu-west-1"}
                )
            )
            assert eu["region"] == "eu-west-1"
            assert {f["region"] for f in eu["findings"]} == {"eu-west-1"}


@pytest.mark.asyncio
async def test_approval_without_write_permission_does_not_execute(tmp_path, compliance_fixture):
    env = {
        "POSTURE_APPROVAL_MODE": "auto-approve",
        "POSTURE_COMPLIANCE_FIXTURE": compliance_fixture,
    }
    async with stdio_client(_params(tmp_path, **env)) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            ev = _text(await s.call_tool("evaluate_policy", {"rule_ids": ["S3-001"]}))
            s3 = next(f for f in ev["findings"] if f["rule_id"] == "S3-001")
            plan = _text(await s.call_tool("propose_remediation", {"finding": json.dumps(s3)}))
            dec = _text(await s.call_tool("request_approval", {"plan_id": plan["plan_id"]}))
            assert dec["status"] == "APPROVED" and dec["executed"] is False


@pytest.mark.asyncio
async def test_auto_approve_cannot_be_combined_with_writes(tmp_path, compliance_fixture):
    """POSTURE_APPROVAL_MODE=auto-approve exists for tests and replay. With writes enabled it
    would be a no-human write path, so the server refuses the combination and denies."""
    env = {
        "POSTURE_APPROVAL_MODE": "auto-approve",
        "POSTURE_ALLOW_WRITE": "1",
        "POSTURE_COMPLIANCE_FIXTURE": compliance_fixture,
    }
    async with stdio_client(_params(tmp_path, **env)) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            ev = _text(await s.call_tool("evaluate_policy", {"rule_ids": ["S3-001"]}))
            s3 = next(f for f in ev["findings"] if f["rule_id"] == "S3-001")
            plan = _text(await s.call_tool("propose_remediation", {"finding": json.dumps(s3)}))
            dec = _text(await s.call_tool("request_approval", {"plan_id": plan["plan_id"]}))
            assert dec["status"] == "DENIED" and "auto-approve refused" in dec["actor"]


@pytest.mark.asyncio
async def test_evaluate_policy_surfaces_missing_config_rule(tmp_path):
    """Empty fixture -> the Config rule is absent -> a guided ToolError, not a crash."""
    env = {"POSTURE_COMPLIANCE_FIXTURE": str(tmp_path / "empty.json")}
    (tmp_path / "empty.json").write_text("{}")
    async with stdio_client(_params(tmp_path, **env)) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            res = await s.call_tool("evaluate_policy", {"rule_ids": ["S3-001"]})
            assert res.is_error
            msg = res.content[0].text
            assert "Config rule" in msg and "Traceback" not in msg


@pytest.mark.asyncio
async def test_diff_config_with_explicit_items(tmp_path, locked_sg, open_ssh_sg):
    async with stdio_client(_params(tmp_path)) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            out = _text(
                await s.call_tool(
                    "diff_config",
                    {
                        "resource_type": "AWS::EC2::SecurityGroup",
                        "resource_id": open_ssh_sg["resourceId"],
                        "before": locked_sg,
                        "after": open_ssh_sg,
                    },
                )
            )
            assert out["changed"] and any("ipRanges" in c["path"] for c in out["changes"])


@pytest.mark.asyncio
async def test_default_mode_fails_closed_when_client_cannot_elicit(tmp_path, compliance_fixture):
    """No elicitation capability on the client -> approval is denied, never assumed."""
    env = {"POSTURE_COMPLIANCE_FIXTURE": compliance_fixture}
    async with stdio_client(_params(tmp_path, **env)) as (r, w):
        async with ClientSession(r, w) as s:  # no elicitation_callback
            await s.initialize()
            ev = _text(await s.call_tool("evaluate_policy", {"rule_ids": ["S3-001"]}))
            s3 = next(f for f in ev["findings"] if f["rule_id"] == "S3-001")
            plan = _text(await s.call_tool("propose_remediation", {"finding": s3}))
            dec = _text(await s.call_tool("request_approval", {"plan_id": plan["plan_id"]}))
            assert dec["status"] == "DENIED"
            assert "no approval channel" in dec["actor"]
