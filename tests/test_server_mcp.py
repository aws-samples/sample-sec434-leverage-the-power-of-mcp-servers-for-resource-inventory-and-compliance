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
