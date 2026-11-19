"""Tests for posture_mcp/exceptions.py: the tag that turns NON_COMPLIANT into EXCEPTED.

No AWS. A fake Config client answers the one advanced query the module issues.
"""

from __future__ import annotations

import json

import pytest

from posture_mcp import exceptions, remediation
from posture_mcp.policy import Finding


class FakeTagClient:
    """Answers `SELECT resourceId, tags WHERE ... resourceId IN (...)` from a {id: {k: v}} map."""

    def __init__(self, tags_by_id: dict[str, dict[str, str]]):
        self.tags_by_id = tags_by_id
        self.queries: list[str] = []

    def select_resource_config(self, **kwargs):
        expr = kwargs["Expression"]
        self.queries.append(expr)
        ids = [s.strip(" '") for s in expr.split("IN (", 1)[1].rstrip(")").split(",")]
        return {
            "Results": [
                json.dumps(
                    {
                        "resourceId": rid,
                        "tags": [
                            {"key": k, "value": v, "tag": f"{k}={v}"}
                            for k, v in self.tags_by_id.get(rid, {}).items()
                        ],
                    }
                )
                for rid in ids
            ]
        }


def _sg_finding(rid: str, rule_id: str = "EC2-SG-001", status: str = "NON_COMPLIANT") -> Finding:
    return Finding(
        rule_id=rule_id,
        title="t",
        severity="HIGH",
        resource_type="AWS::EC2::SecurityGroup",
        resource_id=rid,
        resource_name=rid,
        account_id=None,
        region=None,
        status=status,
        remediation_available=True,
    )


def test_tagged_resource_becomes_excepted_and_untagged_stays_non_compliant(pack):
    client = FakeTagClient({"sg-bastion": {"PostureException": "EC2-SG-001", "Owner": "platform"}})
    out = exceptions.apply(client, pack, [_sg_finding("sg-web"), _sg_finding("sg-bastion")])
    by_id = {f.resource_id: f for f in out}
    assert by_id["sg-web"].status == "NON_COMPLIANT" and by_id["sg-web"].exception is None
    assert by_id["sg-bastion"].status == "EXCEPTED"
    assert by_id["sg-bastion"].exception == "PostureException=EC2-SG-001"
    # one query for the rule, scoped to the flagged resources only
    assert len(client.queries) == 1
    assert "'sg-web'" in client.queries[0] and "'sg-bastion'" in client.queries[0]


def test_tag_for_a_different_rule_does_not_except_this_one(pack):
    client = FakeTagClient({"sg-1": {"PostureException": "EC2-SG-002"}})
    (f,) = exceptions.apply(client, pack, [_sg_finding("sg-1")])
    assert f.status == "NON_COMPLIANT"


def test_tag_may_name_several_rules(pack):
    client = FakeTagClient({"sg-1": {"PostureException": "EC2-SG-002, EC2-SG-001"}})
    (f,) = exceptions.apply(client, pack, [_sg_finding("sg-1")])
    assert f.status == "EXCEPTED"


def test_rules_without_exception_allowed_ignore_the_tag(pack):
    """S3-001 (public bucket) has no legitimate exception: the tag is ignored and Config is
    never even asked for tags."""
    client = FakeTagClient({"acme-marketing-assets": {"PostureException": "S3-001"}})
    f = Finding(
        rule_id="S3-001",
        title="t",
        severity="HIGH",
        resource_type="AWS::S3::Bucket",
        resource_id="acme-marketing-assets",
        resource_name="acme-marketing-assets",
        account_id=None,
        region=None,
        status="NON_COMPLIANT",
    )
    (out,) = exceptions.apply(client, pack, [f])
    assert out.status == "NON_COMPLIANT"
    assert client.queries == []


def test_compliant_findings_are_not_looked_up(pack):
    client = FakeTagClient({})
    (f,) = exceptions.apply(client, pack, [_sg_finding("sg-1", status="COMPLIANT")])
    assert f.status == "COMPLIANT" and client.queries == []


def test_excepted_finding_cannot_be_remediated(pack):
    f = _sg_finding("sg-bastion", status="EXCEPTED")
    f.exception = "PostureException=EC2-SG-001"
    with pytest.raises(remediation.RemediationError, match="EXCEPTED.*PostureException"):
        remediation.build_plan(f.to_dict(), pack)


def test_tag_key_comes_from_the_pack(pack):
    assert exceptions.tag_key(pack) == "PostureException"
    assert exceptions.tag_key({}) == "PostureException"
    assert exceptions.tag_key({"exceptions": {"tag_key": "RiskAccepted"}}) == "RiskAccepted"
