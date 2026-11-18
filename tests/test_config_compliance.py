"""Tests for the Config-backed evaluator: posture_mcp/config_compliance.py.

The compliance verdict is AWS Config's, so these tests stub the Config client and assert we read
the right rule and map EvaluationResults -> Finding correctly. No AWS, no network.
"""

from __future__ import annotations

import pytest

from posture_mcp import config_compliance


class FakeConfigClient:
    """Minimal stand-in for boto3 config client's compliance read APIs.

    `results_by_rule` maps a Config rule name to the EvaluationResults list it should return.
    Unknown rule names raise, mimicking NoSuchConfigRuleException.
    """

    def __init__(self, results_by_rule: dict[str, list[dict]], paginate: bool = False):
        self.results_by_rule = results_by_rule
        self.paginate = paginate
        self.calls: list[str] = []

    def get_compliance_details_by_config_rule(self, **kwargs):
        name = kwargs["ConfigRuleName"]
        self.calls.append(name)
        if name not in self.results_by_rule:
            raise RuntimeError(f"NoSuchConfigRuleException: {name}")
        results = self.results_by_rule[name]
        if self.paginate and "NextToken" not in kwargs and len(results) > 1:
            # First page: one result + a token; second page: the rest.
            return {"EvaluationResults": results[:1], "NextToken": "page2"}
        if self.paginate and kwargs.get("NextToken") == "page2":
            return {"EvaluationResults": results[1:]}
        return {"EvaluationResults": results}


def _result(rule_name: str, rtype: str, rid: str, compliance: str, annotation: str = "") -> dict:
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


def test_maps_non_compliant_result_to_finding(pack):
    client = FakeConfigClient(
        {
            "sec434-s3-bucket-level-public-access-prohibited": [
                _result(
                    "sec434-s3-bucket-level-public-access-prohibited",
                    "AWS::S3::Bucket",
                    "acme-marketing-assets",
                    "NON_COMPLIANT",
                    "blockPublicAcls is false",
                )
            ]
        }
    )
    findings = config_compliance.evaluate_rules(client, pack, rule_ids=["S3-001"])
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "S3-001"
    assert f.status == "NON_COMPLIANT"
    assert f.resource_id == "acme-marketing-assets"
    assert f.resource_type == "AWS::S3::Bucket"
    assert f.failed_checks == ["blockPublicAcls is false"]
    assert f.remediation_available is True  # S3-001 has a remediation block
    assert client.calls == ["sec434-s3-bucket-level-public-access-prohibited"]


def test_compliant_result_has_no_failed_checks(pack):
    client = FakeConfigClient(
        {
            "sec434-restricted-ssh": [
                _result("sec434-restricted-ssh", "AWS::EC2::SecurityGroup", "sg-abc", "COMPLIANT")
            ]
        }
    )
    f = config_compliance.evaluate_rules(client, pack, rule_ids=["EC2-SG-001"])[0]
    assert f.status == "COMPLIANT"
    assert f.failed_checks == []


def test_insufficient_data_maps_to_not_applicable(pack):
    client = FakeConfigClient(
        {
            "sec434-restricted-ssh": [
                _result(
                    "sec434-restricted-ssh", "AWS::EC2::SecurityGroup", "sg-x", "INSUFFICIENT_DATA"
                )
            ]
        }
    )
    f = config_compliance.evaluate_rules(client, pack, rule_ids=["EC2-SG-001"])[0]
    assert f.status == "NOT_APPLICABLE"  # never read as a pass


def test_guard_backed_org_rule_is_read_like_any_other(pack):
    """ORG-001 is a Custom Policy (Guard) rule; the mapper does not care about rule_type."""
    client = FakeConfigClient(
        {
            "sec434-org-account-owner-tag": [
                _result(
                    "sec434-org-account-owner-tag",
                    "AWS::Organizations::Account",
                    "555566667777",
                    "NON_COMPLIANT",
                    "Owner tag missing",
                )
            ]
        }
    )
    f = config_compliance.evaluate_rules(client, pack, rule_ids=["ORG-001"])[0]
    assert f.rule_id == "ORG-001"
    assert f.resource_type == "AWS::Organizations::Account"
    assert f.status == "NON_COMPLIANT"


def test_results_are_paginated(pack):
    client = FakeConfigClient(
        {
            "sec434-restricted-ssh": [
                _result(
                    "sec434-restricted-ssh", "AWS::EC2::SecurityGroup", "sg-1", "NON_COMPLIANT"
                ),
                _result("sec434-restricted-ssh", "AWS::EC2::SecurityGroup", "sg-2", "COMPLIANT"),
            ]
        },
        paginate=True,
    )
    findings = config_compliance.evaluate_rules(client, pack, rule_ids=["EC2-SG-001"])
    assert {f.resource_id for f in findings} == {"sg-1", "sg-2"}


def test_all_rules_evaluated_when_rule_ids_none(pack):
    # Every pack rule has a config_rule; return an empty result set for each.
    client = FakeConfigClient({r["config_rule"]: [] for r in pack["rules"]})
    findings = config_compliance.evaluate_rules(client, pack, rule_ids=None)
    assert findings == []  # no results recorded for any rule
    assert set(client.calls) == {r["config_rule"] for r in pack["rules"]}


def test_missing_config_rule_raises_compliance_error(pack):
    client = FakeConfigClient({})  # the rule name is absent -> NoSuchConfigRule
    with pytest.raises(config_compliance.ComplianceError) as ei:
        config_compliance.evaluate_rules(client, pack, rule_ids=["S3-001"])
    assert "S3-001" in str(ei.value)


def test_rule_without_backing_config_rule_surfaces_not_applicable(pack):
    """A pack rule with no config_rule yields a synthetic NOT_APPLICABLE, not a silent drop."""
    stripped = {
        **pack,
        "rules": [
            {**r, **({} if r["id"] != "S3-002" else {"config_rule": None})} for r in pack["rules"]
        ],
    }
    client = FakeConfigClient({r["config_rule"]: [] for r in pack["rules"] if r["config_rule"]})
    findings = config_compliance.evaluate_rules(client, stripped, rule_ids=["S3-002"])
    assert len(findings) == 1
    assert findings[0].status == "NOT_APPLICABLE"
    assert "no backing AWS Config rule" in findings[0].rationale
