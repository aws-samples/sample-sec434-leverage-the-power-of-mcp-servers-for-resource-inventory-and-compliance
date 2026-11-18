"""Tests for the retained policy plumbing: pack loading, summary, and Config-item normalization.

The in-code evaluator is gone (compliance is AWS Config's now — see test_config_compliance.py);
what remains here is the pack registry and the normalize_item helper diff_config relies on.
"""

from __future__ import annotations

import pytest

from posture_mcp import policy


def test_pack_loads_and_summarizes(pack):
    assert pack["name"] == "sec434-baseline"
    s = policy.summarize_pack(pack)
    assert "S3-001" in s and "EC2-SG-001" in s


def test_every_rule_names_a_backing_config_rule(pack):
    """R2 invariant: each policy rule maps to an AWS Config rule (managed or guard)."""
    for r in pack["rules"]:
        assert r.get("config_rule"), f"{r['id']} has no backing config_rule"
        assert r.get("rule_type") in ("managed", "guard"), f"{r['id']} bad rule_type"


def test_guard_rules_carry_inline_source(pack):
    """Custom Policy (Guard) rules ship their logic inline so the demo can show what we own."""
    guard_rules = [r for r in pack["rules"] if r.get("rule_type") == "guard"]
    assert {r["id"] for r in guard_rules} == {"ORG-001", "ORG-002"}
    for r in guard_rules:
        assert "rule " in r["guard"], f"{r['id']} guard source missing a rule block"


def test_summary_includes_org_rules_and_rule_type(pack):
    s = policy.summarize_pack(pack)
    assert "ORG-001" in s and "ORG-002" in s
    assert "[guard]" in s and "[managed]" in s


def test_rule_by_id(pack):
    assert policy.rule_by_id(pack, "S3-001")["title"].startswith("S3 buckets")
    assert policy.rule_by_id(pack, "NOPE") is None


def test_duplicate_rule_ids_rejected(tmp_path):
    import yaml

    bad = tmp_path / "dup.yaml"
    bad.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "name": "x",
                "rules": [
                    {"id": "A", "title": "a", "severity": "LOW", "resource_type": "*"},
                    {"id": "A", "title": "a2", "severity": "LOW", "resource_type": "*"},
                ],
            }
        )
    )
    with pytest.raises(ValueError, match="duplicate rule ids"):
        policy.load_pack(bad)


def test_normalize_item_decodes_json_strings_and_list_tags():
    item = {
        "resourceType": "AWS::S3::Bucket",
        "configuration": '{"name":"b"}',
        "supplementaryConfiguration": {
            "PublicAccessBlockConfiguration": '{"blockPublicAcls":true}'
        },
        "tags": [{"key": "Owner", "value": "team"}],
    }
    norm = policy.normalize_item(item)
    assert norm["configuration"] == {"name": "b"}
    assert norm["supplementaryConfiguration"]["PublicAccessBlockConfiguration"] == {
        "blockPublicAcls": True
    }
    assert norm["tags"] == {"Owner": "team"}


def test_normalize_item_leaves_dicts_untouched():
    item = {"configuration": {"already": "dict"}, "tags": {"Owner": "t"}}
    norm = policy.normalize_item(item)
    assert norm["configuration"] == {"already": "dict"}
    assert norm["tags"] == {"Owner": "t"}
