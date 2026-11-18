"""Policy exceptions, declared as a tag on the resource itself.

AWS Config's verdict is binary: the rule matched or it did not. Real estates have resources that
break a rule on purpose (a bastion host whose SSH must be reachable from the internet). The org
records that decision where the resource lives, as a tag, and this module reads it:

    PostureException = EC2-SG-001        "we accept this resource failing EC2-SG-001"

A NON_COMPLIANT finding whose resource carries the tag for its rule becomes EXCEPTED. It is still
reported (the room sees it), and it is never remediated (remediation.build_plan refuses).

Two guards keep this honest, and neither is a prompt:
  - the policy pack decides which rules may be excepted at all (`exception_allowed: true`). A
    PostureException tag on a public bucket does nothing: S3-001 has no legitimate exception.
  - who may set the tag is IAM (`aws:TagKeys` / `aws:RequestTag` conditions on ec2:CreateTags).
    The agent role is denied every ec2:Create* through the MCP path, so the agent cannot grant
    itself an exception.

Tags are read with one Config advanced query per rule (SelectResourceConfig, read-only), scoped
to the resources Config flagged, so the lookup costs one call per rule with failures.
"""

from __future__ import annotations

import json
from typing import Any

from posture_mcp.policy import Finding, rule_by_id

DEFAULT_TAG_KEY = "PostureException"


def tag_key(pack: dict[str, Any]) -> str:
    return str((pack.get("exceptions") or {}).get("tag_key") or DEFAULT_TAG_KEY)


def allows_exception(rule: dict[str, Any] | None) -> bool:
    return bool(rule and rule.get("exception_allowed"))


def resource_tags(client: Any, resource_type: str, resource_ids: list[str]) -> dict[str, dict]:
    """{resource_id: {tag_key: tag_value}} for the given resources, from Config's inventory."""
    out: dict[str, dict[str, str]] = {}
    for i in range(0, len(resource_ids), 50):
        ids = ", ".join(f"'{rid}'" for rid in resource_ids[i : i + 50])
        expr = (
            f"SELECT resourceId, tags WHERE resourceType = '{resource_type}' "
            f"AND resourceId IN ({ids})"
        )
        token: str | None = None
        while True:
            kwargs: dict[str, Any] = {"Expression": expr}
            if token:
                kwargs["NextToken"] = token
            resp = client.select_resource_config(**kwargs)
            for raw in resp.get("Results", []):
                item = json.loads(raw) if isinstance(raw, str) else raw
                tags = item.get("tags") or []
                if isinstance(tags, list):  # advanced query shape: [{key, value, tag}]
                    tags = {t.get("key"): t.get("value") for t in tags if isinstance(t, dict)}
                out[item["resourceId"]] = tags
            token = resp.get("NextToken")
            if not token:
                break
    return out


def excepted_rules(tag_value: str | None) -> set[str]:
    """`EC2-SG-001` or `EC2-SG-001, EC2-SG-002` -> {'EC2-SG-001', ...}."""
    return {v.strip() for v in str(tag_value or "").split(",") if v.strip()}


def apply(client: Any, pack: dict[str, Any], findings: list[Finding]) -> list[Finding]:
    """Turn NON_COMPLIANT findings into EXCEPTED where the resource carries the exception tag
    for that rule AND the pack allows that rule to be excepted. Everything else passes through."""
    key = tag_key(pack)
    # One tag lookup per rule, only for the resources Config flagged under an exceptable rule.
    by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        if f.status == "NON_COMPLIANT" and allows_exception(rule_by_id(pack, f.rule_id)):
            by_rule.setdefault(f.rule_id, []).append(f)
    for rule_id, group in by_rule.items():
        tags = resource_tags(client, group[0].resource_type, [f.resource_id for f in group])
        for f in group:
            value = (tags.get(f.resource_id) or {}).get(key)
            if rule_id in excepted_rules(value):
                f.status = "EXCEPTED"
                f.exception = f"{key}={value}"
    return findings
