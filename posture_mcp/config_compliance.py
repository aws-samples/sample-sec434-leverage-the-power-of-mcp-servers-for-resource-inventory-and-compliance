"""Config-backed policy evaluation.

The compliance verdict is AWS Config's, not ours. Each policy rule in the pack names a backing
AWS Config rule (`config_rule`); we read that rule's evaluation results with the Config compliance
APIs and map them into the same `Finding` shape the rest of the pipeline already speaks
(propose_remediation, the audit ledger, the agent prompt). Nothing here mutates anything.

Why this and not an in-code evaluator: the policy logic lives in the Config rules you own and
version — AWS-managed rules for the checks AWS already ships (S3 public access, restricted-ssh),
and Custom Policy (CloudFormation Guard) rules for the org-structure checks and for proactive
pre-deployment evaluation (see infra/). The agent reads the verdict; it never re-derives it.

Two Config APIs, both read-only:
  DescribeComplianceByConfigRule   — per-rule roll-up (is this rule COMPLIANT overall?)
  GetComplianceDetailsByConfigRule — per-resource results (which resources failed this rule)
"""

from __future__ import annotations

from typing import Any

from posture_mcp.policy import Finding, rule_by_id

# AWS Config ComplianceType -> our Finding.status. Config emits COMPLIANT / NON_COMPLIANT /
# NOT_APPLICABLE / INSUFFICIENT_DATA; the first three map straight through, INSUFFICIENT_DATA
# (rule has not evaluated anything yet) surfaces as NOT_APPLICABLE so it is never read as a pass.
_STATUS = {
    "COMPLIANT": "COMPLIANT",
    "NON_COMPLIANT": "NON_COMPLIANT",
    "NOT_APPLICABLE": "NOT_APPLICABLE",
    "INSUFFICIENT_DATA": "NOT_APPLICABLE",
}


class ComplianceError(Exception):
    pass


def _config_rule_name(rule: dict[str, Any]) -> str | None:
    """The AWS Config rule that backs a pack rule.

    Preference order: an explicit top-level `config_rule` on the rule, else the one named in the
    `remediation` block (kept there historically for the SSM document mapping).
    """
    if rule.get("config_rule"):
        return str(rule["config_rule"])
    rem = rule.get("remediation") or {}
    return str(rem["config_rule"]) if rem.get("config_rule") else None


def _detail_results(client: Any, config_rule_name: str) -> list[dict[str, Any]]:
    """All per-resource evaluation results for one Config rule (paginated, read-only)."""
    results: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {"ConfigRuleName": config_rule_name}
        if token:
            kwargs["NextToken"] = token
        resp = client.get_compliance_details_by_config_rule(**kwargs)
        results.extend(resp.get("EvaluationResults", []))
        token = resp.get("NextToken")
        if not token:
            return results


def _finding_from_result(rule: dict[str, Any], result: dict[str, Any]) -> Finding:
    """Map one Config EvaluationResult onto a Finding, carrying the pack rule's metadata."""
    qual = (result.get("EvaluationResultIdentifier") or {}).get("EvaluationResultQualifier") or {}
    compliance = result.get("ComplianceType", "INSUFFICIENT_DATA")
    status = _STATUS.get(compliance, "NOT_APPLICABLE")
    annotation = result.get("Annotation")
    resource_id = qual.get("ResourceId", "")
    # Config EvaluationResults carry ResourceId and ResourceType but not resourceName / account /
    # region. For most resource types (S3 buckets, SGs) the id is the name the remediation needs,
    # so fall resource_name back to the id; account/region stay None unless the caller enriches.
    return Finding(
        rule_id=rule["id"],
        title=rule["title"],
        severity=rule["severity"],
        resource_type=qual.get("ResourceType", rule.get("resource_type", "")),
        resource_id=resource_id,
        resource_name=resource_id or None,
        account_id=None,
        region=None,
        status=status,
        failed_checks=[annotation] if (status == "NON_COMPLIANT" and annotation) else [],
        rationale=rule.get("rationale"),
        remediation_available="remediation" in rule,
    )


def evaluate_rules(
    client: Any,
    pack: dict[str, Any],
    rule_ids: list[str] | None = None,
) -> list[Finding]:
    """Read AWS Config compliance for the pack's rules and return findings.

    `rule_ids` optionally restricts to a subset of pack rule ids (e.g. ["S3-001"]). A pack rule
    with no backing `config_rule` is skipped with a synthetic NOT_APPLICABLE finding so the caller
    can see it was not evaluated rather than silently dropping it.
    """
    wanted = pack["rules"] if rule_ids is None else [rule_by_id(pack, rid) for rid in rule_ids]
    findings: list[Finding] = []
    for rule in wanted:
        if rule is None:
            continue
        name = _config_rule_name(rule)
        if not name:
            findings.append(
                Finding(
                    rule_id=rule["id"],
                    title=rule["title"],
                    severity=rule["severity"],
                    resource_type=rule.get("resource_type", ""),
                    resource_id="",
                    resource_name=None,
                    account_id=None,
                    region=None,
                    status="NOT_APPLICABLE",
                    failed_checks=[],
                    rationale="no backing AWS Config rule defined for this policy rule",
                    remediation_available="remediation" in rule,
                )
            )
            continue
        try:
            results = _detail_results(client, name)
        except Exception as e:  # botocore ClientError (NoSuchConfigRule, AccessDenied, ...)
            raise ComplianceError(
                f"reading compliance for Config rule {name!r} (pack rule {rule['id']}): {e}"
            ) from e
        for result in results:
            findings.append(_finding_from_result(rule, result))
    return findings
