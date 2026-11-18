"""Remediation plans, the approval ledger, and the ONE code path that can execute a write.

Design notes we say on stage:
- `build_plan` has no side effects; it renders a plan from the policy pack's remediation block.
- Plans are content-addressed (`plan_id` = sha256 of the plan). You approve *this* plan, not
  "remediation in general"; a changed plan is a new id.
- `execute` is the only function that calls a mutating AWS API, and it refuses unless
  (a) the plan was approved in this process's ledger and (b) writes are enabled by the operator
  (`POSTURE_ALLOW_WRITE=1`). IAM on the posture role is the boundary beneath that.
- Every decision is appended to an audit JSONL file so the talk can show the trail.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from posture_mcp.policy import rule_by_id

STATE_DIR = Path(os.environ.get("POSTURE_STATE_DIR", Path.home() / ".config-posture-agent"))
AUDIT_LOG = STATE_DIR / "audit.jsonl"


class RemediationError(Exception):
    pass


@dataclass
class Plan:
    plan_id: str
    rule_id: str
    resource_type: str
    resource_id: str
    resource_name: str | None
    account_id: str | None
    region: str | None
    config_rule: str
    document: str
    parameters: dict[str, str]
    summary: str
    change: str = ""  # what the document will change on the resource, in one plain sentence
    status: str = "PROPOSED"  # PROPOSED | APPROVED | DENIED | EXECUTED | FAILED
    execution_id: str | None = None
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _render(template: str, finding: dict[str, Any]) -> str:
    out = template
    for key in ("resourceId", "resourceName", "accountId", "awsRegion"):
        alias = {
            "resourceId": "resource_id",
            "resourceName": "resource_name",
            "accountId": "account_id",
            "awsRegion": "region",
        }[key]
        val = finding.get(alias) or finding.get(key) or ""
        out = out.replace("{{" + key + "}}", str(val))
    return out


def build_plan(finding: dict[str, Any], pack: dict[str, Any]) -> Plan:
    """Render a remediation plan for a NON_COMPLIANT finding. No side effects."""
    if finding.get("status") == "EXCEPTED":
        raise RemediationError(
            f"{finding.get('resource_id')} is EXCEPTED from {finding.get('rule_id')} by tag "
            f"{finding.get('exception')}; the org accepted this. Nothing to remediate."
        )
    if finding.get("status") != "NON_COMPLIANT":
        raise RemediationError("only NON_COMPLIANT findings can be remediated")
    rule = rule_by_id(pack, finding["rule_id"])
    if rule is None:
        raise RemediationError(f"unknown rule {finding['rule_id']!r}")
    rem = rule.get("remediation")
    if not rem:
        raise RemediationError(f"rule {rule['id']} has no remediation defined in the policy pack")

    params = {k: _render(str(v), finding) for k, v in rem.get("parameters", {}).items()}
    body = {
        "rule_id": rule["id"],
        "resource_type": finding["resource_type"],
        "resource_id": finding["resource_id"],
        "config_rule": rem["config_rule"],
        "document": rem["document"],
        "parameters": params,
    }
    plan_id = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    summary = (
        f"Run SSM Automation '{rem['document']}' via Config rule '{rem['config_rule']}' on "
        f"{finding['resource_type']} {finding['resource_id']} "
        f"to fix {rule['id']} ({rule['title']})."
    )
    return Plan(
        plan_id=plan_id,
        resource_name=finding.get("resource_name"),
        account_id=finding.get("account_id"),
        # Where it actually RUNS. Config rules are Regional, so the remediation must be started
        # in the Region that holds the resource: the finding's Region (evaluate_policy stamps it),
        # falling back to this server's Region only when the finding has none.
        region=finding.get("region")
        or os.environ.get("AWS_REGION")
        or os.environ.get("AWS_DEFAULT_REGION"),
        summary=summary,
        # The human-readable effect, from the pack. Derived from rule + resource, which are
        # already in the hashed body, so it does not need to be hashed itself.
        change=_render(str(rem.get("change", "")), finding),
        **body,
    )


class Ledger:
    """In-process record of plans and approvals, mirrored to an audit log."""

    def __init__(self, audit_log: Path = AUDIT_LOG):
        self._plans: dict[str, Plan] = {}
        self._audit = audit_log

    def propose(self, plan: Plan) -> Plan:
        self._plans[plan.plan_id] = plan
        self._audit_write("PROPOSED", plan)
        return plan

    def get(self, plan_id: str) -> Plan:
        try:
            return self._plans[plan_id]
        except KeyError as e:
            raise RemediationError(
                f"unknown plan_id {plan_id!r}; call propose_remediation first"
            ) from e

    def decide(self, plan_id: str, approved: bool, actor: str) -> Plan:
        plan = self.get(plan_id)
        if plan.status != "PROPOSED":
            raise RemediationError(f"plan {plan_id} already {plan.status}")
        plan.status = "APPROVED" if approved else "DENIED"
        self._audit_write(plan.status, plan, actor=actor)
        return plan

    def mark(self, plan_id: str, status: str, execution_id: str | None = None) -> Plan:
        plan = self.get(plan_id)
        plan.status = status
        plan.execution_id = execution_id
        self._audit_write(status, plan)
        return plan

    def _audit_write(self, event: str, plan: Plan, **extra: Any) -> None:
        try:
            self._audit.parent.mkdir(parents=True, exist_ok=True)
            with self._audit.open("a") as fh:
                fh.write(
                    json.dumps({"ts": time.time(), "event": event, **extra, **plan.to_dict()})
                    + "\n"
                )
        except OSError:
            pass  # audit is best-effort on a laptop; never block the demo on disk


def writes_enabled() -> bool:
    return os.environ.get("POSTURE_ALLOW_WRITE", "").lower() in ("1", "true", "yes")


def execute(plan: Plan, ledger: Ledger, config_client: Any) -> dict[str, Any]:
    """The only mutating call in this package. Refuses unless approved AND writes enabled."""
    if plan.status != "APPROVED":
        raise RemediationError(f"plan {plan.plan_id} is {plan.status}, not APPROVED")
    if not writes_enabled():
        raise RemediationError(
            "writes are disabled on this posture server (set POSTURE_ALLOW_WRITE=1 / "
            "run the agent with --allow-write). The plan stays APPROVED; nothing was executed."
        )
    try:
        resp = config_client.start_remediation_execution(
            ConfigRuleName=plan.config_rule,
            ResourceKeys=[{"resourceType": plan.resource_type, "resourceId": plan.resource_id}],
        )
    except (
        Exception
    ) as e:  # botocore ClientError incl. AccessDenied — surface it, that's the lesson
        ledger.mark(plan.plan_id, "FAILED")
        raise RemediationError(f"StartRemediationExecution failed: {e}") from e
    failed = resp.get("FailedItems") or []
    if failed:
        ledger.mark(plan.plan_id, "FAILED")
        raise RemediationError(f"Config rejected the remediation: {failed}")
    ledger.mark(
        plan.plan_id, "EXECUTED", execution_id=resp.get("ResponseMetadata", {}).get("RequestId")
    )
    return {
        "plan_id": plan.plan_id,
        "status": "EXECUTED",
        "config_rule": plan.config_rule,
        "resource_id": plan.resource_id,
        "request_id": plan.execution_id,
        "next": "Poll with describe-remediation-execution-status; the SSM Automation runs async.",
    }
