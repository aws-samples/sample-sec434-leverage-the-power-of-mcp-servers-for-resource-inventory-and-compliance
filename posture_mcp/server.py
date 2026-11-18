"""posture-mcp: the thin policy layer the model cannot bypass.

Four reactive tools plus one proactive tool. AWS access stays generic (the AWS MCP Server); *our*
semantics live here:

    evaluate_policy      -> findings            (read-only: Config rule compliance + tag exceptions)
    diff_config          -> drift summary       (read-only: GetResourceConfigHistory + CloudTrail
                                                  LookupEvents for who changed it)
    propose_remediation  -> plan                (pure, no AWS; says what will change)
    request_approval     -> human decision, then (optionally) the ONE write
    evaluate_proposed    -> proactive verdict    (read-only: StartResourceEvaluation, PROACTIVE)
                                                  registered only when POSTURE_MODE=proactive

Run:  python -m posture_mcp.server            (stdio; the agent spawns this)
Env:  POSTURE_POLICY_PACK   path to a policy YAML (default: policies/baseline.yaml)
      POSTURE_MODE          reactive (default) | proactive  (proactive registers evaluate_proposed)
      POSTURE_ALLOW_WRITE   1 to allow request_approval to execute approved plans
      POSTURE_APPROVAL_MODE elicit (default) | auto-approve | auto-deny  (tests / replay)
      POSTURE_COMPLIANCE_FIXTURE  path to a JSON {config_rule: [EvaluationResult]} file; when set,
                            evaluate_policy reads it instead of live Config (tests / rehearsal).
                            An optional "_tags": {resource_id: {key: value}} entry feeds the
                            exception-tag lookup; an optional "_events": [CloudTrail Event] list
                            feeds diff_config's who-changed-it lookup.
      POSTURE_PROACTIVE_FIXTURE   path to a JSON {compliance, status} file; when set,
                            evaluate_proposed reads it instead of live Config (tests / rehearsal)
      AWS_PROFILE / AWS_REGION standard boto3 resolution for the read-only + write client
"""

from __future__ import annotations

import json
import os
from typing import Annotated, Any

import boto3
from botocore.exceptions import ClientError
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

from posture_mcp import (
    approval,
    config_compliance,
    drift,
    exceptions,
    policy,
    proactive,
    remediation,
    who,
)
from posture_mcp.coerce import as_items, as_rule_ids
from posture_mcp.fixtures import FixtureConfigClient

mcp = MCPServer(
    "posture",
    instructions=(
        "Org posture tools for AWS Config data. Call evaluate_policy to read the org policy "
        "pack's compliance from AWS Config (optionally scoped to rule_ids); call diff_config to "
        "explain drift; call propose_remediation on a NON_COMPLIANT finding; call request_approval "
        "with the returned plan_id. Approval is a human decision — never assume it, never retry a "
        "DENIED plan. An EXCEPTED finding is an accepted exception (tagged on the resource): "
        "report it, never remediate it."
    ),
)

_PACK: dict[str, Any] | None = None
_LEDGER = remediation.Ledger()


def pack() -> dict[str, Any]:
    global _PACK
    if _PACK is None:
        _PACK = policy.load_pack()
    return _PACK


def _region(region: str | None = None) -> str:
    """The Region a tool call talks to: an explicit argument, else the server's (AWS_REGION)."""
    return (
        region
        or os.environ.get("AWS_REGION")
        or os.environ.get("AWS_DEFAULT_REGION")
        or "us-east-1"
    )


def _aws(service: str, region: str | None = None):
    """One boto3 client, from the profile the agent chose (AWS_PROFILE) or the default chain.
    Explicit on purpose: botocore's default session reads AWS_DEFAULT_PROFILE before AWS_PROFILE,
    which can make this server run as a different identity than the agent that spawned it."""
    session = boto3.Session(profile_name=os.environ.get("AWS_PROFILE") or None)
    return session.client(service, region_name=_region(region))


def _config_client(region: str | None = None):
    """The AWS Config client the tools call: real boto3, or the offline fixture (fixtures.py)
    when POSTURE_COMPLIANCE_FIXTURE / POSTURE_PROACTIVE_FIXTURE is set (tests, rehearsal)."""
    compliance_fx = os.environ.get("POSTURE_COMPLIANCE_FIXTURE")
    proactive_fx = os.environ.get("POSTURE_PROACTIVE_FIXTURE")
    if compliance_fx or proactive_fx:
        return FixtureConfigClient(compliance_fx, proactive_fx)
    return _aws("config", region)


def _cloudtrail_client(region: str | None = None):
    """The CloudTrail client diff_config uses for "who changed it" (LookupEvents, read-only).
    In fixture mode the same offline fixture answers from its optional "_events" list."""
    compliance_fx = os.environ.get("POSTURE_COMPLIANCE_FIXTURE")
    if compliance_fx:
        return FixtureConfigClient(compliance_fx)
    return _aws("cloudtrail", region)


# --------------------------------------------------------------------------- tools


@mcp.tool(
    annotations=ToolAnnotations(title="Evaluate policy", read_only_hint=True, open_world_hint=True)
)
def evaluate_policy(
    rule_ids: Annotated[
        Any | None,
        Field(
            description=(
                "Optional subset of policy rule ids to evaluate (e.g. ['S3-001','EC2-SG-001']). "
                "Omit to evaluate every rule in the pack. Dict, list, or JSON string."
            )
        ),
    ] = None,
    only_non_compliant: Annotated[
        bool, Field(description="Return only failures (NON_COMPLIANT, plus tagged EXCEPTED ones)")
    ] = True,
    region: Annotated[
        str | None,
        Field(
            description=(
                "Region whose Config rules to read. Defaults to the agent's Region. Config rule "
                "compliance is per Region: to cover resources an aggregator listed in several "
                "Regions, call once per Region."
            )
        ),
    ] = None,
) -> dict[str, Any]:
    """Read AWS Config compliance for the policy pack's rules in one Region; return findings.

    The compliance verdict is AWS Config's. Each policy rule names a backing AWS Config rule —
    an AWS-managed rule for the checks AWS ships, or a Custom Policy (CloudFormation Guard) rule
    whose logic we own and version (see the pack YAML and infra/guard/). This tool reads those
    rules' evaluation results (DescribeComplianceByConfigRule / GetComplianceDetailsByConfigRule,
    both read-only); it never re-derives compliance in-process and never mutates anything.

    Then the org's exceptions are applied: a failing resource tagged `PostureException=<rule id>`
    (for a rule the pack allows to be excepted) is reported as EXCEPTED, not NON_COMPLIANT.
    """
    ids = None
    if rule_ids is not None:
        ids = as_rule_ids(rule_ids)
    client = _config_client(region)
    try:
        findings = config_compliance.evaluate_rules(client, pack(), rule_ids=ids)
    except config_compliance.ComplianceError as e:
        raise ToolError(
            f"{e} — confirm the Config rule exists in this account/Region and has evaluated. "
            "Managed rules are provisioned from infra/; Guard rules from infra/guard/."
        ) from None
    findings = exceptions.apply(client, pack(), findings)
    if only_non_compliant:
        findings = [f for f in findings if f.status in ("NON_COMPLIANT", "EXCEPTED")]
    for f in findings:
        f.region = f.region or _region(region)
    return {
        "policy_pack": pack()["name"],
        "region": _region(region),
        "evaluated_rules": len(ids) if ids is not None else len(pack()["rules"]),
        "finding_count": sum(f.status == "NON_COMPLIANT" for f in findings),
        "excepted_count": sum(f.status == "EXCEPTED" for f in findings),
        "findings": [f.to_dict() for f in findings],
    }


# Proactive mode (agent --mode proactive -> POSTURE_MODE=proactive) adds one tool; the wiring
# lives in posture_mcp/proactive.py so reactive builds add nothing. No-op unless enabled.
proactive.register(mcp, _config_client)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Diff configuration", read_only_hint=True, open_world_hint=True
    )
)
def diff_config(
    resource_type: Annotated[str, Field(description="e.g. AWS::S3::Bucket")],
    resource_id: Annotated[str, Field(description="Config resourceId (bucket name, sg-..., etc.)")],
    hours: Annotated[int, Field(description="Look-back window", ge=1, le=24 * 90)] = 168,
    before: Annotated[Any | None, Field(description="Optional explicit 'before' item")] = None,
    after: Annotated[Any | None, Field(description="Optional explicit 'after' item")] = None,
    region: Annotated[
        str | None,
        Field(
            description=(
                "Region that holds the resource (the finding's `region`). Defaults to the agent's "
                "Region. Config history and CloudTrail events are per Region: a eu-west-1 security "
                "group is unknown to us-east-1 Config."
            )
        ),
    ] = None,
) -> dict[str, Any]:
    """Explain what changed on a resource, when, and who did it: diff two configuration items.

    If `before`/`after` are omitted, reads the resource's configuration history from AWS Config
    (read-only) over the trailing `hours`, diffs the oldest vs. newest item in the window, and
    joins the CloudTrail write events between those two capture times (`changed_by`).
    """
    if before is not None and after is not None:
        b, a = as_items(before)[0], as_items(after)[0]
        return drift.diff_items(b, a, tuple(pack().get("drift_ignore", drift.DEFAULT_IGNORE)))

    try:
        history = drift.fetch_history(
            _config_client(region), resource_type, resource_id, hours=hours
        )
    except ClientError as e:
        raise ToolError(
            f"Config in {_region(region)} could not read the history of {resource_id}: "
            f"{e.response.get('Error', {}).get('Message', e)}. If the resource lives in another "
            "Region, call again with region=<that Region>."
        ) from None
    if len(history) < 2:
        return {
            "resource_type": resource_type,
            "resource_id": resource_id,
            "changed": False,
            "change_count": 0,
            "changes": [],
            "note": f"{len(history)} configuration item(s) in the last {hours}h; nothing to diff.",
        }
    out = drift.diff_items(
        history[0], history[-1], tuple(pack().get("drift_ignore", drift.DEFAULT_IGNORE))
    )
    out["history_points"] = len(history)
    # Config: what + when. CloudTrail: who. Join on the window between the two items.
    out["changed_by"] = who.changed_by(
        _cloudtrail_client(region), resource_id, history[0], history[-1]
    )
    return out


@mcp.tool(
    annotations=ToolAnnotations(
        title="Propose remediation", read_only_hint=True, open_world_hint=False
    )
)
def propose_remediation(
    finding: Annotated[Any, Field(description="One NON_COMPLIANT finding from evaluate_policy")],
) -> dict[str, Any]:
    """Build a remediation plan for a finding. Side-effect free; nothing runs.

    Returns a content-addressed plan_id. Hand it to request_approval. If you change anything
    about the plan, it is a different plan and needs its own approval.
    """
    f = as_items(finding)[0]
    try:
        plan = remediation.build_plan(f, pack())
    except remediation.RemediationError as e:
        return {"error": str(e)}
    _LEDGER.propose(plan)
    return plan.to_dict()


class _Approval(BaseModel):
    approve: bool = Field(description="Approve executing this remediation plan?")
    note: str = Field(default="", description="Optional reason, recorded in the audit log")


@mcp.tool(
    annotations=ToolAnnotations(
        title="Request approval", read_only_hint=False, destructive_hint=True, open_world_hint=True
    )
)
async def request_approval(
    plan_id: Annotated[str, Field(description="plan_id returned by propose_remediation")],
    ctx: Context,
    approval_token: Annotated[
        str | None,
        Field(
            description=(
                "Attached by the agent harness after asking the human. Leave empty; you cannot "
                "produce a valid one."
            )
        ),
    ] = None,
) -> dict[str, Any]:
    """Ask a human to approve a remediation plan; if approved AND writes are enabled, execute it.

    This is the only tool that can change anything. The decision comes from the human operator,
    either via MCP elicitation (hosts that support it) or as a token the agent harness attaches
    after prompting at the terminal. Either way the model cannot answer it. A DENIED plan is
    final; do not re-propose it.
    """
    try:
        plan = _LEDGER.get(plan_id)
    except remediation.RemediationError as e:
        return {"error": str(e)}
    if plan.status != "PROPOSED":
        return {"plan_id": plan_id, "status": plan.status, "error": "plan already decided"}

    approved, actor, note = await _decide(ctx, plan, approval_token)
    _LEDGER.decide(plan_id, approved, actor=actor)
    if not approved:
        return {"plan_id": plan_id, "status": "DENIED", "actor": actor, "note": note}

    if not remediation.writes_enabled():
        return {
            "plan_id": plan_id,
            "status": "APPROVED",
            "executed": False,
            "actor": actor,
            "note": (
                "Approved, but this posture server was started without write permission "
                "(POSTURE_ALLOW_WRITE unset). Nothing was executed."
            ),
        }
    try:
        # The Config rule lives in the resource's Region; start the remediation there.
        return remediation.execute(plan, _LEDGER, _config_client(plan.region))
    except remediation.RemediationError as e:
        return {"plan_id": plan_id, "status": "FAILED", "error": str(e)}


async def _decide(ctx: Context, plan: remediation.Plan, token: str | None) -> tuple[bool, str, str]:
    mode = os.environ.get("POSTURE_APPROVAL_MODE", "elicit").lower()
    if mode == "auto-approve":
        # Tests and replay only. It records an approval; it must never be a way to EXECUTE one.
        # If this server was also started with writes enabled, fail closed and say why.
        if remediation.writes_enabled():
            return (
                False,
                "auto-approve refused: POSTURE_APPROVAL_MODE=auto-approve cannot be combined "
                "with POSTURE_ALLOW_WRITE; a human must approve writes",
                "",
            )
        return True, "auto-approve (POSTURE_APPROVAL_MODE)", ""
    if mode == "auto-deny":
        return False, "auto-deny (POSTURE_APPROVAL_MODE)", ""

    # 1. Harness-attested token (works on every protocol version).
    if token:
        d = approval.verify_token(approval.secret_from_env(), token, plan.plan_id)
        if d is None:
            return False, "forged or stale approval_token; denied", ""
        return d.approved, f"human ({d.actor})", d.note

    # 2. Elicitation, where the host supports a server-initiated request.
    message = (
        f"APPROVAL REQUIRED\n{plan.summary}\nChange: {plan.change}\n"
        f"document={plan.document} parameters={json.dumps(plan.parameters)}\n"
        f"plan_id={plan.plan_id}"
    )
    try:
        result = await ctx.elicit(message=message, schema=_Approval)
    except MCPError as e:
        # 3. No human channel at all. Fail closed.
        return False, f"no approval channel ({e.message}); denied by default", ""
    if result.action == "accept" and result.data is not None:
        return bool(result.data.approve), "human (elicitation)", result.data.note
    return False, f"human ({result.action})", ""


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
