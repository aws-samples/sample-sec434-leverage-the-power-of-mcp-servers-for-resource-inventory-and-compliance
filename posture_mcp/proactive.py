"""Proactive (pre-deployment) evaluation via AWS Config.

Reactive mode asks "is what's deployed compliant?" — it reads Config's recorded compliance
(config_compliance.py). Proactive mode asks "would this PROPOSED configuration be compliant if I
deployed it?" — it hands a candidate resource configuration to AWS Config's proactive evaluation
(`StartResourceEvaluation` with EvaluationMode=PROACTIVE) and reads the verdict back. Only Custom
Policy (CloudFormation Guard) rules support proactive mode, which is why item 3's ORG rules and
the proactive demo resource are Guard rules.

The call is asynchronous: StartResourceEvaluation returns a ResourceEvaluationId, then
GetResourceEvaluationSummary is polled until the evaluation reaches a terminal status. This module
owns that loop so the MCP tool exposes a single synchronous-looking call (one recordable result).
Nothing here mutates account state — a proactive evaluation never creates the resource.
"""

from __future__ import annotations

import json
import os
import time
from typing import Annotated, Any

from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

# Terminal statuses for a resource evaluation run.
_TERMINAL = {"SUCCEEDED", "FAILED"}


class ProactiveError(Exception):
    pass


def enabled() -> bool:
    """Proactive mode is opt-in via POSTURE_MODE (set by `agent --mode proactive`)."""
    return os.environ.get("POSTURE_MODE", "reactive").lower() == "proactive"


def evaluate_proposed_config(
    client: Any,
    resource_type: str,
    resource_configuration: dict[str, Any] | str,
    *,
    resource_id: str = "proposed-resource",
    schema_type: str = "CFN_RESOURCE_SCHEMA",
    timeout_seconds: int = 60,
    poll_seconds: float = 2.0,
    _now: Any = time.monotonic,
    _sleep: Any = time.sleep,
) -> dict[str, Any]:
    """Evaluate a PROPOSED resource configuration against proactive Config rules.

    `resource_configuration` is the candidate resource state as a JSON object (or JSON string),
    in the shape the resource's CloudFormation schema expects. Returns the compliance verdict and
    the evaluation id. Raises ProactiveError on a failed or timed-out evaluation.

    Two lines carry the lesson: `EvaluationMode="PROACTIVE"` (ask Config about a resource that
    does not exist yet) and `would_deploy` (the verdict becomes a deploy decision). The async
    plumbing lives in `_wait_for_verdict`.
    """
    if isinstance(resource_configuration, dict):
        resource_configuration = json.dumps(resource_configuration)
    try:
        start = client.start_resource_evaluation(
            ResourceDetails={
                "ResourceId": resource_id,
                "ResourceType": resource_type,
                "ResourceConfiguration": resource_configuration,
                "ResourceConfigurationSchemaType": schema_type,
            },
            EvaluationMode="PROACTIVE",  # <- the line that matters: nothing is created
            EvaluationTimeout=timeout_seconds,
        )
    except Exception as e:  # botocore ClientError (InvalidParameter, AccessDenied, ...)
        raise ProactiveError(f"StartResourceEvaluation failed: {e}") from e

    evaluation_id = start["ResourceEvaluationId"]
    summary = _wait_for_verdict(client, evaluation_id, timeout_seconds, poll_seconds, _now, _sleep)
    compliance = summary.get("Compliance", "INSUFFICIENT_DATA")
    return {
        "mode": "proactive",
        "resource_type": resource_type,
        "resource_id": resource_id,
        "evaluation_id": evaluation_id,
        "compliance": compliance,
        "would_deploy": compliance == "COMPLIANT",  # <- the punchline
        "note": (
            "Proactive evaluation only — the resource was NOT created. "
            "COMPLIANT means it would pass the org's proactive Config rules if deployed."
        ),
    }


def _wait_for_verdict(
    client: Any, evaluation_id: str, timeout_seconds: int, poll_seconds: float, now: Any, sleep: Any
) -> dict[str, Any]:
    """Config evaluates asynchronously: poll GetResourceEvaluationSummary until SUCCEEDED/FAILED.

    Pre-written plumbing, not typed on stage. Returns the final summary; raises ProactiveError on
    FAILED (with Config's FailureReason) or when `timeout_seconds` passes without a verdict.
    """
    deadline = now() + timeout_seconds
    while True:
        try:
            summary = client.get_resource_evaluation_summary(ResourceEvaluationId=evaluation_id)
        except Exception as e:
            raise ProactiveError(f"GetResourceEvaluationSummary failed: {e}") from e
        state = summary.get("EvaluationStatus") or {}
        status = state.get("Status", "")
        if status == "FAILED":
            reason = state.get("FailureReason", "unknown")
            raise ProactiveError(f"proactive evaluation {evaluation_id} FAILED: {reason}")
        if status in _TERMINAL:
            return summary
        if now() >= deadline:
            raise ProactiveError(
                f"proactive evaluation {evaluation_id} did not finish within {timeout_seconds}s "
                f"(last status: {status or 'IN_PROGRESS'})"
            )
        sleep(poll_seconds)


def rules_evaluated(client: Any, evaluation_id: str) -> list[dict[str, Any]]:
    """Which proactive Config rules judged this evaluation, and how each one voted.

    The verdict alone does not say WHAT it was validated against; this reads the per-rule results
    (GetComplianceDetailsByResource with the ResourceEvaluationId). These rules are pre-deployed by
    the repo's infra (infra/proactive-rules.yaml, `deploy.sh --proactive`), not by the agent.
    Best-effort: an error here never hides the verdict.
    """
    try:
        resp = client.get_compliance_details_by_resource(ResourceEvaluationId=evaluation_id)
    except Exception as e:
        return [{"error": f"could not list evaluated rules: {e}"}]
    out = []
    for r in resp.get("EvaluationResults", []):
        q = (r.get("EvaluationResultIdentifier") or {}).get("EvaluationResultQualifier") or {}
        out.append(
            {
                "config_rule": q.get("ConfigRuleName"),
                "compliance": r.get("ComplianceType"),
                "annotation": r.get("Annotation"),
            }
        )
    return out


def register(mcp: Any, config_client: Any) -> None:
    """Register the proactive `evaluate_proposed` tool on the MCP server, but only in proactive
    mode. `config_client` is a zero-arg factory returning a boto3 Config client (or a fixture).

    Keeping the tool definition here (rather than in server.py) means proactive support is one
    import + one call to add or remove — the reactive build simply never calls register().
    """
    if not enabled():
        return

    @mcp.tool(
        annotations=ToolAnnotations(
            title="Evaluate proposed", read_only_hint=True, open_world_hint=True
        )
    )
    def evaluate_proposed(
        resource_type: Annotated[str, Field(description="e.g. AWS::S3::Bucket")],
        resource_configuration: Annotated[
            Any,
            Field(
                description=(
                    "The PROPOSED resource configuration to evaluate before deploying it, as a "
                    "JSON object (or JSON string) in the resource's CloudFormation schema shape. "
                    "The resource is NOT created."
                )
            ),
        ],
        resource_id: Annotated[
            str, Field(description="A label for the proposed resource (not a real id)")
        ] = "proposed-resource",
    ) -> dict[str, Any]:
        """Proactively evaluate a PROPOSED resource configuration against the org's proactive rules.

        Proactive (pre-deployment) mode: hands the candidate configuration to AWS Config
        (StartResourceEvaluation, EvaluationMode=PROACTIVE) and reads the verdict back. Only Custom
        Policy (CloudFormation Guard) rules participate. Read-only — nothing is created or changed.
        `rules_evaluated` names the pre-deployed Config rule(s) that produced the verdict.
        """
        client = config_client()
        try:
            out = evaluate_proposed_config(
                client,
                resource_type=resource_type,
                resource_configuration=resource_configuration,
                resource_id=resource_id,
            )
        except ProactiveError as e:
            raise ToolError(
                f"{e} — proactive evaluation needs a Custom Policy (Guard) Config rule in "
                "PROACTIVE mode for this resource type (see infra/guard/)."
            ) from None
        out["rules_evaluated"] = rules_evaluated(client, out["evaluation_id"])
        return out
