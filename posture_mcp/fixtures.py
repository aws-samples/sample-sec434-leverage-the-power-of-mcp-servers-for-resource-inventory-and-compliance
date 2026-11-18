"""Offline stand-in for the boto3 AWS Config client, so the posture tools run with no AWS.

`server._config_client()` returns a FixtureConfigClient instead of a real client when a fixture
env var is set (tests, rehearsal). Live runs leave them unset and get real boto3.

    POSTURE_COMPLIANCE_FIXTURE  JSON {config_rule: [EvaluationResult, ...]}  -> evaluate_policy
                                plus optional "_tags": {resource_id: {key: value}} for exceptions
                                and optional "_events": [CloudTrail Event, ...] for who changed it
    POSTURE_PROACTIVE_FIXTURE   JSON {compliance, status, ...}               -> evaluate_proposed
"""

from __future__ import annotations

import json
import re
from typing import Any


class FixtureConfigClient:
    """Read-only fake of the Config (and CloudTrail LookupEvents) client methods the tools call.

    A Config rule absent from the compliance fixture raises, mimicking NoSuchConfigRuleException.
    """

    def __init__(self, compliance_path: str | None, proactive_path: str | None = None):
        self._results: dict[str, list[dict[str, Any]]] = {}
        self._tags: dict[str, dict[str, str]] = {}
        self._events: list[dict[str, Any]] = []
        if compliance_path:
            with open(compliance_path) as fh:
                self._results = json.load(fh)
            # Optional "_tags": {resource_id: {key: value}} feeds the exception-tag lookup.
            self._tags = self._results.pop("_tags", {})
            # Optional "_events": CloudTrail Events (LookupEvents shape) feed who-changed-it.
            self._events = self._results.pop("_events", [])
        self._proactive: dict[str, Any] = {}
        if proactive_path:
            with open(proactive_path) as fh:
                self._proactive = json.load(fh)

    # ------------------------------------------------------------ reactive (evaluate_policy)

    def get_compliance_details_by_config_rule(self, **kwargs: Any) -> dict[str, Any]:
        name = kwargs["ConfigRuleName"]
        if name not in self._results:
            raise RuntimeError(f"NoSuchConfigRuleException: {name}")
        return {"EvaluationResults": self._results[name]}

    def select_resource_config(self, **kwargs: Any) -> dict[str, Any]:
        """Answers the one query exceptions.py issues: resourceId + tags for a list of ids."""
        ids = re.findall(r"'([^']+)'", kwargs["Expression"].split(" IN ", 1)[-1])
        rows = [
            {"resourceId": rid, "tags": [{"key": k, "value": v} for k, v in tags.items()]}
            for rid in ids
            for tags in [self._tags.get(rid, {})]
        ]
        return {"Results": [json.dumps(row) for row in rows]}

    def lookup_events(self, **kwargs: Any) -> dict[str, Any]:
        """CloudTrail LookupEvents fake: the fixture's "_events" whose Resources name the id."""
        wanted = {a["AttributeValue"] for a in kwargs.get("LookupAttributes", [])}
        hits = [
            ev
            for ev in self._events
            if not wanted or any(r.get("ResourceName") in wanted for r in ev.get("Resources", []))
        ]
        return {"Events": hits}

    # ------------------------------------------------------------ proactive (evaluate_proposed)

    def start_resource_evaluation(self, **kwargs: Any) -> dict[str, Any]:
        return {"ResourceEvaluationId": self._proactive.get("evaluation_id", "fixture-eval-1")}

    def get_resource_evaluation_summary(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "ResourceEvaluationId": kwargs["ResourceEvaluationId"],
            "EvaluationMode": "PROACTIVE",
            "EvaluationStatus": {"Status": self._proactive.get("status", "SUCCEEDED")},
            "Compliance": self._proactive.get("compliance", "COMPLIANT"),
        }

    def get_compliance_details_by_resource(self, **kwargs: Any) -> dict[str, Any]:
        rule = self._proactive.get("config_rule", "sec434-proactive-s3-public-access")
        return {
            "EvaluationResults": [
                {
                    "EvaluationResultIdentifier": {
                        "EvaluationResultQualifier": {
                            "ConfigRuleName": rule,
                            "EvaluationMode": "PROACTIVE",
                        },
                        "ResourceEvaluationId": kwargs.get("ResourceEvaluationId"),
                    },
                    "ComplianceType": self._proactive.get("compliance", "COMPLIANT"),
                }
            ]
        }
