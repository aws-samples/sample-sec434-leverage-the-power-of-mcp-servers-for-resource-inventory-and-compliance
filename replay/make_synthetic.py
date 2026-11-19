"""Build replay/synthetic.jsonl from the test fixtures, so `--replay` is demonstrable offline.

    uv run python -m replay.make_synthetic

To use a real run instead, record one against your own account with `--record`.
Record format matches agent/hooks.py ReplayCache.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent.hooks import _key  # noqa: E402

from tests.conftest import _bucket  # noqa: E402

OUT = Path(__file__).parent / "synthetic.jsonl"

ACCOUNT = "111122223333"
PUBLIC = _bucket("acme-marketing-assets-3333", public_block=False, encrypted=False, owner=False)
GOOD = _bucket("acme-payments-ledger-3333", public_block=True)
PUBLIC["awsRegion"] = "us-west-2"


def rec(name: str, inp: dict, text: str) -> dict:
    tu = {"name": name, "input": inp}
    return {
        "ts": time.time(),
        "key": _key(tu),
        "name": name,
        "input": inp,
        "result": {"toolUseId": "replay", "status": "success", "content": [{"text": text}]},
    }


def main() -> None:
    sql = (
        "SELECT accountId, awsRegion, resourceId, configurationItemCaptureTime, "
        "supplementaryConfiguration.PublicAccessBlockConfiguration WHERE resourceType = 'AWS::S3::Bucket'"
    )
    code = (
        "import boto3, json\n"
        "c = boto3.client('config')\n"
        f"r = c.select_aggregate_resource_config(ConfigurationAggregatorName='sec434-org-aggregator', Expression={sql!r})\n"
        "print(json.dumps(r['Results']))"
    )
    aggregate = [json.dumps(PUBLIC), json.dumps(GOOD)]
    records = [
        rec("aws_aws___run_script", {"code": code}, json.dumps(aggregate)),
        rec(
            "posture_evaluate_policy",
            {"rule_ids": ["S3-001"], "only_non_compliant": True},
            json.dumps(
                {
                    "policy_pack": "sec434-baseline",
                    "evaluated_rules": 1,
                    "finding_count": 1,
                    "findings": [
                        {
                            "rule_id": "S3-001",
                            "title": "S3 buckets must block all public access",
                            "severity": "HIGH",
                            "resource_type": "AWS::S3::Bucket",
                            "resource_id": PUBLIC["resourceId"],
                            "resource_name": PUBLIC["resourceId"],
                            "account_id": None,
                            "region": None,
                            "status": "NON_COMPLIANT",
                            "failed_checks": [
                                "S3 Block Public Access is not fully enabled on this bucket"
                            ],
                            "rationale": "Public buckets are the most common data-exposure root cause.",
                            "remediation_available": True,
                        }
                    ],
                }
            ),
        ),
        rec(
            "posture_diff_config",
            {"resource_type": "AWS::S3::Bucket", "resource_id": PUBLIC["resourceId"], "hours": 168},
            json.dumps(
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": PUBLIC["resourceId"],
                    "before_captured": "2026-09-28T09:14:02.000Z",
                    "after_captured": "2026-10-01T12:00:00.000Z",
                    "changed": True,
                    "change_count": 4,
                    "changes": [
                        {
                            "kind": "values_changed",
                            "path": "supplementaryConfiguration.PublicAccessBlockConfiguration.blockPublicAcls",
                            "old": True,
                            "new": False,
                        },
                        {
                            "kind": "values_changed",
                            "path": "supplementaryConfiguration.PublicAccessBlockConfiguration.blockPublicPolicy",
                            "old": True,
                            "new": False,
                        },
                        {
                            "kind": "values_changed",
                            "path": "supplementaryConfiguration.PublicAccessBlockConfiguration.ignorePublicAcls",
                            "old": True,
                            "new": False,
                        },
                        {
                            "kind": "values_changed",
                            "path": "supplementaryConfiguration.PublicAccessBlockConfiguration.restrictPublicBuckets",
                            "old": True,
                            "new": False,
                        },
                    ],
                    "related_events": ["7c2a1f3e-9b1d-4e55-8c1a-2f6b9d0e4a11"],
                    "history_points": 2,
                }
            ),
        ),
    ]
    OUT.write_text("".join(json.dumps(r) + "\n" for r in records))
    print(f"wrote {len(records)} records to {OUT}")


if __name__ == "__main__":
    main()
