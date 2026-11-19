"""Policy pack loading, the Finding model, and Config-item normalization.

Under the Config-backed design the compliance VERDICT comes from AWS Config, not from this
process (see posture_mcp/config_compliance.py). What remains here is shared plumbing:

  - `Finding`        the shape every posture tool and the audit ledger speak
  - `load_pack` / `summarize_pack` / `rule_by_id`   the policy pack (the registry of which Config
                     rules back which org rules, plus the metadata carried onto findings)
  - `normalize_item` decode Config's JSON-string sub-documents so `diff_config` can diff uniformly

There is deliberately no in-code evaluator anymore: policy logic lives in the AWS Config rules we
own (managed rules + Custom Policy / CloudFormation Guard rules), not in a Python function here.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_PACK = Path(__file__).parent / "policies" / "baseline.yaml"


# --------------------------------------------------------------------------- data model


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    resource_type: str
    resource_id: str
    resource_name: str | None
    account_id: str | None
    region: str | None
    status: str  # COMPLIANT | NON_COMPLIANT | EXCEPTED | NOT_APPLICABLE
    failed_checks: list[str] = field(default_factory=list)
    rationale: str | None = None
    remediation_available: bool = False
    # EXCEPTED only: the tag that excuses this resource from this rule, e.g.
    # "PostureException=EC2-SG-001" (see posture_mcp/exceptions.py). Never remediated.
    exception: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- loading


def load_pack(path: str | os.PathLike | None = None) -> dict[str, Any]:
    """Load a policy pack. Resolution order: explicit path, $POSTURE_POLICY_PACK, baseline."""
    p = Path(path or os.environ.get("POSTURE_POLICY_PACK") or DEFAULT_PACK)
    with p.open() as fh:
        pack = yaml.safe_load(fh)
    if pack.get("version") != 1:
        raise ValueError(f"unsupported policy pack version: {pack.get('version')!r}")
    ids = [r["id"] for r in pack["rules"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule ids in policy pack")
    return pack


def summarize_pack(pack: dict[str, Any]) -> str:
    """One-line-per-rule summary rendered into the agent system prompt (names only, no logic)."""
    lines = [f"Policy pack: {pack['name']} — {pack.get('description', '')}".rstrip()]
    for r in pack["rules"]:
        kind = r.get("rule_type", "managed")
        lines.append(
            f"- {r['id']} [{r['severity']}] {r['title']} "
            f"({r['resource_type']}; Config rule {r.get('config_rule', '?')} [{kind}])"
        )
    return "\n".join(lines)


def rule_by_id(pack: dict[str, Any], rule_id: str) -> dict[str, Any] | None:
    return next((r for r in pack["rules"] if r["id"] == rule_id), None)


# --------------------------------------------------------------------------- normalization


def normalize_item(item: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a configuration item with JSON-string sub-documents decoded.

    Config's `configuration` is a JSON string in GetResourceConfigHistory responses and a dict
    in SelectResourceConfig; `supplementaryConfiguration` is a dict of JSON strings. Tags may be
    a dict or a list of {key,value}. We make all of them plain dicts. Used by diff_config.
    """
    out = dict(item)
    for key in ("configuration", "supplementaryConfiguration"):
        val = out.get(key)
        if isinstance(val, str):
            out[key] = _loads_or_raw(val)
    supp = out.get("supplementaryConfiguration")
    if isinstance(supp, dict):
        out["supplementaryConfiguration"] = {k: _loads_or_raw(v) for k, v in supp.items()}
    tags = out.get("tags")
    if isinstance(tags, list):
        out["tags"] = {
            t.get("key") or t.get("Key"): t.get("value") or t.get("Value")
            for t in tags
            if isinstance(t, dict)
        }
    return out


def _loads_or_raw(v: Any) -> Any:
    if not isinstance(v, str):
        return v
    try:
        return json.loads(v)
    except (json.JSONDecodeError, TypeError):
        return v
