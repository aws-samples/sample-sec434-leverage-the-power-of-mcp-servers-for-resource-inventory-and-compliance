"""Who changed it: CloudTrail write events on a resource between two Config configuration items.

AWS Config says WHAT changed and WHEN (configuration items). CloudTrail says WHO (the principal on
the write call). `changed_by` joins them: the write events on `resource_id` between the capture
times of the two items `diff_config` compared, newest first. Read-only (cloudtrail:LookupEvents).

Config's `configurationItem.relatedEvents` used to carry the CloudTrail event ids; live items now
come back with it empty (checked against a real SG, 2026-10-29), so we look up by ResourceName.
CloudTrail indexes an event 5-15 minutes after the call, so a very fresh change can show up as
`[]` for a while.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

# CloudTrail stamps the event when the API is called; Config captures the resulting item a little
# later. The slack keeps a change that Config captured only seconds after the call in the window.
_SLACK = timedelta(minutes=2)


def _as_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def changed_by(
    client: Any, resource_id: str, before: dict[str, Any], after: dict[str, Any], limit: int = 10
) -> list[dict[str, Any]]:
    """Write events on `resource_id` between the capture times of `before` and `after`.

    Returns [{"when", "who", "event", "source_ip"}], newest first. `who` is the caller's ARN
    from the event's userIdentity (falls back to CloudTrail's Username). Read-only events are
    dropped: `describe-*` calls say nothing about who changed the resource.
    """
    start = _as_datetime(before.get("configurationItemCaptureTime"))
    end = _as_datetime(after.get("configurationItemCaptureTime"))
    if start is None or end is None:
        return []
    resp = client.lookup_events(
        LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": resource_id}],
        StartTime=start - _SLACK,
        EndTime=end + _SLACK,
        MaxResults=min(max(limit, 1), 50),
    )
    out: list[dict[str, Any]] = []
    for ev in resp.get("Events", []):
        if str(ev.get("ReadOnly", "false")).lower() == "true":
            continue
        detail = _loads(ev.get("CloudTrailEvent"))
        identity = detail.get("userIdentity") or {}
        when = ev.get("EventTime")
        out.append(
            {
                "when": when.isoformat() if isinstance(when, datetime) else when,
                "who": identity.get("arn") or ev.get("Username") or "unknown",
                "event": ev.get("EventName"),
                "source_ip": detail.get("sourceIPAddress"),
            }
        )
    return out[:limit]


def _loads(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        return {}
