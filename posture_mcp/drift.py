"""Configuration drift: diff two Config configuration items, or two points in a resource's history.

`diff_items` is pure and unit-tested. `fetch_history` is the only place that talks to AWS Config
(GetResourceConfigHistory), and it is read-only.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from deepdiff import DeepDiff

from posture_mcp.policy import normalize_item

DEFAULT_IGNORE = (
    "configurationItemCaptureTime",
    "configurationStateId",
    "configurationItemMD5Hash",
    "relatedEvents",
    "version",
    "configurationItemDeliveryTime",
    "recordingFrequency",
)


def _strip(item: dict[str, Any], ignore: tuple[str, ...]) -> dict[str, Any]:
    it = normalize_item(item)
    return {k: v for k, v in it.items() if k not in ignore}


def diff_items(
    before: dict[str, Any],
    after: dict[str, Any],
    ignore: tuple[str, ...] = DEFAULT_IGNORE,
) -> dict[str, Any]:
    """Return a compact, human-readable drift summary between two configuration items."""
    a, b = _strip(before, ignore), _strip(after, ignore)
    dd = DeepDiff(a, b, ignore_order=True, verbose_level=2)
    changes: list[dict[str, Any]] = []
    for kind, entries in dd.items():
        if isinstance(entries, dict):
            for path, val in entries.items():
                entry: dict[str, Any] = {"kind": kind, "path": _pretty(path)}
                if isinstance(val, dict) and {"old_value", "new_value"} <= set(val):
                    entry["old"] = val["old_value"]
                    entry["new"] = val["new_value"]
                else:
                    entry["value"] = val
                changes.append(entry)
        else:  # sets of paths (e.g. set_item_added)
            changes.extend({"kind": kind, "path": _pretty(p)} for p in entries)
    return {
        "resource_type": b.get("resourceType") or a.get("resourceType"),
        "resource_id": b.get("resourceId") or a.get("resourceId"),
        "before_captured": before.get("configurationItemCaptureTime"),
        "after_captured": after.get("configurationItemCaptureTime"),
        "changed": bool(changes),
        "change_count": len(changes),
        "changes": changes,
        "related_events": after.get("relatedEvents") or [],
    }


def _pretty(path: str) -> str:
    # DeepDiff paths look like root['configuration']['ipPermissions'][0]['fromPort']
    return (
        path.replace("root", "", 1)
        .replace("']['", ".")
        .replace("['", "")
        .replace("']", "")
        .replace("][", ".")
        .replace("[", ".")
        .replace("]", "")
        .lstrip(".")
    )


def fetch_history(
    client: Any,
    resource_type: str,
    resource_id: str,
    hours: int = 168,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Read-only: configuration items for a resource, oldest first, within the trailing window.

    Queries with chronologicalOrder="Reverse" (newest first) and reverses in Python to return
    oldest first. Reverse is deliberate: live AWS Config drops a resource's lone/boundary CI when
    GetResourceConfigHistory is called with chronologicalOrder="Forward" AND both laterTime and
    earlierTime set (reproduced against a real SG — Forward+bounds returned 0 items while Reverse
    returned the CI), so Forward made diff_config silently find nothing. Reverse returns it.
    """
    later_than = datetime.now(UTC) - timedelta(hours=hours)
    resp = client.get_resource_config_history(
        resourceType=resource_type,
        resourceId=resource_id,
        laterTime=datetime.now(UTC),
        earlierTime=later_than,
        chronologicalOrder="Reverse",
        limit=limit,
    )
    # Reverse order is newest-first; return oldest-first so history[0] is the oldest item.
    return list(reversed(resp.get("configurationItems", [])))
