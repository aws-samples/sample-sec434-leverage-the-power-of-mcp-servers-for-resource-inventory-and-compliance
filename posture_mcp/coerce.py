"""Normalize the arguments a model passes to the posture tools.

Models are inconsistent: the same argument arrives as a list, a single string, a JSON string of
either, or Config's raw `{"Results": ["<json>", ...]}` wrapper. These helpers turn all of those
into one shape, so the tool bodies in server.py stay about the lesson, not about parsing.
"""

from __future__ import annotations

import json
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError


def as_rule_ids(value: Any) -> list[str]:
    """Parse a rule_ids argument: a list of ids, one id string, or a JSON array string."""
    if isinstance(value, str):
        s = value.strip()
        if s.startswith("["):
            try:
                value = json.loads(s)
            except json.JSONDecodeError:
                return [s]
        else:
            return [s]
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def as_items(value: Any) -> list[dict[str, Any]]:
    """Accept a dict, a list of dicts, or a JSON string of either (models love to stringify).

    Malformed input becomes a ToolError with guidance: a raw traceback in the agent's terminal
    helps nobody on stage, and the message tells the model how to fix its next call.
    """
    try:
        return _as_items_strict(value)
    except json.JSONDecodeError as e:
        raise ToolError(
            f"configuration_items is not valid JSON ({e.msg} at char {e.pos}). This usually means "
            "the configuration was truncated or double-encoded. Pass the Results array from "
            "SelectResourceConfig / SelectAggregateResourceConfig as-is, one item per element, "
            "or query fewer fields (resourceId, awsRegion, configuration)."
        ) from None
    except (TypeError, ValueError) as e:
        raise ToolError(f"configuration_items: {e}") from None


def _as_items_strict(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, str):
        value = json.loads(value)
    if isinstance(value, dict):
        # SelectResourceConfig returns {"Results": ["<json>", ...]} — unwrap that too.
        if "Results" in value and isinstance(value["Results"], list):
            return [json.loads(r) if isinstance(r, str) else r for r in value["Results"]]
        return [value]
    if isinstance(value, list):
        return [json.loads(v) if isinstance(v, str) else v for v in value]
    raise ValueError("expected a configuration item, a list of items, or a JSON string")
