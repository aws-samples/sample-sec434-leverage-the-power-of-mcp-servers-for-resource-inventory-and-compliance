"""Who changed it: CloudTrail write events joined to the window between two Config items.

Build 2's `diff_config` adds one line -- `who.changed_by(...)` -- so the answer carries what, when
AND who. These tests pin the join (window, read-only filter, principal ARN) and the offline fixture.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from posture_mcp import server, who
from posture_mcp.fixtures import FixtureConfigClient

ALICE = "arn:aws:sts::111122223333:assumed-role/Admin/alice@acme-corp"


def _event(name: str, when: str, who_arn: str = ALICE, read_only: str = "false", rid="sg-1"):
    return {
        "EventId": f"evt-{name}-{when}",
        "EventName": name,
        "EventTime": datetime.fromisoformat(when.replace("Z", "+00:00")),
        "ReadOnly": read_only,
        "Username": who_arn.rsplit("/", 1)[-1],
        "Resources": [{"ResourceType": "AWS::EC2::SecurityGroup", "ResourceName": rid}],
        "CloudTrailEvent": json.dumps(
            {"userIdentity": {"arn": who_arn}, "sourceIPAddress": "203.0.113.7"}
        ),
    }


class _Trail:
    def __init__(self, events):
        self.events, self.calls = events, []

    def lookup_events(self, **kwargs):
        self.calls.append(kwargs)
        return {"Events": self.events}


def test_changed_by_joins_the_window_and_keeps_only_writes(locked_sg, open_ssh_sg):
    trail = _Trail(
        [
            _event("AuthorizeSecurityGroupIngress", "2026-10-01T11:59:30Z"),
            _event("DescribeSecurityGroups", "2026-10-01T11:59:00Z", read_only="true"),
        ]
    )
    out = who.changed_by(trail, "sg-1", locked_sg, open_ssh_sg)

    assert out == [
        {
            "when": "2026-10-01T11:59:30+00:00",
            "who": ALICE,
            "event": "AuthorizeSecurityGroupIngress",
            "source_ip": "203.0.113.7",
        }
    ]
    (call,) = trail.calls
    assert call["LookupAttributes"] == [{"AttributeKey": "ResourceName", "AttributeValue": "sg-1"}]
    # Window = [before captured, after captured] with 2 minutes of slack on each side.
    assert call["StartTime"] == datetime(2026, 9, 24, 11, 58, tzinfo=UTC)
    assert call["EndTime"] == datetime(2026, 10, 1, 12, 2, tzinfo=UTC)


def test_changed_by_without_capture_times_does_not_call_cloudtrail():
    trail = _Trail([_event("AuthorizeSecurityGroupIngress", "2026-10-01T11:59:30Z")])
    assert who.changed_by(trail, "sg-1", {}, {"configurationItemCaptureTime": "x"}) == []
    assert trail.calls == []


def test_changed_by_falls_back_to_username_when_identity_is_missing(locked_sg, open_ssh_sg):
    ev = _event("RevokeSecurityGroupIngress", "2026-10-01T11:00:00Z")
    ev["CloudTrailEvent"] = "not json"
    out = who.changed_by(_Trail([ev]), "sg-1", locked_sg, open_ssh_sg)
    assert out[0]["who"] == "alice@acme-corp" and out[0]["source_ip"] is None


def test_fixture_lookup_events_filters_by_resource_name(tmp_path):
    path = tmp_path / "compliance.json"
    path.write_text(
        json.dumps(
            {
                "_events": [
                    {"EventName": "A", "Resources": [{"ResourceName": "sg-1"}]},
                    {"EventName": "B", "Resources": [{"ResourceName": "sg-2"}]},
                ]
            }
        )
    )
    fx = FixtureConfigClient(str(path))
    resp = fx.lookup_events(
        LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": "sg-2"}]
    )
    assert [e["EventName"] for e in resp["Events"]] == ["B"]


def test_diff_config_reports_what_when_and_who(monkeypatch, locked_sg, open_ssh_sg):
    """The Build 2 hole, end to end and offline: history from Config, principal from CloudTrail."""

    class _Config:
        def get_resource_config_history(self, **kwargs):
            return {"configurationItems": [open_ssh_sg, locked_sg]}  # Reverse: newest first

    rid = open_ssh_sg["resourceId"]
    trail = _Trail([_event("AuthorizeSecurityGroupIngress", "2026-10-01T11:59:30Z", rid=rid)])
    monkeypatch.setattr(server, "_config_client", lambda region=None: _Config())
    monkeypatch.setattr(server, "_cloudtrail_client", lambda region=None: trail)

    out = server.diff_config("AWS::EC2::SecurityGroup", rid, hours=168)

    assert out["changed"] and any("ipRanges" in c["path"] for c in out["changes"])
    assert out["before_captured"] == "2026-09-24T12:00:00.000Z"  # when
    assert out["after_captured"] == "2026-10-01T12:00:00.000Z"
    assert out["changed_by"][0]["who"] == ALICE  # who
    assert out["changed_by"][0]["event"] == "AuthorizeSecurityGroupIngress"


def test_diff_config_reads_the_resources_region(monkeypatch, locked_sg, open_ssh_sg):
    """2026-10-29 dry run: a eu-west-1 SG asked of us-east-1 Config raised
    ResourceNotDiscoveredException as a traceback. Both clients must open in the given Region."""
    opened: list[tuple[str, str | None]] = []

    class _Config:
        def get_resource_config_history(self, **kwargs):
            return {"configurationItems": [open_ssh_sg, locked_sg]}

    def _config(region=None):
        opened.append(("config", region))
        return _Config()

    def _trail(region=None):
        opened.append(("cloudtrail", region))
        return _Trail([])

    monkeypatch.setattr(server, "_config_client", _config)
    monkeypatch.setattr(server, "_cloudtrail_client", _trail)
    out = server.diff_config("AWS::EC2::SecurityGroup", "sg-1", region="eu-west-1")
    assert out["changed"] and out["changed_by"] == []
    assert opened == [("config", "eu-west-1"), ("cloudtrail", "eu-west-1")]


def test_diff_config_unknown_resource_is_a_clean_tool_error(monkeypatch):
    from botocore.exceptions import ClientError
    from mcp.server.mcpserver.exceptions import ToolError

    class _Config:
        def get_resource_config_history(self, **kwargs):
            raise ClientError(
                {
                    "Error": {
                        "Code": "ResourceNotDiscoveredException",
                        "Message": "Resource sg-1 of resourceType:AWS::EC2::SecurityGroup is "
                        "unknown or has not been discovered",
                    }
                },
                "GetResourceConfigHistory",
            )

    monkeypatch.setattr(server, "_config_client", lambda region=None: _Config())
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    with pytest.raises(ToolError) as e:
        server.diff_config("AWS::EC2::SecurityGroup", "sg-1")
    assert "us-east-1" in str(e.value) and "region=" in str(e.value)
