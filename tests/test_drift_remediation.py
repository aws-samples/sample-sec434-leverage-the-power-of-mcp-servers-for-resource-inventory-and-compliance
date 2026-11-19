import pytest

from posture_mcp import drift, remediation
from posture_mcp.policy import Finding

# ------------------------------------------------------------------ drift


def test_diff_detects_the_ssh_range_change_and_ignores_noise(locked_sg, open_ssh_sg):
    out = drift.diff_items(locked_sg, open_ssh_sg)
    assert out["changed"] is True
    assert out["resource_id"] == "sg-0123456789abcdef0"
    paths = [c["path"] for c in out["changes"]]
    assert any("ipRanges" in p for p in paths)
    assert not any("configurationItemCaptureTime" in p for p in paths)
    assert not any("configurationStateId" in p for p in paths)
    ssh = next(c for c in out["changes"] if "ipRanges" in c["path"])
    assert ssh.get("old") == "10.0.0.0/8" and ssh.get("new") == "0.0.0.0/0"


def test_diff_identical_items_reports_no_change(compliant_bucket):
    out = drift.diff_items(compliant_bucket, dict(compliant_bucket))
    assert out["changed"] is False and out["change_count"] == 0


def test_fetch_history_calls_config_read_only():
    class FakeConfig:
        def __init__(self):
            self.calls = []

        def get_resource_config_history(self, **kw):
            self.calls.append(kw)
            # Reverse order => API returns newest first; fetch_history reverses to oldest first.
            return {"configurationItems": [{"a": 2}, {"a": 1}]}

    c = FakeConfig()
    items = drift.fetch_history(c, "AWS::S3::Bucket", "b", hours=24)
    assert items == [{"a": 1}, {"a": 2}]
    assert c.calls[0]["chronologicalOrder"] == "Reverse"
    assert c.calls[0]["resourceId"] == "b"


# ------------------------------------------------------------------ remediation


def _public_finding(pack, public_bucket):
    """A NON_COMPLIANT S3-001 finding as config_compliance would emit it from Config."""
    return Finding(
        rule_id="S3-001",
        title="S3 buckets must block all public access",
        severity="HIGH",
        resource_type="AWS::S3::Bucket",
        resource_id="acme-marketing-assets",
        resource_name="acme-marketing-assets",
        account_id="111122223333",
        region="us-east-1",
        status="NON_COMPLIANT",
        failed_checks=["blockPublicAcls is false"],
        remediation_available=True,
    ).to_dict()


def test_build_plan_renders_parameters_and_is_content_addressed(pack, public_bucket):
    f = _public_finding(pack, public_bucket)
    p1 = remediation.build_plan(f, pack)
    p2 = remediation.build_plan(f, pack)
    assert p1.plan_id == p2.plan_id
    assert p1.document == "AWSConfigRemediation-ConfigureS3BucketPublicAccessBlock"
    assert p1.parameters["BucketName"] == "acme-marketing-assets"
    assert p1.status == "PROPOSED"
    f2 = dict(f, resource_id="other-bucket")
    assert remediation.build_plan(f2, pack).plan_id != p1.plan_id


def test_build_plan_says_what_will_change(pack, public_bucket):
    """The approval panel must describe the change, not just name an SSM document."""
    p = remediation.build_plan(_public_finding(pack, public_bucket), pack)
    assert "acme-marketing-assets" in p.change
    assert "Block Public Access" in p.change
    assert "change" in p.to_dict()
    # every remediation in the pack carries one
    for rule in pack["rules"]:
        if "remediation" in rule:
            assert rule["remediation"].get("change"), rule["id"]


def test_approval_panel_shows_the_change(monkeypatch):
    from agent import main

    shown = []
    monkeypatch.setattr(main.console, "print", lambda panel: shown.append(str(panel.renderable)))
    monkeypatch.setattr(main.Confirm, "ask", staticmethod(lambda *a, **k: True))
    plan = {"summary": "s", "rule_id": "EC2-SG-001", "change": "Remove the SSH rule on sg-1."}
    assert main.ask_at_terminal("abc", plan) == (True, "")
    assert "Change" in shown[0] and "Remove the SSH rule on sg-1." in shown[0]


def test_approval_without_a_terminal_is_denied_not_a_crash(monkeypatch):
    """stdin closed / piped input exhausted / Ctrl-C: the human was not there, so the answer is
    no. Found live on 2026-10-29: an EOFError used to take the whole agent down mid-approval."""
    from agent import main

    monkeypatch.setattr(main.console, "print", lambda *a, **k: None)

    def _eof(*a, **k):
        raise EOFError

    monkeypatch.setattr(main.Confirm, "ask", staticmethod(_eof))
    approved, note = main.ask_at_terminal("abc", {"summary": "s", "rule_id": "EC2-SG-001"})
    assert approved is False and "denied by default" in note


def test_build_plan_region_is_where_it_runs(pack, public_bucket, monkeypatch):
    # Config rules are Regional: a finding from eu-west-1 must be remediated in eu-west-1 even
    # when the server's default Region is us-east-1 (2026-10-29 dry run: Config rejected it).
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    f = _public_finding(pack, public_bucket)
    assert remediation.build_plan(dict(f, region="eu-west-1"), pack).region == "eu-west-1"
    # The model sometimes omits region; fall back to the server's so the panel still says where.
    assert remediation.build_plan(dict(f, region=None), pack).region == "us-east-1"
    monkeypatch.delenv("AWS_REGION")
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    assert remediation.build_plan(dict(f, region=None), pack).region is None


def test_approval_panel_hides_unknown_account(monkeypatch):
    from agent import main

    shown = []
    monkeypatch.setattr(main.console, "print", lambda panel: shown.append(str(panel.renderable)))
    monkeypatch.setattr(main.Confirm, "ask", staticmethod(lambda *a, **k: True))
    plan = {"summary": "s", "rule_id": "EC2-SG-001", "region": "us-east-1", "account_id": None}
    assert main.ask_at_terminal("abc", plan) == (True, "")
    assert "Region      : us-east-1" in shown[0]
    assert "Account" not in shown[0]


def test_build_plan_refuses_compliant_and_unremediable(pack):
    ok = Finding(
        rule_id="S3-001",
        title="S3 buckets must block all public access",
        severity="HIGH",
        resource_type="AWS::S3::Bucket",
        resource_id="acme-payments-ledger",
        resource_name="acme-payments-ledger",
        account_id="111122223333",
        region="us-east-1",
        status="COMPLIANT",
        remediation_available=True,
    )
    with pytest.raises(remediation.RemediationError):
        remediation.build_plan(ok.to_dict(), pack)
    no_rem = Finding(
        rule_id="S3-002",
        title="S3 buckets must have server-side encryption enabled",
        severity="MEDIUM",
        resource_type="AWS::S3::Bucket",
        resource_id="acme-marketing-assets",
        resource_name="acme-marketing-assets",
        account_id="111122223333",
        region="us-east-1",
        status="NON_COMPLIANT",
        remediation_available=False,
    )
    with pytest.raises(remediation.RemediationError, match="no remediation"):
        remediation.build_plan(no_rem.to_dict(), pack)


class FakeConfigWrite:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def start_remediation_execution(self, **kw):
        self.calls.append(kw)
        if self.fail:
            raise RuntimeError("AccessDeniedException: not authorized to StartRemediationExecution")
        return {"FailedItems": [], "ResponseMetadata": {"RequestId": "req-123"}}


def test_execute_refuses_unapproved(pack, public_bucket, tmp_path):
    ledger = remediation.Ledger(tmp_path / "audit.jsonl")
    plan = ledger.propose(remediation.build_plan(_public_finding(pack, public_bucket), pack))
    with pytest.raises(remediation.RemediationError, match="not APPROVED"):
        remediation.execute(plan, ledger, FakeConfigWrite())


def test_execute_refuses_when_writes_disabled(pack, public_bucket, tmp_path, monkeypatch):
    monkeypatch.delenv("POSTURE_ALLOW_WRITE", raising=False)
    ledger = remediation.Ledger(tmp_path / "audit.jsonl")
    plan = ledger.propose(remediation.build_plan(_public_finding(pack, public_bucket), pack))
    ledger.decide(plan.plan_id, approved=True, actor="test")
    fake = FakeConfigWrite()
    with pytest.raises(remediation.RemediationError, match="writes are disabled"):
        remediation.execute(plan, ledger, fake)
    assert fake.calls == []  # the API was never touched


def test_execute_runs_once_approved_and_enabled(pack, public_bucket, tmp_path, monkeypatch):
    monkeypatch.setenv("POSTURE_ALLOW_WRITE", "1")
    ledger = remediation.Ledger(tmp_path / "audit.jsonl")
    plan = ledger.propose(remediation.build_plan(_public_finding(pack, public_bucket), pack))
    ledger.decide(plan.plan_id, approved=True, actor="test")
    fake = FakeConfigWrite()
    out = remediation.execute(plan, ledger, fake)
    assert out["status"] == "EXECUTED"
    assert fake.calls[0]["ConfigRuleName"] == "sec434-s3-bucket-level-public-access-prohibited"
    assert fake.calls[0]["ResourceKeys"][0]["resourceId"] == "acme-marketing-assets"
    events = [line for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert len(events) == 3  # PROPOSED, APPROVED, EXECUTED


def test_iam_denial_surfaces_as_failed(pack, public_bucket, tmp_path, monkeypatch):
    monkeypatch.setenv("POSTURE_ALLOW_WRITE", "1")
    ledger = remediation.Ledger(tmp_path / "audit.jsonl")
    plan = ledger.propose(remediation.build_plan(_public_finding(pack, public_bucket), pack))
    ledger.decide(plan.plan_id, approved=True, actor="test")
    with pytest.raises(remediation.RemediationError, match="AccessDenied"):
        remediation.execute(plan, ledger, FakeConfigWrite(fail=True))
    assert ledger.get(plan.plan_id).status == "FAILED"


def test_denied_plan_is_final(pack, public_bucket, tmp_path):
    ledger = remediation.Ledger(tmp_path / "audit.jsonl")
    plan = ledger.propose(remediation.build_plan(_public_finding(pack, public_bucket), pack))
    ledger.decide(plan.plan_id, approved=False, actor="test")
    with pytest.raises(remediation.RemediationError, match="already DENIED"):
        ledger.decide(plan.plan_id, approved=True, actor="test")
