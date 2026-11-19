from posture_mcp import drift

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


class FakeConfigWrite:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def start_remediation_execution(self, **kw):
        self.calls.append(kw)
        if self.fail:
            raise RuntimeError("AccessDeniedException: not authorized to StartRemediationExecution")
        return {"FailedItems": [], "ResponseMetadata": {"RequestId": "req-123"}}
