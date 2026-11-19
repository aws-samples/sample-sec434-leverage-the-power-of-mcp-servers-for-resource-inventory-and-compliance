from posture_mcp import approval


def test_round_trip_approve_and_deny():
    s = approval.new_secret()
    t = approval.make_token(s, "p1", True, actor="alice", note="go")
    d = approval.verify_token(s, t, "p1")
    assert d and d.approved and d.actor == "alice" and d.note == "go"
    t2 = approval.make_token(s, "p1", False, actor="alice", note="no")
    d2 = approval.verify_token(s, t2, "p1")
    assert d2 and not d2.approved


def test_wrong_secret_wrong_plan_tampered_and_stale_are_rejected(monkeypatch):
    s = approval.new_secret()
    t = approval.make_token(s, "p1", True, actor="alice")
    assert approval.verify_token("other", t, "p1") is None
    assert approval.verify_token(s, t, "p2") is None
    parts = t.split("|")
    parts[1] = "deny"
    assert approval.verify_token(s, "|".join(parts), "p1") is None
    assert approval.verify_token(None, t, "p1") is None
    assert approval.verify_token(s, "garbage", "p1") is None
    monkeypatch.setattr(approval.time, "time", lambda: 4e9)  # far future -> stale
    assert approval.verify_token(s, t, "p1") is None


def test_pipe_in_note_does_not_break_parsing():
    s = approval.new_secret()
    t = approval.make_token(s, "p1", False, actor="a|b", note="x|y")
    d = approval.verify_token(s, t, "p1")
    assert d and d.actor == "a/b" and d.note == "x/y"
