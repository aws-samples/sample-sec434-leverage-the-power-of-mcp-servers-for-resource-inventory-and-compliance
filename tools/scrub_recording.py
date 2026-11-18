#!/usr/bin/env python3
"""Scrub account-specific identifiers from a replay recording, in place.

    uv run python tools/scrub_recording.py --account <id> --login <you> replay/live-*.jsonl

Replaces the account id, any principal / session name containing the operator's login, and
public source IPs with documentation-safe stand-ins, then recomputes the replay cache key so it
still matches the (scrubbed) input. Run this on every new recording before committing it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

FAKE_ACCOUNT = "123456789012"
FAKE_PRINCIPAL = "alice@acme-corp"
FAKE_IP = "203.0.113.10"
# Redaction stand-ins, not credentials: real ASIA.../AROA... ids are REPLACED with these.
# Deliberately NOT key-shaped (no ASIA/AROA prefix), so secret scanners don't flag them.
FAKE_ACCESS_KEY = "REDACTED-ACCESS-KEY-ID"
FAKE_ROLE_ID = "REDACTED-IAM-UNIQUE-ID"
FAKE_USER_AGENT = "aws-cli/2.x (redacted)"
# Any IPv4 that is not RFC1918 / loopback / 0.0.0.0 — those are legitimately part of the demo
# (security-group CIDRs) and must stay.
_PUBLIC_IP = re.compile(
    r"\b(?!10\.|127\.|0\.0\.0\.0|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)(?:\d{1,3}\.){3}\d{1,3}\b"
)
# Temporary access key ids (ASIA...), long-term ones (AKIA...), IAM unique ids (AROA.../AIDA...):
# not secrets, but they identify the account's principals. The user agent names the operator's
# tooling. Neither is part of what the demo replays.
_ACCESS_KEY = re.compile(r"\b(?:ASIA|AKIA)[0-9A-Z]{16}\b")
_IAM_UNIQUE_ID = re.compile(r"\b(?:AROA|AIDA)[0-9A-Z]{16,}\b")
_USER_AGENT = re.compile(r'(\\*"userAgent\\*":\\*")[^"\\]*')


def _key(name: str, inp: dict) -> str:
    body = json.dumps({"name": name, "input": inp}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()[:24]


def scrub_text(text: str, account: str, logins: list[str]) -> str:
    text = text.replace(account, FAKE_ACCOUNT)
    for login in logins:
        # session names like "<login>-<suffix>", plain "<login>"
        text = re.sub(rf"{re.escape(login)}[A-Za-z0-9._-]*", FAKE_PRINCIPAL, text)
    text = _PUBLIC_IP.sub(FAKE_IP, text)
    text = _ACCESS_KEY.sub(FAKE_ACCESS_KEY, text)
    text = _IAM_UNIQUE_ID.sub(FAKE_ROLE_ID, text)
    text = _USER_AGENT.sub(rf"\g<1>{FAKE_USER_AGENT}", text)
    return text


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("files", nargs="+", type=Path)
    p.add_argument("--account", required=True, help="12-digit account id to redact")
    p.add_argument("--login", action="append", required=True, help="operator login(s) to redact")
    a = p.parse_args(argv)
    for f in a.files:
        out = []
        for line in f.read_text().splitlines():
            if not line.strip():
                continue
            rec = json.loads(scrub_text(line, a.account, a.login))
            rec["key"] = _key(rec["name"], rec.get("input", {}))
            out.append(json.dumps(rec))
        f.write_text("\n".join(out) + "\n")
        leftovers = [s for s in (a.account, *a.login) if s in f.read_text()]
        print(
            f"{f}: {len(out)} records scrubbed" + (f"  LEFTOVERS: {leftovers}" if leftovers else "")
        )
        if leftovers:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
