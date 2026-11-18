"""Fixtures shaped like real AWS Config configuration items (SelectResourceConfig / history)."""

from __future__ import annotations

import json

import pytest

from posture_mcp import policy


@pytest.fixture(scope="session")
def pack():
    return policy.load_pack()


def _bucket(name: str, public_block: bool, encrypted: bool = True, owner: bool = True) -> dict:
    pab = {
        "blockPublicAcls": public_block,
        "blockPublicPolicy": public_block,
        "ignorePublicAcls": public_block,
        "restrictPublicBuckets": public_block,
    }
    supp = {
        # Config stores supplementaryConfiguration values as JSON strings
        "PublicAccessBlockConfiguration": json.dumps(pab),
    }
    if encrypted:
        supp["ServerSideEncryptionConfiguration"] = json.dumps(
            {"rules": [{"applyServerSideEncryptionByDefault": {"sseAlgorithm": "AES256"}}]}
        )
    return {
        "version": "1.3",
        "accountId": "111122223333",
        "configurationItemCaptureTime": "2026-10-01T12:00:00.000Z",
        "configurationItemStatus": "OK",
        "configurationStateId": "1759320000000",
        "awsRegion": "us-east-1",
        "resourceType": "AWS::S3::Bucket",
        "resourceId": name,
        "resourceName": name,
        "tags": {"Owner": "payments-team"} if owner else {},
        "configuration": json.dumps({"name": name, "creationDate": "2026-09-01T00:00:00.000Z"}),
        "supplementaryConfiguration": supp,
    }


@pytest.fixture
def compliant_bucket():
    return _bucket("acme-payments-ledger", public_block=True)


@pytest.fixture
def public_bucket():
    return _bucket("acme-marketing-assets", public_block=False, encrypted=False, owner=False)


@pytest.fixture
def open_ssh_sg():
    return {
        "accountId": "111122223333",
        "awsRegion": "us-west-2",
        "resourceType": "AWS::EC2::SecurityGroup",
        "resourceId": "sg-0123456789abcdef0",
        "resourceName": "web-tier",
        "configurationItemCaptureTime": "2026-10-01T12:00:00.000Z",
        "tags": [{"key": "Owner", "value": "web-team"}],
        "configuration": {
            "groupId": "sg-0123456789abcdef0",
            "ipPermissions": [
                {
                    "fromPort": 443,
                    "toPort": 443,
                    "ipProtocol": "tcp",
                    "ipRanges": ["0.0.0.0/0"],
                },
                {
                    "fromPort": 22,
                    "toPort": 22,
                    "ipProtocol": "tcp",
                    "ipRanges": ["0.0.0.0/0"],
                },
            ],
        },
    }


@pytest.fixture
def locked_sg(open_ssh_sg):
    sg = json.loads(json.dumps(open_ssh_sg))
    sg["configuration"]["ipPermissions"][1]["ipRanges"] = ["10.0.0.0/8"]
    sg["configurationItemCaptureTime"] = "2026-09-24T12:00:00.000Z"
    sg["configurationStateId"] = "1758715200000"
    return sg
