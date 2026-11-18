# SEC434 — Follow along

**You do not need an AWS account to follow the build.** Everything below runs offline.

## Set up (2 minutes)

You need `git`, Python 3.11+, and [uv](https://docs.astral.sh/uv/getting-started/installation/).

```
git clone https://github.com/aws-samples/sample-sec434-leverage-the-power-of-mcp-servers-for-resource-inventory-and-compliance sec434-agent
```
```
cd sec434-agent
```
```
uv sync --locked --extra dev
```
```
uv run pytest -q
```
All tests pass with no AWS credentials.

## Jump to any part of the session

| Part | What we build | Start (with blanks to fill) | Finished |
|---|---|---|---|
| 1. Inventory | Connect to the AWS MCP Server; restrict which tools the model may call | `git checkout step-1-start` | `git checkout step-1` |
| 2. Policy and drift | AWS Config decides compliance; a tag on the resource records an accepted exception; explain what changed, when, and who did it | `git checkout step-2-start` | `git checkout step-2` |
| 3. Remediation | Fix a finding only after a human approves a plan that says what will change | `git checkout step-3-start` | `git checkout step-3` |
| 4. Proactive | Check a *proposed* resource before it is created | `git checkout step-4-start` | `git checkout step-4` |

`step-4` is the same code as `main`.

The blanks to fill in the part you checked out:
```
git grep -n "TODO live-build" -- '*.py'
```
Exactly what was typed on stage for a part (example: part 2):
```
git diff step-2-start step-2
```

## Run it against your own AWS test account (after the session)

Never in production. Needs operator (admin) credentials for the deploy and Amazon Bedrock model
access. Instructions: `README.md` → Quick start.
