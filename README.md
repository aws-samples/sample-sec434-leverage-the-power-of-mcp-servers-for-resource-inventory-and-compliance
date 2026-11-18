# Leverage the power of MCP servers for resource inventory and compliance

A configuration posture agent that uses the **AWS MCP Server** and **AWS Config** to inventory resources,
evaluate compliance, explain configuration drift, and remediate — with a human approval step that
is a *tool*, not a prompt instruction. It runs in two modes: **reactive** (detective — evaluate what
is deployed) and **proactive** (pre-deployment — evaluate a *proposed* configuration before it exists).

Built live at re:Invent 2026, **SEC434** (code talk). Everything here runs with public tools:
Python 3.11+, [`uv`](https://docs.astral.sh/uv/), Amazon Bedrock, the managed
[AWS MCP Server](https://docs.aws.amazon.com/agent-toolkit/latest/userguide/), and the
[Strands Agents SDK](https://strandsagents.com/).

```
                     ┌──────────────── agent (Strands, Bedrock Claude) ─────────────────┐
  you ──question──▶  │ hooks: tool allow-list · write gate · replay cache                │
                     │ MCPClient ─stdio─▶ uvx mcp-proxy-for-aws-cli ─SigV4─▶ AWS MCP Server │──▶ AWS Config
                     │ MCPClient ─stdio─▶ posture-mcp (this repo, reactive 4 + proactive) │──▶ Config rules / remediation ─▶ SSM
                     └───────────────────────────────────────────────────────────────────┘
                                   ▲ approval: ApprovalGate hook asks the human, signs the answer; server verifies
```

## Quick start

**Prerequisites** (nothing here needs anything beyond a standard AWS account):

- Python 3.11+ and [`uv`](https://docs.astral.sh/uv/); the [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html).
- An **operator profile** with admin-level access to a sandbox account you can create resources
  in (the demo seeds deliberately non-compliant resources). Below it is called `config-mcp-demo`;
  any name works. Make it refresh on its own (`aws configure sso` / `aws sso login`, or a
  `credential_process`), not static keys.
- **Amazon Bedrock model access** for the default model
  (`global.anthropic.claude-sonnet-4-5-20250929-v1:0`; override with `--model-id` or
  `POSTURE_MODEL_ID`) in the Regions you use.
- The [AWS MCP Server](https://docs.aws.amazon.com/agent-toolkit/latest/userguide/) enabled for
  the account (the agent reaches it through `uvx mcp-proxy-for-aws-cli`, installed on first run).

```bash
git clone https://github.com/aws-samples/sample-sec434-leverage-the-power-of-mcp-servers-for-resource-inventory-and-compliance sec434-agent && cd sec434-agent
uv sync --locked --extra dev                   # installs exactly what uv.lock pins
uv run pytest                                  # 88 tests, no AWS needed

# 1. deploy the demo environment (OPERATOR credentials, not the agent role).
#    Creates Config recorders + rules in two Regions, an aggregator, and the least-privilege
#    agent role. Idempotent. The account id is read from your credentials; nothing is hardcoded.
AWS_PROFILE=config-mcp-demo infra/deploy.sh --home us-east-1 --second eu-west-1 --proactive

# 2. add the agent profile deploy.sh printed (it assumes role/sec434-posture-agent from your
#    operator profile) to ~/.aws/config, then seed the drift in each Region:
AWS_PROFILE=config-mcp-demo AWS_REGION=us-east-1 infra/seed-drift.sh
AWS_PROFILE=config-mcp-demo AWS_REGION=eu-west-1 infra/seed-drift.sh
AWS_PROFILE=config-mcp-demo infra/preflight.sh  # read-only: creds, drift history, proactive rule

# 3. run as the agent role (least privilege; see infra/org-aggregator.yaml)
export AWS_PROFILE=sec434-agent
uv run agent "Which security groups allow SSH from the internet across all our Regions?"
uv run agent --region eu-west-1 "What changed on the web-tier security group in the last 7 days, and is it compliant?"
uv run agent --allow-write "Remediate the SSH-open web-tier security group in eu-west-1"   # asks you before acting
uv run agent --replay replay/live-inventory.jsonl "Which S3 buckets are public?"           # deterministic rerun

# proactive (pre-deployment): evaluate a PROPOSED configuration before it exists
# (the proposed config must be IN the prompt, otherwise the agent asks you for it)
uv run agent --mode proactive 'Would this S3 bucket be allowed? Evaluate this proposed config: {"BucketName":"acme-launch-assets","PublicAccessBlockConfiguration":{"BlockPublicAcls":false,"BlockPublicPolicy":false,"IgnorePublicAcls":false,"RestrictPublicBuckets":false}}'
```

Config needs 5-15 minutes after the seed to discover new resources and record a second history
point. `infra/preflight.sh` tells you when it's ready. **Cost:** AWS Config recording, a Config
aggregator, CloudTrail lookups and Bedrock calls; a sandbox account is assumed.

## The posture tools (`posture_mcp/server.py`)

Four reactive tools, plus one proactive tool registered only under `--mode proactive`:

| Tool | Side effects | What it proves |
|---|---|---|
| `evaluate_policy(rule_ids?)` | read (Config rule compliance + resource tags) | Policy is the AWS Config rules you own and version — AWS-managed rules where AWS ships the check, Custom Policy (Guard) rules where you own the logic. The agent reads Config's verdict; it never re-derives it. A resource tagged `PostureException=<rule id>` comes back `EXCEPTED`: reported, never remediated |
| `diff_config(type, id, hours)` | read (GetResourceConfigHistory + CloudTrail LookupEvents) | Config already stores the timeline; drift is a diff, not a data lake. Config says what and when; CloudTrail says who (`changed_by`); the tool joins them |
| `propose_remediation(finding)` | none | Plans are content-addressed; you approve *this* plan, not "remediation". The plan's `change` says in one sentence what will change on the resource; `EXCEPTED` findings are refused |
| `request_approval(plan_id)` | **the only write** | The human decision is attached by the agent *harness* (an HMAC token the model cannot forge) or via MCP elicitation on hosts that support it; with neither, the server fails closed. Executes only if the operator started with `--allow-write`, and only through a Config rule → SSM document |
| `evaluate_proposed(type, config)` *(proactive)* | read (StartResourceEvaluation, PROACTIVE) | A proposed configuration is judged by the same Guard rules *before* it is deployed — the resource is never created. Only registered under `--mode proactive` |

## Design decisions (the talk)

1. **Standard surface, thin policy layer — the policy is Config rules you own.** AWS access is the
   generic AWS MCP Server. *Your* semantics live in a small MCP server you own and unit-test, but
   the compliance **verdict** is AWS Config's: each policy rule in `policies/baseline.yaml` names a
   backing Config rule, and `evaluate_policy` reads that rule's compliance. Two kinds of rule, both
   owned and versioned in this repo — **AWS-managed rules** where AWS already ships the check (S3
   public access, restricted-ssh, restricted-rdp), and **Custom Policy (CloudFormation Guard)
   rules** where you own the logic (`ORG-001`/`ORG-002`, and the proactive rule). The model reads a
   verdict it cannot argue with; the Guard source (`infra/guard/`) is the policy you wrote.
   **Exceptions are a tag, not a prompt.** A resource that breaks a rule on purpose (a bastion
   whose SSH must be reachable) carries `PostureException=<rule id>`; `evaluate_policy` reports
   it as `EXCEPTED` instead of `NON_COMPLIANT`, and `propose_remediation` refuses to touch it.
   The pack says which rules may be excepted at all (`exception_allowed`; a public bucket has no
   legitimate exception), and IAM says who may set the tag. The agent cannot: it is denied
   `ec2:Create*` through the MCP path, so it can never grant itself one.
2. **Tools enforce, prompts suggest.** The system prompt says "never skip approval"; the
   `WriteGate` hook cancels write-shaped calls before they leave the process; the `ApprovalGate`
   hook asks the human and signs the answer; the posture server verifies the signature and
   refuses to execute without an approved plan; and IAM denies the agent role direct
   `s3:Put*`/`ec2:Revoke*` **only when the call arrives via the MCP server**
   (`aws:ViaAWSMCPService`). Five layers; the last one is the one that counts. The approval
   panel shows the plan's **`change`** sentence from the pack ("Remove the inbound rules on sg-…
   that allow SSH (22) and RDP (3389) from 0.0.0.0/0…"), so the human approves a described
   change, not an SSM document name.
3. **Determinism is a feature.** `--record` writes every tool result; `--replay` serves them back.
   On stage it's insurance against model nondeterminism; in CI it's a fixture generator.
4. **Multi-account is a query, not a product.** `SelectAggregateResourceConfig` against a Config
   aggregator answers "across your org" with SQL the agent shows you. As of the Sep 2026 Config
   launch the org *structure* itself — accounts, the organization, and SCPs
   (`AWS::Organizations::Account` / `::Organization` / `::Policy` / `::ResourcePolicy`) — is
   recorded too, so "which accounts are unowned?" or "which SCPs are orphaned?" are the same kind
   of query (see `ORG-001`/`ORG-002` in the policy pack), with no Organizations API calls.
5. **Reactive and proactive are the same policy, two moments.** Reactive mode (default) is
   detective: evaluate what is *deployed*. Proactive mode (`--mode proactive`) evaluates a
   *proposed* configuration **before** it exists, via AWS Config's proactive evaluation
   (`StartResourceEvaluation`) — the only rule type that supports it is Custom Policy (Guard),
   which is why the org and proactive rules are Guard rules. Same guardrail; one catches drift
   after the fact, the other refuses the change at the door. The proactive tool is registered only
   in proactive mode, so reactive runs never even advertise it.

## Layout

```
agent/            Strands agent: main.py (CLI, --mode), mcp_clients.py, hooks.py,
                  prompts/system.md (reactive), prompts/system-proactive.md
posture_mcp/      MCP server: server.py (the tools only), policy.py, config_compliance.py
                  (reactive verdict), proactive.py (pre-deployment verdict), drift.py,
                  who.py (CloudTrail: who changed it), remediation.py, exceptions.py (the
                  PostureException tag), coerce.py (normalizes model arguments), fixtures.py
                  (offline fake Config/CloudTrail client for tests/rehearsal), policies/baseline.yaml
infra/            CloudFormation: workload-baseline.yaml (per Region; managed + Guard rules),
                  org-aggregator.yaml (once), guard/*.guard (Custom Policy source), seed-drift.sh
replay/           recorded tool results for --replay
runbook/          FOLLOW-ALONG.md (run the demo yourself, step by step)
tests/            pytest; includes a real MCP stdio round-trip against posture-mcp
```

Git tags `step-0` … `step-4` mark the state at the end of each live-build segment:
`git checkout step-2` is how you catch up (or how we recover on stage). They live on the linear
`steps` branch, so `git diff step-1 step-2` is exactly "what we typed in Build 2"; `step-4` is the
same tree as `main`. The tags are generated, not hand-maintained: after any change on `main`, run
`uv run python tools/cut_steps.py` (CI runs the `--check` variant), which derives each step from
HEAD, lints and tests it, and re-points the tags.

| Tag | What exists | Tests |
|---|---|---|
| `step-0` | infra, policy pack + engine, prompts, test scaffold | 8 |
| `step-1` | + Strands agent with the AWS MCP Server client and `ToolAllowList` (record/replay plumbing included) | 13 |
| `step-2` | + posture server: `evaluate_policy` (Config-backed, with tag exceptions), `diff_config` (what, when, who) | 39 |
| `step-3` | + `propose_remediation`, `request_approval`, `WriteGate`, `ApprovalGate`, HMAC tokens | 79 |
| `step-4` | + proactive mode: `evaluate_proposed`, `--mode` split (== `main`) | 86 |

### `step-N-start`: start-here tags for the live-build

Each build segment also has a `step-N-start` tag: the **same tree as `step-N`** with only the
lesson-carrying symbol bodies hollowed into `raise NotImplementedError("TODO live-build: …")`
holes. On stage you `git checkout step-N-start` and type *only* those bodies — all boilerplate,
tests, imports, signatures and docstrings are already there. So `git diff step-N-start step-N` is
exactly the lines you type in Build N, and nothing else:

| Diff | Files | ~Lines you type |
|---|---|---|
| `step-1-start` → `step-1` | `mcp_clients.py`, `hooks.py` | ~22 (`aws_mcp_client`, `ToolAllowList`) |
| `step-2-start` → `step-2` | `server.py` | ~42 (`evaluate_policy`, `diff_config`; the CloudTrail join is a pre-written helper) |
| `step-3-start` → `step-3` | `server.py`, `hooks.py` | ~60 (`propose_remediation`, `request_approval`, `WriteGate`, `ApprovalGate`) |
| `step-4-start` → `step-4` | `proactive.py` | ~31 (`evaluate_proposed_config`; the polling lives in a pre-written helper) |

The `-start` trees are generated by the same `tools/cut_steps.py` and are parse+import verified
(a tree with holes cannot pass pytest; the `-done` tags stay fully tested). `git grep -n
"TODO live-build" -- '*.py'` lists every hole in the checked-out segment — it doubles as your type-list.

## Fallback: replay

If the managed AWS MCP Server (or the network) is unavailable, `--replay replay/<file>.jsonl`
serves recorded tool results instead of calling AWS. The model call still goes to Bedrock.

## Security notes

**Not for production as-is.** This is a conference demo: it is built to be read, typed live and run
against a throwaway account. Review it and adapt it before using any part of it where real
resources live.

What keeps the agent harmless, in order of how much to trust it:

1. **IAM on the agent role** (`infra/org-aggregator.yaml`) is the real boundary. Read-only on
   Config and CloudTrail; every mutating call made through the AWS MCP Server is explicitly
   denied (`aws:ViaAWSMCPService`); the only write is `config:StartRemediationExecution`, and
   the SSM document it starts runs under Config's own remediation role, on two named documents.
2. **IAM on the remediation role** (`infra/workload-baseline.yaml`, one per Region) grants exactly
   the calls the two AWS-owned SSM documents make and nothing else: `ec2:RevokeSecurityGroupIngress`
   on security groups **in that Region and account** that carry an `Owner` tag and do **not** carry
   a `PostureException` tag (so IAM, not just the server, refuses to touch the bastion), and
   `s3:PutBucketPublicAccessBlock` on buckets matching `GovernedBucketNamePattern` in the
   owning account. `Resource: "*"` remains only on `ec2:DescribeSecurityGroups`, which has no
   resource-level permissions.
3. **The posture server** (`posture_mcp/`) decides policy with AWS Config's verdict, never the
   model's. Remediation needs a plan the human saw and an HMAC-signed approval the model can't
   forge (`posture_mcp/approval.py`). No terminal to approve on means denied, not approved.
   `POSTURE_APPROVAL_MODE=auto-approve` (tests, replay) refuses to run when writes are enabled.
4. **Harness hooks** (`agent/hooks.py`) are defence in depth, not a boundary: the tool
   allow-list and the write classifier are heuristics the model can't bypass but a bug could.

**The model never decides.** Compliance verdicts come from AWS Config rules you version; the model
only chooses which tool to call and narrates the result. Its output never reaches an AWS write
API: the one write is a Config remediation that a human approved by plan id. That is why no
output filter (for example Amazon Bedrock Guardrails) sits between the model and AWS; add one if
you let model text reach anything with side effects.

**Scope and limitations.** Two rules have a remediation (SSH-open security groups, public S3
buckets); the rest are report-only. The approval is a terminal prompt for one operator, not a
ticketing workflow. There is no rate limiting on remediation requests beyond the human. The
remediation role's S3 scope is a name pattern (`acme-*` by default): S3 tag conditions need ABAC
enabled per bucket, which the demo does not do. Multi-account (`--org`) aggregation is read-only;
remediation runs in the account that deploys `workload-baseline.yaml`.

Things to know before you run it outside a sandbox:

- `infra/seed-drift.sh` **creates deliberately insecure resources** (SSH open to the world, a
  public-ACL bucket) so the agent has something to find. Use a throwaway account.
- The agent runs as whatever `--profile` / `AWS_PROFILE` resolves to, and the posture server is
  pinned to the same identity (an inherited `AWS_DEFAULT_PROFILE` is dropped). Check with
  `infra/preflight.sh`.
- Recordings under `replay/` were scrubbed with `tools/scrub_recording.py` (account id,
  principals, key ids, IPs, user agents). Run it on anything you record before committing.
- The approval ledger is written to `~/.config-posture-agent/audit.jsonl` (`POSTURE_STATE_DIR`
  to move it). It contains plan ids and decisions, not credentials.
- The Config delivery bucket and its access-log bucket (`<delivery-bucket>-logs`) are versioned
  and `Retain`ed: deleting the `sec434-workload` stack leaves them behind on purpose. Empty and
  delete them yourself when you tear the sandbox down.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file. This is demo code: the IAM policies are intentionally tight for one scenario, the
write classifier in `agent/hooks.py` is a heuristic (IAM is the real boundary), and nothing here
is an AWS product.
