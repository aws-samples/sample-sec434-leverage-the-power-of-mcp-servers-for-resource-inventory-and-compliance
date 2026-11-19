"""Per-step subtraction rules for tools/cut_steps.py. Each step = HEAD minus later segments.

Segment contract:
  step-0  env only: infra, policy pack + engine, prompts, tests scaffold
  step-1  + inventory agent (aws MCP client, ToolAllowList, minimal main). The record/replay
            plumbing (ReplayCache, --record/--replay, the recordings) is part of the environment
            from here on, so every `--replay` fallback in the runbooks works at every step.
  step-2  + posture server with evaluate_policy (Config verdict + tag exceptions) / diff_config (what, when, who)
  step-3  + propose_remediation / request_approval, WriteGate, ApprovalGate, approval tokens
  step-4  + proactive mode: evaluate_proposed, --mode split   (== HEAD)
"""

from __future__ import annotations

from tools.cut_steps import Edit, Step

# --------------------------------------------------------------------------- reusable fragments

TOOLS_DIR = ["tools"]

# Proactive mode is the step-4 segment. Steps 0..3 are reactive-only, so the proactive
# wiring is stripped from main.py / mcp_clients.py / server.py there, and proactive.py +
# system-proactive.md + test_proactive.py are dropped as files.
MAIN_NO_PROACTIVE = [
    Edit(
        "    --mode           reactive (detective, default) | proactive (pre-deployment evaluation)\n",
        "",
    ),
    Edit(
        '    model_id: str = DEFAULT_MODEL\n    mode: str = "reactive"\n',
        "    model_id: str = DEFAULT_MODEL\n",
    ),
    Edit(
        "def build_system_prompt(region: str, aggregator: str, pack_path: str | None, mode: str) -> str:\n"
        "    pack = policy.load_pack(pack_path)\n"
        '    name = "system-proactive.md" if mode == "proactive" else "system.md"\n'
        '    tmpl = (ROOT / "agent" / "prompts" / name).read_text()\n',
        "def build_system_prompt(region: str, aggregator: str, pack_path: str | None) -> str:\n"
        "    pack = policy.load_pack(pack_path)\n"
        '    tmpl = (ROOT / "agent" / "prompts" / "system.md").read_text()\n',
    ),
    Edit(
        "        approval_secret=secret,\n        mode=cfg.mode,\n",
        "        approval_secret=secret,\n",
    ),
    Edit(
        "build_system_prompt(cfg.region, cfg.aggregator, cfg.policy_pack, cfg.mode)",
        "build_system_prompt(cfg.region, cfg.aggregator, cfg.policy_pack)",
    ),
    Edit(
        '    mode_label = "[bold magenta]PROACTIVE[/]" if cfg.mode == "proactive" else "[cyan]reactive[/]"\n',
        "",
    ),
    Edit(
        'f"{mode_label} | {write_mode} | {surface} | region={cfg.region} | "\n'
        '            f"aggregator={cfg.aggregator}{rep}\\n"',
        'f"{write_mode} | {surface} | region={cfg.region} | aggregator={cfg.aggregator}{rep}\\n"',
    ),
    Edit(
        "    p.add_argument(\n"
        '        "--mode",\n'
        '        choices=["reactive", "proactive"],\n'
        '        default=os.environ.get("POSTURE_MODE", "reactive"),\n'
        '        help="reactive (detective: evaluate deployed resources) or proactive "\n'
        '        "(pre-deployment: evaluate a proposed configuration before it exists)",\n'
        "    )\n",
        "",
    ),
    Edit("        model_id=a.model_id,\n        mode=a.mode,\n", "        model_id=a.model_id,\n"),
    # Reactive-only steps have no RunConfig.mode: the replay prefixes are a constant there, and the
    # comment stops talking about proactive runs.
    Edit(
        "    # Replay substitutes only the remote/nondeterministic tool surface. Reactive runs: the AWS MCP\n"
        "    # tools (aws_*). Proactive runs: additionally posture_evaluate_proposed, which is Config-backed\n"
        "    # (StartResourceEvaluation) and async — the one posture tool that is NOT local/deterministic, so\n"
        "    # a recording must serve it for the stage fallback to run with no live Config.\n"
        "    replay_prefixes = (\n"
        '        ("aws_", "posture_evaluate_proposed") if cfg.mode == "proactive" else ("aws_",)\n'
        "    )\n",
        "    # Replay substitutes only the remote/nondeterministic tool surface: the AWS MCP tools.\n"
        '    replay_prefixes = ("aws_",)\n',
    ),
]

MCP_CLIENTS_NO_PROACTIVE = [
    Edit(
        '    approval_secret: str | None = None,\n    mode: str = "reactive",\n',
        "    approval_secret: str | None = None,\n",
    ),
    Edit(
        " `mode` (reactive|proactive) selects which posture tools the\n"
        "    server registers — proactive adds evaluate_proposed.",
        "",
    ),
    Edit(
        'env = {**os.environ, "AWS_REGION": region, "POSTURE_MODE": mode}',
        'env = {**os.environ, "AWS_REGION": region}',
    ),
]

SERVER_NO_PROACTIVE = [
    Edit(" plus one proactive tool", ""),
    Edit(
        "    evaluate_proposed    -> proactive verdict    (read-only: StartResourceEvaluation, PROACTIVE)\n"
        "                                                  registered only when POSTURE_MODE=proactive\n",
        "",
    ),
    Edit(
        "      POSTURE_MODE          reactive (default) | proactive  (proactive registers evaluate_proposed)\n",
        "",
    ),
    Edit(
        "      POSTURE_PROACTIVE_FIXTURE   path to a JSON {compliance, status} file; when set,\n"
        "                            evaluate_proposed reads it instead of live Config (tests / rehearsal)\n",
        "",
    ),
    Edit(
        "from posture_mcp import (\n"
        "    approval,\n"
        "    config_compliance,\n"
        "    drift,\n"
        "    exceptions,\n"
        "    policy,\n"
        "    proactive,\n"
        "    remediation,\n"
        "    who,\n"
        ")\n",
        "from posture_mcp import approval, config_compliance, drift, exceptions, policy, remediation, who\n",
    ),
    Edit(
        "\n\n# Proactive mode (agent --mode proactive -> POSTURE_MODE=proactive) adds one tool; the wiring\n"
        "# lives in posture_mcp/proactive.py so reactive builds add nothing. No-op unless enabled.\n"
        "proactive.register(mcp, _config_client)\n",
        "",
    ),
    # _config_client: reactive steps only have the compliance fixture.
    Edit(" / POSTURE_PROACTIVE_FIXTURE is set (tests,", " is set (tests,"),
    Edit('    proactive_fx = os.environ.get("POSTURE_PROACTIVE_FIXTURE")\n', ""),
    Edit(
        "    if compliance_fx or proactive_fx:\n"
        "        return FixtureConfigClient(compliance_fx, proactive_fx)\n",
        "    if compliance_fx:\n        return FixtureConfigClient(compliance_fx)\n",
    ),
]

# fixtures.py: the reactive steps' fake Config client has no proactive half (no Build 4 leak).
FIXTURES_NO_PROACTIVE = [
    Edit(
        "    POSTURE_PROACTIVE_FIXTURE   JSON {compliance, status, ...}               -> evaluate_proposed\n",
        "",
    ),
    Edit(
        "    def __init__(self, compliance_path: str | None, proactive_path: str | None = None):\n",
        "    def __init__(self, compliance_path: str | None):\n",
    ),
    Edit(
        "        self._proactive: dict[str, Any] = {}\n"
        "        if proactive_path:\n"
        "            with open(proactive_path) as fh:\n"
        "                self._proactive = json.load(fh)\n",
        "",
    ),
    Edit(
        "\n"
        "    # ------------------------------------------------------------ proactive (evaluate_proposed)\n"
        "\n"
        "    def start_resource_evaluation(self, **kwargs: Any) -> dict[str, Any]:\n"
        '        return {"ResourceEvaluationId": self._proactive.get("evaluation_id", "fixture-eval-1")}\n'
        "\n"
        "    def get_resource_evaluation_summary(self, **kwargs: Any) -> dict[str, Any]:\n"
        "        return {\n"
        '            "ResourceEvaluationId": kwargs["ResourceEvaluationId"],\n'
        '            "EvaluationMode": "PROACTIVE",\n'
        '            "EvaluationStatus": {"Status": self._proactive.get("status", "SUCCEEDED")},\n'
        '            "Compliance": self._proactive.get("compliance", "COMPLIANT"),\n'
        "        }\n"
        "\n"
        "    def get_compliance_details_by_resource(self, **kwargs: Any) -> dict[str, Any]:\n"
        '        rule = self._proactive.get("config_rule", "sec434-proactive-s3-public-access")\n'
        "        return {\n"
        '            "EvaluationResults": [\n'
        "                {\n"
        '                    "EvaluationResultIdentifier": {\n'
        '                        "EvaluationResultQualifier": {\n'
        '                            "ConfigRuleName": rule,\n'
        '                            "EvaluationMode": "PROACTIVE",\n'
        "                        },\n"
        '                        "ResourceEvaluationId": kwargs.get("ResourceEvaluationId"),\n'
        "                    },\n"
        '                    "ComplianceType": self._proactive.get("compliance", "COMPLIANT"),\n'
        "                }\n"
        "            ]\n"
        "        }\n",
        "\n",
    ),
]

# main.py: remove the write path + approval (steps 0..2)
MAIN_NO_WRITE = [
    Edit('    uv run agent --allow-write "Fix the public bucket acme-marketing-assets"\n', ""),
    Edit(
        "    --allow-write    enables the write path (agent WriteGate + posture server execution)\n",
        "",
    ),
    Edit("    allow_write: bool = False\n", ""),
    Edit(
        "    allow = ToolAllowList()\n"
        "    gate = WriteGate(allow_write=cfg.allow_write)\n"
        '    approvals = ApprovalGate(secret, ask=ask_at_terminal, actor=cfg.profile or "operator")\n'
        "    hooks: list = [allow, gate, approvals]\n",
        "    allow = ToolAllowList()\n    hooks: list = [allow]\n",
    ),
    Edit(
        '{"allow": allow, "gate": gate, "approvals": approvals, "replay": replay}',
        '{"allow": allow, "replay": replay}',
    ),
    Edit(
        '    write_mode = "[bold red]WRITE ENABLED[/]" if cfg.allow_write else "[green]read-only[/]"\n',
        '    write_mode = "[green]read-only[/]"\n',
    ),
    Edit(
        '    if state["gate"].blocked:\n'
        "        bits.append(f\"write-gate blocked: {[b['tool'] for b in state['gate'].blocked]}\")\n"
        '    if state["approvals"].decisions:\n'
        "        bits.append(\n"
        '            "approvals: "\n'
        '            + ", ".join(\n'
        "                f\"{d['plan_id']}={'APPROVED' if d['approved'] else 'DENIED'}\"\n"
        '                for d in state["approvals"].decisions\n'
        "            )\n"
        "        )\n",
        "",
    ),
    Edit(
        '    p.add_argument("--allow-write", action="store_true", help="enable the remediation write path")\n',
        "",
    ),
    Edit("        allow_write=a.allow_write,\n", ""),
    # posture client without the approval secret / elicitation channel
    Edit("    secret = approval.new_secret()\n", ""),
    Edit(
        "    gov = posture_mcp_client(\n"
        "        allow_write=cfg.allow_write,\n"
        "        policy_pack=cfg.policy_pack,\n"
        "        region=cfg.region,\n"
        "        profile=cfg.profile,\n"
        "        on_elicit=approve_at_terminal,\n"
        "        approval_secret=secret,\n"
        "    )\n",
        "    gov = posture_mcp_client(\n"
        "        policy_pack=cfg.policy_pack, region=cfg.region, profile=cfg.profile\n"
        "    )\n",
    ),
]

# main.py: no posture server at all (steps 0..1)
MAIN_NO_GOV = [
    Edit(
        "    gov = posture_mcp_client(\n"
        "        policy_pack=cfg.policy_pack, region=cfg.region, profile=cfg.profile\n"
        "    )\n",
        "",
    ),
    Edit("tools=[aws, gov],", "tools=[aws],"),
    Edit("        [aws, gov],\n", "        [aws],\n"),
]

MCP_CLIENTS_NO_APPROVAL = [
    Edit("    on_elicit: ElicitHandler,\n    approval_secret: str | None = None,\n", ""),
    Edit("    allow_write: bool,\n", ""),
    Edit(
        "    if allow_write:\n"
        '        env["POSTURE_ALLOW_WRITE"] = "1"\n'
        "    else:\n"
        '        env.pop("POSTURE_ALLOW_WRITE", None)\n',
        "",
    ),
    Edit('    if approval_secret:\n        env["POSTURE_APPROVAL_SECRET"] = approval_secret\n', ""),
    Edit(
        "\n    async def _elicitation_callback(context, params_: types.ElicitRequestParams):\n"
        "        return await on_elicit(params_)\n",
        "",
    ),
    Edit("        elicitation_callback=_elicitation_callback,\n", ""),
    Edit(
        "\n    `approval_secret` is shared with the server so it can verify approval tokens attached by the\n"
        "    agent's ApprovalGate hook (see agent/hooks.py). Elicitation is also wired for hosts that\n"
        "    support server-initiated requests.\n",
        "",
    ),
]

HOOKS_NO_WRITE_DOC = [
    Edit(
        "\nWriteGate       Inspects what the model is about to ask the *AWS* server to do. In read-only mode\n"
        "                anything that is not a Describe/Get/List/Select/BatchGet call is cancelled with a\n"
        "                message the model can read and explain. Defense in depth: the posture server\n"
        "                has its own gate, and IAM on the role is the real boundary underneath both.\n",
        "",
    ),
    Edit(
        "Three concerns, three small classes.",
        "Two concerns for now: the allow-list, and the\n"
        "replay cache (stage plumbing). The write gate and the approval gate arrive in Build 3.",
    ),
    Edit(
        "\n# What the model hands the AWS MCP Server: `aws___run_script` takes Python using boto3, which\n"
        "# is inspected as text.\n",
        "",
    ),
]

HOOK_SYMBOLS_WRITE = [
    "WriteGate",
    "classify",
    "ApprovalGate",
    "_result_json",
    "_READ_ONLY_BOTO",
    "_ANY_BOTO_CALL",
    "_HELPERS",
    "_API_METHOD",
]

TEST_HOOKS_NO_WRITE = [
    "test_classify_run_script",
    "test_write_gate_blocks_write_in_read_only_mode",
    "test_write_gate_allows_reads_in_read_only_mode",
    "test_write_gate_ignores_posture_tools",
]
TEST_HOOKS_NO_WRITE_EDITS = [
    Edit(
        "        hooks=[ToolAllowList(), WriteGate(allow_write=True)],\n",
        "        hooks=[ToolAllowList()],\n",
    ),
]

GOV_WRITE_FILES = ["posture_mcp/remediation.py", "posture_mcp/approval.py"]
GOV_READ_FILES = [
    "posture_mcp/server.py",
    "posture_mcp/coerce.py",
    "posture_mcp/exceptions.py",
    "posture_mcp/fixtures.py",
    "posture_mcp/drift.py",
    "posture_mcp/who.py",
    "posture_mcp/config_compliance.py",
]
GOV_PROACTIVE_FILES = ["posture_mcp/proactive.py", "agent/prompts/system-proactive.md"]
TESTS_WRITE = ["tests/test_approval.py", "tests/test_e2e_offline.py"]
TESTS_READ = [
    "tests/test_drift_remediation.py",
    "tests/test_server_mcp.py",
    "tests/test_config_compliance.py",
    "tests/test_exceptions.py",
    "tests/test_who.py",
]
TESTS_PROACTIVE = ["tests/test_proactive.py"]
AGENT_FILES = ["agent/main.py", "agent/mcp_clients.py", "agent/hooks.py", "tests/test_hooks.py"]

SERVER_NO_WRITE_SYMBOLS = [
    "propose_remediation",
    "_Approval",
    "request_approval",
    "_decide",
    "_LEDGER",
]
SERVER_NO_WRITE_EDITS = [
    Edit("Four reactive tools.", "Two tools, for now."),
    Edit(
        "    propose_remediation  -> plan                (pure, no AWS; says what will change)\n"
        "    request_approval     -> human decision, then (optionally) the ONE write\n",
        "",
    ),
    Edit(
        "      POSTURE_ALLOW_WRITE   1 to allow request_approval to execute approved plans\n"
        "      POSTURE_APPROVAL_MODE elicit (default) | auto-approve | auto-deny  (tests / replay)\n",
        "",
    ),
    Edit("standard boto3 resolution for the read-only + write client", "standard boto3 resolution"),
    Edit(
        '        "Org posture tools for AWS Config data. Call evaluate_policy to read the org policy "\n'
        '        "pack\'s compliance from AWS Config (optionally scoped to rule_ids); call diff_config to "\n'
        '        "explain drift; call propose_remediation on a NON_COMPLIANT finding; call request_approval "\n'
        '        "with the returned plan_id. Approval is a human decision — never assume it, never retry a "\n'
        '        "DENIED plan. An EXCEPTED finding is an accepted exception (tagged on the resource): "\n'
        '        "report it, never remediate it."\n',
        '        "Org posture tools for AWS Config data. Call evaluate_policy to read the org policy "\n'
        '        "pack\'s compliance from AWS Config (optionally scoped to rule_ids); call diff_config to "\n'
        '        "explain drift. An EXCEPTED finding is an accepted exception (tagged on the resource): "\n'
        '        "report it, never remediate it."\n',
    ),
]
TEST_SERVER_NO_WRITE = [
    "test_four_tools_over_stdio",
    "test_tagged_exception_is_reported_not_remediated",
    "test_approval_without_write_permission_does_not_execute",
    "test_auto_approve_cannot_be_combined_with_writes",
    "test_default_mode_fails_closed_when_client_cannot_elicit",
]
TEST_DRIFT_NO_WRITE = [
    "_public_finding",
    "test_build_plan_renders_parameters_and_is_content_addressed",
    "test_build_plan_refuses_compliant_and_unremediable",
    "test_build_plan_region_is_where_it_runs",
    "test_approval_panel_hides_unknown_account",
    "test_build_plan_says_what_will_change",
    "test_approval_panel_shows_the_change",
    "test_approval_without_a_terminal_is_denied_not_a_crash",
    "test_execute_refuses_unapproved",
    "test_execute_refuses_when_writes_disabled",
    "test_execute_runs_once_approved_and_enabled",
    "test_iam_denial_surfaces_as_failed",
    "test_denied_plan_is_final",
]
# --------------------------------------------------------------------------- the steps

STEPS = [
    Step(
        name="step-0",
        message="step-0: Environment only — infra, policy pack and engine, prompts, test scaffold",
        drop_dirs=TOOLS_DIR,
        drop_files=AGENT_FILES
        + GOV_READ_FILES
        + GOV_WRITE_FILES
        + GOV_PROACTIVE_FILES
        + TESTS_READ
        + TESTS_WRITE
        + TESTS_PROACTIVE,
    ),
    Step(
        name="step-1",
        message="step-1: Inventory agent — Strands + AWS MCP Server client, ToolAllowList",
        drop_dirs=TOOLS_DIR,
        drop_files=GOV_READ_FILES
        + GOV_WRITE_FILES
        + GOV_PROACTIVE_FILES
        + TESTS_READ
        + TESTS_WRITE
        + TESTS_PROACTIVE,
        drop_symbols={
            "agent/hooks.py": HOOK_SYMBOLS_WRITE,
            "agent/main.py": ["ask_at_terminal", "approve_at_terminal"],
            "agent/mcp_clients.py": ["posture_mcp_client", "ElicitHandler"],
            "tests/test_hooks.py": TEST_HOOKS_NO_WRITE,
        },
        edits={
            "agent/main.py": MAIN_NO_PROACTIVE + MAIN_NO_WRITE + MAIN_NO_GOV,
            "agent/hooks.py": HOOKS_NO_WRITE_DOC,
            "tests/test_hooks.py": TEST_HOOKS_NO_WRITE_EDITS,
        },
    ),
    Step(
        name="step-2",
        message="step-2: Posture server — evaluate_policy and diff_config",
        drop_dirs=TOOLS_DIR,
        drop_files=GOV_WRITE_FILES + GOV_PROACTIVE_FILES + TESTS_WRITE + TESTS_PROACTIVE,
        drop_symbols={
            "agent/hooks.py": HOOK_SYMBOLS_WRITE,
            "agent/main.py": ["ask_at_terminal", "approve_at_terminal"],
            "agent/mcp_clients.py": ["ElicitHandler"],
            "posture_mcp/server.py": SERVER_NO_WRITE_SYMBOLS,
            "tests/test_hooks.py": TEST_HOOKS_NO_WRITE,
            "tests/test_server_mcp.py": TEST_SERVER_NO_WRITE,
            "tests/test_drift_remediation.py": TEST_DRIFT_NO_WRITE,
            "tests/test_exceptions.py": ["test_excepted_finding_cannot_be_remediated"],
        },
        edits={
            "agent/main.py": MAIN_NO_PROACTIVE + MAIN_NO_WRITE,
            "agent/mcp_clients.py": MCP_CLIENTS_NO_PROACTIVE + MCP_CLIENTS_NO_APPROVAL,
            "agent/hooks.py": HOOKS_NO_WRITE_DOC,
            "posture_mcp/fixtures.py": FIXTURES_NO_PROACTIVE,
            "posture_mcp/server.py": SERVER_NO_PROACTIVE + SERVER_NO_WRITE_EDITS,
            "tests/test_hooks.py": TEST_HOOKS_NO_WRITE_EDITS,
        },
    ),
    Step(
        name="step-3",
        message="step-3: Guarded remediation — propose/approve, WriteGate, ApprovalGate, HMAC tokens",
        drop_dirs=TOOLS_DIR,
        drop_files=GOV_PROACTIVE_FILES + TESTS_PROACTIVE,
        edits={
            "agent/main.py": MAIN_NO_PROACTIVE,
            "agent/mcp_clients.py": MCP_CLIENTS_NO_PROACTIVE,
            "posture_mcp/fixtures.py": FIXTURES_NO_PROACTIVE,
            "posture_mcp/server.py": SERVER_NO_PROACTIVE,
        },
    ),
    Step(
        name="step-4",
        message="step-4: Proactive mode — pre-deployment evaluate_proposed, --mode split (== main)",
    ),
]

# --------------------------------------------------------------------------- the -start tags
#
# A `step-N-start` is the SAME tree as `step-N` (done) with only the segment's lesson-carrying
# symbols hollowed into `raise NotImplementedError(...)` holes. The presenter checks out
# `step-N-start`, and the ONLY thing between them and a running demo is typing those few bodies;
# all boilerplate, tests, imports and signatures are already there. `git diff step-N-start step-N`
# is exactly "the lines we type live in Build N" — nothing else. Each reuses its done step's
# drop/edit rules so the surrounding tree is identical to the done tag, then adds `stub_symbols`.
# `verify="import"` because a tree with holes cannot pass pytest; it is parse+import checked.

# Lesson spans per segment (what gets typed on stage):
STUB_BUILD1 = {  # inventory: wire the AWS MCP client, add the allow-list hook
    "agent/mcp_clients.py": ["aws_mcp_client"],
    "agent/hooks.py": ["ToolAllowList.register_hooks", "ToolAllowList._before"],
}
STUB_BUILD2 = {  # policy + drift: the two read-only posture tools
    "posture_mcp/server.py": ["evaluate_policy", "diff_config"],
}
STUB_BUILD3 = {  # guarded remediation: propose/approve tools + the two write/approval hooks
    "posture_mcp/server.py": ["propose_remediation", "request_approval"],
    "agent/hooks.py": ["WriteGate._before", "ApprovalGate._before"],
}
STUB_BUILD4 = {  # proactive: the pre-deployment evaluation worker (StartResourceEvaluation)
    "posture_mcp/proactive.py": ["evaluate_proposed_config"],
}

START_STEPS = [
    Step(
        name="step-1-start",
        message="step-1-start: Build 1 holes — type aws_mcp_client + ToolAllowList live",
        parent_done="step-0",
        verify="import",
        drop_dirs=TOOLS_DIR,
        drop_files=GOV_READ_FILES
        + GOV_WRITE_FILES
        + GOV_PROACTIVE_FILES
        + TESTS_READ
        + TESTS_WRITE
        + TESTS_PROACTIVE,
        drop_symbols={
            "agent/hooks.py": HOOK_SYMBOLS_WRITE,
            "agent/main.py": ["ask_at_terminal", "approve_at_terminal"],
            "agent/mcp_clients.py": ["posture_mcp_client", "ElicitHandler"],
            "tests/test_hooks.py": TEST_HOOKS_NO_WRITE,
        },
        edits={
            "agent/main.py": MAIN_NO_PROACTIVE + MAIN_NO_WRITE + MAIN_NO_GOV,
            "agent/hooks.py": HOOKS_NO_WRITE_DOC,
            "tests/test_hooks.py": TEST_HOOKS_NO_WRITE_EDITS,
        },
        stub_symbols=STUB_BUILD1,
    ),
    Step(
        name="step-2-start",
        message="step-2-start: Build 2 holes — type evaluate_policy + diff_config live",
        parent_done="step-1",
        verify="import",
        drop_dirs=TOOLS_DIR,
        drop_files=GOV_WRITE_FILES + GOV_PROACTIVE_FILES + TESTS_WRITE + TESTS_PROACTIVE,
        drop_symbols={
            "agent/hooks.py": HOOK_SYMBOLS_WRITE,
            "agent/main.py": ["ask_at_terminal", "approve_at_terminal"],
            "agent/mcp_clients.py": ["ElicitHandler"],
            "posture_mcp/server.py": SERVER_NO_WRITE_SYMBOLS,
            "tests/test_hooks.py": TEST_HOOKS_NO_WRITE,
            "tests/test_server_mcp.py": TEST_SERVER_NO_WRITE,
            "tests/test_drift_remediation.py": TEST_DRIFT_NO_WRITE,
            "tests/test_exceptions.py": ["test_excepted_finding_cannot_be_remediated"],
        },
        edits={
            "agent/main.py": MAIN_NO_PROACTIVE + MAIN_NO_WRITE,
            "agent/mcp_clients.py": MCP_CLIENTS_NO_PROACTIVE + MCP_CLIENTS_NO_APPROVAL,
            "agent/hooks.py": HOOKS_NO_WRITE_DOC,
            "posture_mcp/fixtures.py": FIXTURES_NO_PROACTIVE,
            "posture_mcp/server.py": SERVER_NO_PROACTIVE + SERVER_NO_WRITE_EDITS,
            "tests/test_hooks.py": TEST_HOOKS_NO_WRITE_EDITS,
        },
        stub_symbols=STUB_BUILD2,
    ),
    Step(
        name="step-3-start",
        message="step-3-start: Build 3 holes — type propose/request_approval + Write/ApprovalGate live",
        parent_done="step-2",
        verify="import",
        drop_dirs=TOOLS_DIR,
        drop_files=GOV_PROACTIVE_FILES + TESTS_PROACTIVE,
        edits={
            "agent/main.py": MAIN_NO_PROACTIVE,
            "agent/mcp_clients.py": MCP_CLIENTS_NO_PROACTIVE,
            "posture_mcp/fixtures.py": FIXTURES_NO_PROACTIVE,
            "posture_mcp/server.py": SERVER_NO_PROACTIVE,
        },
        stub_symbols=STUB_BUILD3,
    ),
    Step(
        name="step-4-start",
        message="step-4-start: Build 4 holes — type the proactive evaluate_proposed_config worker live",
        parent_done="step-3",
        verify="import",
        stub_symbols=STUB_BUILD4,
    ),
]
