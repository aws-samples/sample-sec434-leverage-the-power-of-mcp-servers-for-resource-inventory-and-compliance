"""posture-agent CLI.

    uv run agent "Which S3 buckets across the org are public, and when did they change?"
    uv run agent --allow-write "Fix the public bucket acme-marketing-assets"
    uv run agent --replay replay/hook.jsonl "Which S3 buckets across the org are public?"
    uv run agent --chat                       # interactive

Flags are the design decisions:
    --mode           reactive (detective, default) | proactive (pre-deployment evaluation)
    --allow-write    enables the write path (agent WriteGate + posture server execution)
    --record/--replay  deterministic reruns of recorded tool results
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
from pathlib import Path

import boto3
from mcp import types
from pydantic import BaseModel
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from strands import Agent
from strands.models import BedrockModel

from agent.hooks import ApprovalGate, ReplayCache, ToolAllowList, WriteGate
from agent.mcp_clients import aws_mcp_client, posture_mcp_client
from posture_mcp import approval, policy

console = Console()
ROOT = Path(__file__).resolve().parent.parent
# global.* inference profile resolves in every Bedrock Region (us-east-1 AND eu-west-1),
# so --region eu-west-1 (needed for Build 2's single-Region Config history) does not break the
# model call. A us.* profile is US-only and ValidationExceptions in eu-west-1.
DEFAULT_MODEL = os.environ.get(
    "POSTURE_MODEL_ID", "global.anthropic.claude-sonnet-4-5-20250929-v1:0"
)


def build_system_prompt(region: str, aggregator: str, pack_path: str | None, mode: str) -> str:
    pack = policy.load_pack(pack_path)
    name = "system-proactive.md" if mode == "proactive" else "system.md"
    tmpl = (ROOT / "agent" / "prompts" / name).read_text()
    return tmpl.format(
        region=region, aggregator_name=aggregator, policy_summary=policy.summarize_pack(pack)
    )


# --------------------------------------------------------------------------- human approval


def ask_at_terminal(plan_id: str, plan: dict | None = None) -> tuple[bool, str]:
    """The human-in-the-loop (hook path). Runs in the agent process; the model never sees it.

    `plan` is what the posture server returned from propose_remediation for this plan_id, so the
    human approves the actual change, not a hash.
    """
    if plan:
        target = plan.get("resource_name") or plan.get("resource_id")
        params = "\n".join(f"    {k} = {v}" for k, v in (plan.get("parameters") or {}).items())
        # Only show where it runs when the plan says so; a blank "-" row reads like a bug.
        where = "".join(
            f"  {label:<12}: {plan[key]}\n"
            for label, key in (("Account", "account_id"), ("Region", "region"))
            if plan.get(key)
        )
        change = plan.get("change") or "(the policy pack gives no description)"
        body = (
            f"[bold]{plan.get('summary', '')}[/]\n\n"
            f"  [bold yellow]Change[/]      : {change}\n\n"
            f"  Fixes       : {plan.get('rule_id')}\n"
            f"  Resource    : {plan.get('resource_type')} {target}\n"
            f"{where}"
            f"  Runs via    : Config rule {plan.get('config_rule')}\n"
            f"  SSM document: {plan.get('document')}\n"
            f"  Parameters  :\n{params or '    (none)'}\n\n"
            f"  plan_id {plan_id}"
        )
    else:
        body = (
            f"The agent wants to execute remediation plan [bold]{plan_id}[/], but this session\n"
            "never saw it proposed. [bold red]Do not approve a plan you cannot see.[/]"
        )
    console.print(Panel(body, title="[bold red]APPROVAL REQUIRED[/]", border_style="red"))
    return _confirm_at_terminal()


def _confirm_at_terminal() -> tuple[bool, str]:
    """Ask the human. No human (stdin closed, piped input ran out, Ctrl-C) is a denial, not a
    crash: the write must never happen because nobody was there to say no."""
    try:
        approve = Confirm.ask("Approve this plan?", default=False)
        note = "" if approve else Prompt.ask("Reason (optional)", default="")
    except (EOFError, KeyboardInterrupt):
        console.print("[red]no terminal to approve on; denied by default[/]")
        return False, "no interactive terminal; denied by default"
    return approve, note


async def approve_at_terminal(params: types.ElicitRequestParams) -> types.ElicitResult:
    """Same decision via MCP elicitation, for hosts that support server-initiated requests."""
    console.print(Panel(params.message, title="[bold red]APPROVAL REQUIRED[/]", border_style="red"))
    loop = asyncio.get_running_loop()
    approve, note = await loop.run_in_executor(None, _confirm_at_terminal)
    return types.ElicitResult(action="accept", content={"approve": approve, "note": note})


# --------------------------------------------------------------------------- wiring


class RunConfig(BaseModel):
    region: str
    aggregator: str
    profile: str | None = None
    allow_write: bool = False
    replay: Path | None = None
    record: Path | None = None
    policy_pack: str | None = None
    model_id: str = DEFAULT_MODEL
    mode: str = "reactive"


def make_agent(cfg: RunConfig, callback_handler=None) -> tuple[Agent, list, dict]:
    session = boto3.Session(profile_name=cfg.profile, region_name=cfg.region)
    model = BedrockModel(boto_session=session, model_id=cfg.model_id, temperature=0.0)

    secret = approval.new_secret()
    aws = aws_mcp_client(cfg.region, profile=cfg.profile)
    gov = posture_mcp_client(
        allow_write=cfg.allow_write,
        policy_pack=cfg.policy_pack,
        region=cfg.region,
        profile=cfg.profile,
        on_elicit=approve_at_terminal,
        approval_secret=secret,
        mode=cfg.mode,
    )

    allow = ToolAllowList()
    gate = WriteGate(allow_write=cfg.allow_write)
    approvals = ApprovalGate(secret, ask=ask_at_terminal, actor=cfg.profile or "operator")
    hooks: list = [allow, gate, approvals]
    replay: ReplayCache | None = None
    # Replay substitutes only the remote/nondeterministic tool surface. Reactive runs: the AWS MCP
    # tools (aws_*). Proactive runs: additionally posture_evaluate_proposed, which is Config-backed
    # (StartResourceEvaluation) and async — the one posture tool that is NOT local/deterministic, so
    # a recording must serve it for the stage fallback to run with no live Config.
    replay_prefixes = (
        ("aws_", "posture_evaluate_proposed") if cfg.mode == "proactive" else ("aws_",)
    )
    if cfg.replay:
        replay = ReplayCache(cfg.replay, mode="replay", only_prefixes=replay_prefixes)
    elif cfg.record:
        replay = ReplayCache(cfg.record, mode="record", only_prefixes=replay_prefixes)
    if replay:
        hooks.append(replay)

    agent = Agent(
        model=model,
        tools=[aws, gov],
        system_prompt=build_system_prompt(cfg.region, cfg.aggregator, cfg.policy_pack, cfg.mode),
        hooks=hooks,
        callback_handler=callback_handler,
    )
    return (
        agent,
        [aws, gov],
        {"allow": allow, "gate": gate, "approvals": approvals, "replay": replay},
    )


def banner(cfg: RunConfig) -> None:
    write_mode = "[bold red]WRITE ENABLED[/]" if cfg.allow_write else "[green]read-only[/]"
    mode_label = "[bold magenta]PROACTIVE[/]" if cfg.mode == "proactive" else "[cyan]reactive[/]"
    surface = "AWS MCP Server (managed)"
    rep = (
        f" | replay={cfg.replay}"
        if cfg.replay
        else (f" | record={cfg.record}" if cfg.record else "")
    )
    console.print(
        Panel(
            f"{mode_label} | {write_mode} | {surface} | region={cfg.region} | "
            f"aggregator={cfg.aggregator}{rep}\n"
            "re:Invent 2026 SEC434 sample code | github.com/aws-samples",
            title="SEC434 posture agent",
        )
    )


def run_once(cfg: RunConfig, question: str) -> int:
    banner(cfg)
    agent, _clients, state = make_agent(cfg)
    t0 = time.time()
    try:
        result = agent(question)
    finally:
        agent.cleanup()
    console.rule()
    console.print(str(result))
    console.rule()
    _footer(state, t0)
    return 0


def run_chat(cfg: RunConfig) -> int:
    banner(cfg)
    agent, _clients, state = make_agent(cfg)
    try:
        console.print(f"tools: {', '.join(sorted(agent.tool_names))}\n")
        while True:
            try:
                q = Prompt.ask("[bold cyan]you[/]")
            except (EOFError, KeyboardInterrupt):
                break
            if q.strip() in {"exit", "quit", ""}:
                break
            t0 = time.time()
            agent(q)
            console.print()
            _footer(state, t0)
    finally:
        agent.cleanup()
    return 0


def _footer(state: dict, t0: float) -> None:
    bits = [f"{time.time() - t0:.1f}s"]
    if state["allow"].denied:
        bits.append(f"allow-list denied: {state['allow'].denied}")
    if state["gate"].blocked:
        bits.append(f"write-gate blocked: {[b['tool'] for b in state['gate'].blocked]}")
    if state["approvals"].decisions:
        bits.append(
            "approvals: "
            + ", ".join(
                f"{d['plan_id']}={'APPROVED' if d['approved'] else 'DENIED'}"
                for d in state["approvals"].decisions
            )
        )
    if state["replay"] and state["replay"].mode == "replay":
        bits.append(f"replay hits={state['replay'].hits} misses={state['replay'].misses}")
    console.print("[dim]" + " | ".join(bits) + "[/]")


def parse(argv: list[str] | None = None) -> tuple[RunConfig, argparse.Namespace]:
    p = argparse.ArgumentParser(
        prog="agent", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("question", nargs="?", help="one question; omit with --chat")
    p.add_argument("--chat", action="store_true")
    p.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    p.add_argument("--profile", default=os.environ.get("AWS_PROFILE"))
    p.add_argument(
        "--aggregator", default=os.environ.get("CONFIG_AGGREGATOR", "sec434-org-aggregator")
    )
    p.add_argument("--allow-write", action="store_true", help="enable the remediation write path")
    p.add_argument("--replay", type=Path, help="serve recorded tool results from this JSONL")
    p.add_argument("--record", type=Path, help="record tool results to this JSONL")
    p.add_argument("--policy-pack", help="path to a policy YAML (default: baseline)")
    p.add_argument("--model-id", default=DEFAULT_MODEL)
    p.add_argument(
        "--mode",
        choices=["reactive", "proactive"],
        default=os.environ.get("POSTURE_MODE", "reactive"),
        help="reactive (detective: evaluate deployed resources) or proactive "
        "(pre-deployment: evaluate a proposed configuration before it exists)",
    )
    a = p.parse_args(argv)
    if not a.chat and not a.question:
        p.error("give a question or --chat")
    cfg = RunConfig(
        region=a.region,
        aggregator=a.aggregator,
        profile=a.profile,
        allow_write=a.allow_write,
        replay=a.replay,
        record=a.record,
        policy_pack=a.policy_pack,
        model_id=a.model_id,
        mode=a.mode,
    )
    return cfg, a


def main(argv: list[str] | None = None) -> int:
    cfg, a = parse(argv)
    try:
        return run_chat(cfg) if a.chat else run_once(cfg, a.question)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
