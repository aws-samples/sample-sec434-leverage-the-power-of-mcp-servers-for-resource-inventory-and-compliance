#!/usr/bin/env python3
"""Re-cut the `step-N` tags as clean subsets of the CURRENT code.

    uv run python tools/cut_steps.py            # build, test, commit, tag step-0..step-4
    uv run python tools/cut_steps.py --check    # build + test only (CI-safe, no git writes)

Why a script: every bug fix on main used to leave the tags pointing at stale code, so an
attendee doing `git checkout step-2` got something that diverged from what we type on stage.
Each step is derived from HEAD by *removing* files and top-level symbols (AST-based) plus a
few exact-string edits, then `ruff --fix` drops the now-unused imports and `pytest` runs in the
snapshot. If an edit no longer matches because main moved, this script fails loudly: fix the
rule, do not hand-edit a tag.

Result: a linear branch `steps` whose commits are step-0 -> step-1 -> step-2 -> step-3 ->
step-4, where step-4's tree is exactly HEAD's tree. `git diff step-1 step-2` is "what we type
in Build 2". Main's history is untouched.
"""

from __future__ import annotations

import argparse
import ast
import os
import re
import shutil
import subprocess  # nosec B404  (fixed argv everywhere; see the nosec notes at each call)
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Edit:
    old: str
    new: str
    required: bool = True


@dataclass
class Step:
    name: str
    message: str
    drop_files: list[str] = field(default_factory=list)
    drop_dirs: list[str] = field(default_factory=list)
    drop_symbols: dict[str, list[str]] = field(default_factory=dict)
    edits: dict[str, list[Edit]] = field(default_factory=dict)
    # `-start` tags: hollow out the lesson-carrying symbols so the presenter types them live.
    # Maps a file to the symbols whose *body* is replaced by a NotImplementedError hole
    # (signature, decorators and docstring are kept — the docstring is the "what to type" note).
    # A method is addressed as "ClassName.method"; a bare name is a top-level def/class.
    stub_symbols: dict[str, list[str]] = field(default_factory=dict)
    # A tree with holes cannot pass the suite; "import" checks it only parses + imports.
    verify: str = "test"  # "test" (full pytest, for -done) | "import" (parse+import, for -start)
    # For a -start step: the -done step name whose tree it hollows and parents on (for `git diff`).
    parent_done: str = ""


# --------------------------------------------------------------------------- transforms


def drop_top_level_symbols(src: str, names: set[str]) -> str:
    """Remove top-level def/class/assignments whose name is in `names` (decorators included)."""
    tree = ast.parse(src)
    lines = src.splitlines(keepends=True)
    spans: list[tuple[int, int]] = []
    for node in tree.body:
        hit = False
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            hit = node.name in names
            start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
        elif isinstance(node, ast.Assign):
            hit = any(isinstance(t, ast.Name) and t.id in names for t in node.targets)
            start = node.lineno
        elif isinstance(node, ast.AnnAssign):
            hit = isinstance(node.target, ast.Name) and node.target.id in names
            start = node.lineno
        else:
            continue
        if hit:
            spans.append((start - 1, node.end_lineno))
    found = set()
    for node in tree.body:
        n = getattr(node, "name", None)
        if n in names:
            found.add(n)
        if isinstance(node, ast.Assign):
            found |= {t.id for t in node.targets if isinstance(t, ast.Name) and t.id in names}
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id in names:
                found.add(node.target.id)
    missing = names - found
    if missing:
        raise SystemExit(f"drop_symbols: not found: {sorted(missing)}")
    for a, b in sorted(spans, reverse=True):
        del lines[a:b]
    return "".join(lines)


def _func_nodes(src: str):
    """Yield (dotted_name, node) for every top-level def/class and one-level-nested method."""
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node.name, node
        elif isinstance(node, ast.ClassDef):
            yield node.name, node
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    yield f"{node.name}.{sub.name}", sub


def stub_symbols(src: str, names: set[str]) -> str:
    """Replace the BODY of each named def/method with a NotImplementedError hole.

    Signature, decorators and a leading docstring are preserved — the hole marks exactly the
    span the presenter types live, and the docstring stays as the on-screen "what to type" note.
    `names` may be a top-level `func`/`Class` or a `Class.method`. A hollowed class keeps its
    name/bases/docstring and gets a single stubbed body.
    """
    lines = src.splitlines(keepends=True)
    found: set[str] = set()
    edits: list[tuple[int, int, str]] = []  # (start_line0, end_line0_exclusive, replacement)
    for dotted, node in _func_nodes(src):
        if dotted not in names:
            continue
        found.add(dotted)
        body = node.body
        # keep a leading docstring if present
        first = body[0]
        keep_doc = (
            isinstance(first, ast.Expr)
            and isinstance(getattr(first, "value", None), ast.Constant)
            and isinstance(first.value.value, str)
        )
        body_start_node = (
            body[1] if (keep_doc and len(body) > 1) else (first if not keep_doc else None)
        )
        if body_start_node is None:
            # docstring-only body (e.g. a Protocol/ABC); nothing to hollow
            continue
        indent = " " * body_start_node.col_offset
        # Keep the hole under the 100-char limit (E501 is enforced on -start trees too), so the
        # marker is terse; the "what to type" lives in steps.py and the presenter manual.
        # The marker is assembled at runtime so the presenter's `git grep` for it lists only real
        # holes, not this line (tools/ ships in the final -start tree).
        marker = "TODO live" + "-build"
        replacement = f'{indent}raise NotImplementedError("{marker}: {dotted}")\n'
        start0 = body_start_node.lineno - 1
        end0 = node.end_lineno  # exclusive
        edits.append((start0, end0, replacement))
    missing = names - found
    if missing:
        raise SystemExit(f"stub_symbols: not found: {sorted(missing)}")
    for start0, end0, rep in sorted(edits, reverse=True):
        lines[start0:end0] = [rep]
    return "".join(lines)


_BANNER = re.compile(r"^# -{20,}.*\n", re.MULTILINE)


def tidy(src: str) -> str:
    """Collapse orphaned section banners (banner followed by banner / EOF) and 3+ blank lines."""
    prev = None
    while prev != src:
        prev = src
        src = re.sub(r"(# -{20,}[^\n]*\n)(\s*\n)*(?=# -{20,}|\Z)", "", src)
    src = re.sub(r"\n{4,}", "\n\n\n", src)
    return src


def apply_edits(path: Path, edits: list[Edit]) -> None:
    text = path.read_text()
    for e in edits:
        if e.old not in text:
            if e.required:
                raise SystemExit(f"edit no longer matches in {path.name}:\n{e.old}")
            continue
        text = text.replace(e.old, e.new, 1)
    path.write_text(text)


def build_snapshot(step: Step, dest: Path) -> None:
    # `git archive HEAD` = committed tree only; the working tree must be clean anyway.
    # Fixed argv, no shell (B603 is the generic "audit subprocess" note).
    tar = subprocess.run(  # nosec B603 B607
        ["git", "archive", "HEAD"], cwd=ROOT, check=True, capture_output=True
    )
    dest.mkdir(parents=True)
    subprocess.run(["tar", "-x", "-C", str(dest)], input=tar.stdout, check=True)  # nosec B603 B607
    for d in step.drop_dirs:
        shutil.rmtree(dest / d)
    for f in step.drop_files:
        (dest / f).unlink()
    for f, names in step.drop_symbols.items():
        p = dest / f
        p.write_text(tidy(drop_top_level_symbols(p.read_text(), set(names))))
    for f, edits in step.edits.items():
        apply_edits(dest / f, edits)
        (dest / f).write_text(tidy((dest / f).read_text()))
    # Prune imports left dead by the drops/edits on the FILLED tree, then hollow the holes. Order
    # matters: a hole body (`raise`) references nothing, so pruning after stubbing would delete the
    # imports the live-typed body needs (json, fnmatch, config_compliance, ...) and the presenter
    # would hit NameError on stage. Pruning first keeps exactly the done tree's import set.
    run(["uv", "run", "ruff", "check", "--fix", "--select", "F401,F811,I", "-q", "."], dest)
    for f, names in step.stub_symbols.items():
        p = dest / f
        p.write_text(stub_symbols(p.read_text(), set(names)))
    run(["uv", "run", "ruff", "format", "-q", "."], dest)


def run(cmd: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess:
    """Run inside the snapshot's own environment, isolated from the parent repo's .venv.

    The dev extra (pytest, ruff) is installed into the snapshot venv; the parent's venv is removed
    from PATH so a stale `pytest` cannot be picked up and silently test the wrong tree.
    """
    env = {k: v for k, v in os.environ.items() if k not in {"VIRTUAL_ENV", "PYTHONPATH"}}
    env["UV_PROJECT_ENVIRONMENT"] = str(cwd / ".venv")
    env["PATH"] = os.pathsep.join(
        p for p in env.get("PATH", "").split(os.pathsep) if not p.startswith(str(ROOT / ".venv"))
    )
    if cmd[:2] == ["uv", "run"]:
        cmd = ["uv", "run", "--extra", "dev", *cmd[2:]]
    # argv list from this file's own Step table, no shell; nothing here comes from outside.
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
    return subprocess.run(  # nosec B603 B607
        cmd, cwd=cwd, env=env, check=check, text=True, capture_output=True
    )


def verify(dest: Path, mode: str = "test", modules: list[str] | None = None) -> str:
    if mode == "import":
        # A -start tree has deliberate NotImplementedError holes, so it cannot pass the suite,
        # and the imports/args the live code will use read as "unused" until typed. Lint for real
        # syntax/style problems but tolerate those expected-around-a-hole findings.
        r = run(
            ["uv", "run", "ruff", "check", "--ignore", "F401,F841,B018,ARG", "."], dest, check=False
        )
        if r.returncode:
            raise SystemExit(f"ruff failed in {dest}:\n{r.stdout}{r.stderr}")
        # Prove it still PARSES and IMPORTS cleanly (signatures intact, no stray syntax), which is
        # what a presenter needs: the tree opens in the IDE and runs up to the hole.
        mods = ", ".join(modules or ["agent.main"])
        r = run(["uv", "run", "python", "-c", f"import {mods}"], dest, check=False)
        if r.returncode:
            raise SystemExit(
                f"import check failed in {dest}:\n{r.stdout[-4000:]}{r.stderr[-4000:]}"
            )
        return f"imports OK ({mods}; holes present, pytest skipped by design)"
    r = run(["uv", "run", "ruff", "check", "."], dest, check=False)
    if r.returncode:
        raise SystemExit(f"ruff failed in {dest}:\n{r.stdout}{r.stderr}")
    r = run(["uv", "run", "pytest", "-q", "-p", "no:cacheprovider"], dest, check=False)
    if r.returncode:
        raise SystemExit(f"pytest failed in {dest}:\n{r.stdout[-6000:]}{r.stderr[-2000:]}")
    return r.stdout.strip().splitlines()[-1]


def _modules_for(step: Step) -> list[str]:
    """Import targets for a -start tree: the stubbed files, as dotted modules."""
    mods = []
    for f in step.stub_symbols:
        if f.endswith(".py") and not f.startswith("tests/"):
            mods.append(f[:-3].replace("/", "."))
    return mods or ["agent.main"]


# --------------------------------------------------------------------------- git plumbing


def git(*args: str, cwd: Path = ROOT, env: dict | None = None) -> str:
    return subprocess.run(  # nosec B603 B607  (fixed "git" argv, no shell)
        ["git", *args], cwd=cwd, check=True, text=True, capture_output=True, env=env
    ).stdout.strip()


def commit_tree_from(dest: Path, parent: str | None, message: str) -> str:
    shutil.rmtree(dest / ".venv", ignore_errors=True)
    with tempfile.TemporaryDirectory(prefix="cut-steps-index.") as d:
        # A fresh index that does not exist yet (git rejects a 0-byte index file).
        env = {**os.environ, "GIT_INDEX_FILE": str(Path(d) / "index")}
        env.pop("GIT_DIR", None)
        env.pop("GIT_WORK_TREE", None)
        gd = ["--git-dir", str(ROOT / ".git"), "--work-tree", str(dest)]
        git(*gd, "add", "-A", ".", cwd=dest, env=env)
        tree = git(*gd, "write-tree", cwd=dest, env=env)
    args = ["commit-tree", tree, "-m", message]
    if parent:
        args += ["-p", parent]
    return git(*args)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--check", action="store_true", help="build and test only; no tags/commits")
    p.add_argument("--keep", action="store_true", help="keep the snapshot directories")
    a = p.parse_args(argv)

    if git("status", "--porcelain"):
        raise SystemExit("working tree not clean; commit first (tags are cut from HEAD)")

    sys.path.insert(0, str(ROOT))
    from tools.steps import START_STEPS, STEPS  # rules live next to this file

    work = Path(tempfile.mkdtemp(prefix="cut-steps."))
    parent: str | None = None
    summary = []
    done_commit: dict[str, str] = {}  # step name -> commit sha, so -start can parent on -done
    try:
        for step in STEPS[:-1]:
            dest = work / step.name
            build_snapshot(step, dest)
            result = verify(dest, mode=step.verify, modules=_modules_for(step))
            summary.append(f"{step.name}: {result}")
            if not a.check:
                parent = commit_tree_from(dest, parent, step.message)
                git("tag", "-f", step.name, parent)
                done_commit[step.name] = parent
        final = STEPS[-1]
        if not a.check:
            head_tree = git("rev-parse", "HEAD^{tree}")
            c = git("commit-tree", head_tree, "-p", parent, "-m", final.message)
            git("tag", "-f", final.name, c)
            git("branch", "-f", "steps", c)
            done_commit[final.name] = c
            summary.append(f"{final.name}: tree == HEAD ({git('rev-parse', '--short', 'HEAD')})")
        # -start tags: parallel to the linear chain. Each is its matching -done step's tree with
        # the lesson symbols hollowed, parented on the PREVIOUS done step so `git diff
        # step-N-start step-N` is exactly "what we type in Build N".
        for step in START_STEPS:
            dest = work / step.name
            build_snapshot(step, dest)
            result = verify(dest, mode=step.verify, modules=_modules_for(step))
            summary.append(f"{step.name}: {result}")
            if not a.check:
                prev = done_commit.get(step.parent_done) if step.parent_done else None
                sha = commit_tree_from(dest, prev, step.message)
                git("tag", "-f", step.name, sha)
    finally:
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print(f"snapshots kept in {work}")
    print("\n".join(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
