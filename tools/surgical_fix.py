#!/usr/bin/env python3
"""Surgical production fix decisions (ENC-TSK-T84-0X; DOC-40D13241DF46 section 5, Channel X).

One small fix reaches frozen production without a promote. The path is a pull request with head
``surgical/<TASK-ID>-<slug>`` and base ``main``. This tool decides whether such a pull request is a
legitimate surgical fix. It is pure decision logic over facts read from git; it starts nothing, deploys
nothing and holds no credentials. io approves the production deploy in the GitHub UI, in the Environment
run that the merged pull request starts; nothing here replaces that.

Rules (all must hold; any unreadable or malformed input fails CLOSED):
  1. the body names the governing document id, which is read from .github/surgical-fix.json on the BASE
     (``{"governed_by": "DOC-..."}``), the task id taken from the head branch name, and one to
     MAX_GAMMA lines ``gamma_commit: <40 hex>`` (no duplicates);
  2. EVERY gamma_commit is an ancestor of origin/v4/main and the UNION of the paths they touch (first-parent
     diff, so a merged pull request shows the files it brought) covers EVERY path the pull request changes
     (gamma first: the same change was already proven on gamma, in one or several merges);
  3. no commit of the head is reachable from origin/v4/main and not from origin/main (nobody merges
     v4/main into a fix branch);
  4. small: at most MAX_COMMITS commits and MAX_FILES files, and at least one file;
  5. it changes nothing under .github/workflows, and not the freeze marker or this rule's own marker;
  6. malformed or unreadable input fails closed.

Bootstrap: while main has no tools/surgical_fix.py (fact ``main_has_tool`` is explicitly False) there is nothing to judge a
fix against: the check prints a notice and passes. The pull request that installs this tool is the only one that can meet that
state. It is the same shape as the freeze check for a main without its tool. An unreadable fact is never a bootstrap: only a
successful read that finds the file absent is.

A head that does not start with ``surgical/`` is not this tool's business (``applies`` false, pass).
A ``surgical/`` head into any base other than main fails.

Subcommands:
  check   --head-ref REF --base-ref REF --head-rev R --main-rev R --v4-rev R --body-file P
          (reads the facts from the repository in the current directory)
Exit 0 = pass, 1 = fail, 2 = usage error. Output: one JSON object {"applies", "pass", "reasons"}.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

MAX_COMMITS = 5
MAX_FILES = 20
MAX_GAMMA = 5
SURGICAL_PREFIX = "surgical/"
MARKER_PATH = ".github/surgical-fix.json"
TOOL_PATH = "tools/surgical_fix.py"
BOOTSTRAP_NOTICE = "main has no surgical tool yet: nothing to check, this pull request installs it"
FORBIDDEN_PREFIXES = (".github/workflows/",)
FORBIDDEN_PATHS = (".github/production-freeze.json", MARKER_PATH)

_BRANCH_RE = re.compile(r"^surgical/([A-Z]{2,6}-TSK-[A-Z0-9]+(?:-[A-Z0-9]+)*)-([a-z0-9][a-z0-9-]*)$")
_DOC_RE = re.compile(r"^DOC-[0-9A-F]{12}$")
_GAMMA_LINE_RE = re.compile(r"^gamma_commit:[ \t]*([0-9a-f]{40})[ \t]*$", re.MULTILINE)
_HEX40 = re.compile(r"^[0-9a-f]{40}$")


class Unreadable(Exception):
    """A fact could not be read; the decision fails closed."""


def parse_marker(text: Optional[str]) -> str:
    """Return the governing document id, or raise Unreadable."""
    if text is None:
        raise Unreadable(f"{MARKER_PATH} is missing on the base")
    try:
        data = json.loads(text)
    except (ValueError, TypeError) as exc:
        raise Unreadable(f"{MARKER_PATH} is not valid JSON: {exc}")
    if not isinstance(data, dict):
        raise Unreadable(f"{MARKER_PATH}: top level is not an object")
    doc = data.get("governed_by")
    if not isinstance(doc, str) or not _DOC_RE.match(doc):
        raise Unreadable(f"{MARKER_PATH}: governed_by is {doc!r}, expected a DOC- id")
    return doc


def task_id_from_branch(head_ref: str) -> Optional[str]:
    m = _BRANCH_RE.match(head_ref or "")
    return m.group(1) if m else None


def decide(facts: Dict[str, Any]) -> Dict[str, Any]:
    """Pure decision. facts:
      head_ref, base_ref, body (str)
      marker_text (str or None)           .github/surgical-fix.json on the base
      commits (list of sha)               commits in main..head
      files (list of path)                files changed by the pull request (merge base to head)
      gamma_on_v4main (bool)              EVERY gamma_commit is an ancestor of origin/v4/main
      gamma_files (list of path)          the UNION of the files the gamma commits touch (first-parent diffs)
      v4main_commits (list of sha)        commits of the head that are reachable from origin/v4/main
    A missing key is an unreadable fact and fails closed.
    """
    head_ref = facts.get("head_ref") if isinstance(facts.get("head_ref"), str) else ""
    if not head_ref.startswith(SURGICAL_PREFIX):
        return {"applies": False, "pass": True, "reasons": ["not a surgical head; nothing to check"]}
    reasons: List[str] = []

    def fail(msg: str) -> None:
        reasons.append(msg)

    if facts.get("main_has_tool") is False:
        return {"applies": True, "pass": True, "bootstrap": True, "reasons": [BOOTSTRAP_NOTICE]}

    required = ("base_ref", "body", "commits", "files", "gamma_on_v4main", "gamma_files", "v4main_commits")
    for key in required:
        if facts.get(key) is None:
            fail(f"fact {key!r} could not be read")
    if reasons:
        return {"applies": True, "pass": False, "reasons": reasons}

    if facts["base_ref"] != "main":
        fail(f"a surgical head must target main, not {facts['base_ref']!r}")

    # Rule 1: governing document, task id, gamma_commit line.
    body = facts["body"] if isinstance(facts["body"], str) else ""
    doc = None
    try:
        doc = parse_marker(facts.get("marker_text"))
    except Unreadable as exc:
        fail(str(exc))
    if doc and doc not in body:
        fail(f"the body does not name the governing document {doc}")
    task = task_id_from_branch(head_ref)
    if not task:
        fail("the head branch must be surgical/<TASK-ID>-<slug> (task id upper case, slug lower case)")
    elif not re.search(r"(?<![A-Za-z0-9-])" + re.escape(task) + r"(?![A-Za-z0-9])", body):
        fail(f"the body does not name the task {task}")
    gammas = _GAMMA_LINE_RE.findall(body)
    if not 1 <= len(gammas) <= MAX_GAMMA:
        fail(f"the body must carry one to {MAX_GAMMA} 'gamma_commit: <40 hex>' lines, found {len(gammas)}")
    if len(set(gammas)) != len(gammas):
        fail("the body repeats a gamma_commit line; each gamma commit may be named once")

    # Rule 2: gamma first. Every named commit is on v4/main; together they cover every changed path.
    files = [str(f) for f in facts["files"]]
    if 1 <= len(gammas) <= MAX_GAMMA and len(set(gammas)) == len(gammas):
        if not facts["gamma_on_v4main"]:
            fail("a gamma_commit is not an ancestor of origin/v4/main")
        else:
            missing = sorted(set(files) - set(str(f) for f in facts["gamma_files"]))
            if missing:
                fail(f"the gamma commits together do not touch {len(missing)} changed path(s): {', '.join(missing[:5])}")

    # Rule 3: no v4/main history in the fix branch.
    if facts["v4main_commits"]:
        fail(f"{len(facts['v4main_commits'])} head commit(s) are reachable from origin/v4/main and not from origin/main (v4/main merged into the fix branch)")

    # Rule 4: small, and not empty.
    n_commits = len(facts["commits"])
    if n_commits < 1:
        fail("the head has no commit beyond main")
    if n_commits > MAX_COMMITS:
        fail(f"{n_commits} commits exceed the limit of {MAX_COMMITS}")
    if not files:
        fail("the pull request changes no file")
    if len(files) > MAX_FILES:
        fail(f"{len(files)} files exceed the limit of {MAX_FILES}")

    # Rule 5: nothing under workflows, nothing of the markers.
    bad = sorted(f for f in files if f.startswith(FORBIDDEN_PREFIXES) or f in FORBIDDEN_PATHS)
    if bad:
        fail(f"forbidden path(s) changed: {', '.join(bad[:5])}")

    return {"applies": True, "pass": not reasons, "reasons": reasons or ["ok"]}


# ----------------------------------------------------------------- git facts

def _git(*args: str) -> str:
    proc = subprocess.run(["git", *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise Unreadable(f"git {' '.join(args)}: {proc.stderr.strip()[:200]}")
    return proc.stdout


def _is_ancestor(sha: str, rev: str) -> bool:
    proc = subprocess.run(["git", "merge-base", "--is-ancestor", sha, rev], capture_output=True, text=True)
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    raise Unreadable(f"git merge-base --is-ancestor {sha} {rev}: {proc.stderr.strip()[:200]}")


def collect_facts(head_ref: str, base_ref: str, head_rev: str, main_rev: str, v4_rev: str, body: str,
                  git: Callable[..., str] = _git) -> Dict[str, Any]:
    """Read the facts from the repository in the current directory. A fact that cannot be read is left None."""
    facts: Dict[str, Any] = {"head_ref": head_ref, "base_ref": base_ref, "body": body}
    try:
        facts["main_has_tool"] = bool(git("ls-tree", "--name-only", main_rev, "--", TOOL_PATH).strip())
    except Unreadable:
        pass  # unreadable is not a bootstrap: the normal rules then fail closed on the facts they cannot read
    try:
        listed = git("ls-tree", "--name-only", main_rev, "--", MARKER_PATH).strip()
        facts["marker_text"] = git("show", f"{main_rev}:{MARKER_PATH}") if listed else None
    except Unreadable:
        facts["marker_text"] = None
    try:
        facts["commits"] = [c for c in git("rev-list", f"{main_rev}..{head_rev}").split() if c]
        facts["files"] = [f for f in git("diff", "--name-only", f"{main_rev}...{head_rev}").split("\n") if f]
        facts["v4main_commits"] = [c for c in facts["commits"] if _is_ancestor(c, v4_rev)]
    except Unreadable:
        pass
    gammas = _GAMMA_LINE_RE.findall(body or "")
    if 1 <= len(gammas) <= MAX_GAMMA and len(set(gammas)) == len(gammas):
        try:
            on_v4 = True
            union: List[str] = []
            for g in gammas:
                if not _is_ancestor(g, v4_rev):
                    on_v4 = False
                # first-parent diff: a merge commit on v4/main (a merged pull request) shows the files it brought
                union.extend(f for f in git("diff", "--name-only", f"{g}^1", g).split("\n") if f)
            facts["gamma_on_v4main"] = on_v4
            facts["gamma_files"] = sorted(set(union))
        except Unreadable:
            pass
    else:
        facts["gamma_on_v4main"] = False
        facts["gamma_files"] = []
    return facts


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--head-ref", required=True)
    c.add_argument("--base-ref", required=True)
    c.add_argument("--head-rev", required=True)
    c.add_argument("--main-rev", required=True)
    c.add_argument("--v4-rev", required=True)
    c.add_argument("--body-file", required=True)
    args = ap.parse_args(argv)
    try:
        body = Path(args.body_file).read_text()
    except OSError as exc:
        print(json.dumps({"applies": True, "pass": False, "reasons": [f"body unreadable: {exc}"]}))
        return 1
    try:
        facts = collect_facts(args.head_ref, args.base_ref, args.head_rev, args.main_rev, args.v4_rev, body)
        result = decide(facts)
    except Exception as exc:  # noqa: BLE001 - fail closed
        result = {"applies": True, "pass": False, "reasons": [f"could not decide: {type(exc).__name__}: {exc}"]}
    if result.get("bootstrap"):
        print(f"::notice::{BOOTSTRAP_NOTICE}", file=sys.stderr)
    print(json.dumps(result))
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
