#!/usr/bin/env python3
"""Production-freeze decisions (DOC-40D13241DF46 section 6, E1 to E3).

The marker is .github/production-freeze.json: {"state": "open"|"frozen",
"governed_by": "DOC-40D13241DF46"}. A missing file means open.

Rule for a promote (head branch auto/promote-v4main-to-main-*): base missing =
open. It FAILS when the marker on the BASE (main) is frozen AND the HEAD is
frozen or missing; and when the marker is unreadable or malformed on EITHER
side. Base open passes; base frozen + head open passes (the cutover promote).
Any other head branch (Channel X) is not touched.

Subcommands (files are read from disk; a path that does not exist = missing):
  promote   --head-ref REF --base-file P --head-file P [--fail-if-frozen]
  flip-git  --base-rev R --head-rev R --body-file P   (same rule read from git:
            head vs the MERGE BASE of base and head, own diff only)
  flip      --base-file P --head-file P --body-file P --changed-files P
            (a marker state change must be alone in its pull request and the
            body must name DOC-40D13241DF46; the rule is that it merges only on
            io's word for that pull request)
Exit 0 = pass, 1 = fail, 2 = usage error.
Output contract: stdout carries exactly ONE JSON object in every mode; ::notice:: and ::error:: annotations go to stderr
(the Actions runner reads workflow commands from both streams), so a caller can json.load stdout.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Optional, Tuple

DOC_ID = "DOC-40D13241DF46"
MARKER_PATH = ".github/production-freeze.json"
PROMOTE_PREFIX = "auto/promote-v4main-to-main-"

OPEN, FROZEN, MALFORMED = "open", "frozen", "malformed"


def parse_marker(text: Optional[str]) -> Tuple[str, str]:
    """Return (state, detail). state is open, frozen or malformed."""
    if text is None:
        return OPEN, "marker file missing (means open)"
    try:
        data = json.loads(text)
    except (ValueError, TypeError) as exc:
        return MALFORMED, f"not valid JSON: {exc}"
    if not isinstance(data, dict):
        return MALFORMED, "top level is not an object"
    state = data.get("state")
    if state not in (OPEN, FROZEN):
        return MALFORMED, f"state is {state!r}, expected 'open' or 'frozen'"
    if data.get("governed_by") != DOC_ID:
        return MALFORMED, f"governed_by is {data.get('governed_by')!r}, expected {DOC_ID!r}"
    return str(state), "ok"


def decide_promote(head_ref: str, base_text: Optional[str], head_text: Optional[str]) -> dict:
    """The two-sided rule. Only heads named auto/promote-v4main-to-main-* are checked.

    base missing = open (the file does not exist there yet).
    Unreadable or malformed on EITHER side fails (fail closed).
    Missing on the HEAD while the base is frozen fails: deleting the marker is not
    opening it. Base frozen + head frozen fails. Base frozen + head open passes
    (the cutover promote). Anything else passes (base open: the promote that first
    carries a frozen marker, or an ordinary promote).
    """
    if not head_ref.startswith(PROMOTE_PREFIX):
        return {"frozen": False, "reason": f"head branch {head_ref!r} is not a promote branch; freeze check does not apply"}
    b_state, b_detail = parse_marker(base_text)
    h_state, h_detail = parse_marker(head_text)
    head_missing = head_text is None
    base_missing = base_text is None
    desc = f"base marker: {b_state} ({b_detail}); head marker: {h_state} ({h_detail}); "
    if b_state == MALFORMED or h_state == MALFORMED:
        return {"frozen": True, "reason": desc + "a malformed marker fails closed", "base": b_state, "head": h_state}
    if b_state == FROZEN and head_missing:
        return {"frozen": True, "reason": desc + "main is frozen and the promote head carries no marker: deleting it does not open the freeze", "base": b_state, "head": "missing"}
    if b_state == FROZEN and h_state == FROZEN:
        return {"frozen": True, "reason": desc + "production is frozen: main's marker is frozen and the promote head does not open it", "base": b_state, "head": h_state}
    return {"frozen": False, "reason": desc + "not frozen", "base": "missing" if base_missing else b_state, "head": "missing" if head_missing else h_state}


def decide_flip(base_text: Optional[str], head_text: Optional[str], body: str, changed_files: Optional[list] = None) -> dict:
    """A marker STATE change must be alone in its pull request and name the governing document.

    Creating the file with state open (missing -> open) is not a state change. A
    missing marker means open, so missing -> frozen and frozen -> missing are changes.
    """
    b_state, b_detail = parse_marker(base_text)
    h_state, h_detail = parse_marker(head_text)
    if h_state == MALFORMED:
        return {"ok": False, "reason": f"marker on the head is malformed: {h_detail}"}
    changed = True if b_state == MALFORMED else b_state != h_state
    if not changed:
        return {"ok": True, "reason": f"marker state unchanged ({h_state})"}
    others = sorted(f for f in (changed_files or []) if f != MARKER_PATH)
    if changed_files is None or MARKER_PATH not in changed_files or others:
        extra = ", ".join(others[:5]) + (" ..." if len(others) > 5 else "")
        return {"ok": False, "reason": f"marker state {b_state} -> {h_state} must be the ONLY change in its pull request (other files: {extra or 'changed-file list missing'})"}
    if DOC_ID not in (body or ""):
        return {"ok": False, "reason": f"marker state {b_state} -> {h_state} but the pull request body does not name {DOC_ID}"}
    return {"ok": True, "reason": f"marker state {b_state} -> {h_state}, alone in its pull request, body names {DOC_ID}; it merges only on io's word for this pull request"}


def _git(*args: str) -> str:
    res = subprocess.run(["git", *args], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed ({res.returncode}): {res.stderr.strip()}")
    return res.stdout


def marker_at(rev: str) -> Optional[str]:
    """Marker text at a git revision; None when the file is not in that commit.
    Any git failure (unknown revision, unreadable object) raises: fail closed."""
    if not _git("ls-tree", "--name-only", rev, "--", MARKER_PATH).strip():
        return None
    return _git("show", f"{rev}:{MARKER_PATH}")


def decide_flip_git(base_rev: str, head_rev: str, body: str) -> dict:
    """Flip rule against git. The comparison is head vs the MERGE BASE of base and head,
    and the file list is the diff from that merge base, so only the pull request's own
    change counts: an old branch that still says open does not look like a
    frozen-to-open change once the base tip has moved to frozen."""
    merge_base = _git("merge-base", base_rev, head_rev).strip()
    files = [l for l in _git("diff", "--name-only", f"{merge_base}...{head_rev}").splitlines() if l]
    res = decide_flip(marker_at(merge_base), marker_at(head_rev), body, files)
    res["merge_base"] = merge_base
    return res


def _read(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    p = Path(path)
    return p.read_text(encoding="utf-8") if p.is_file() else None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("promote")
    p.add_argument("--head-ref", required=True)
    p.add_argument("--base-file", required=True)
    p.add_argument("--head-file", required=True)
    p.add_argument("--fail-if-frozen", action="store_true")
    f = sub.add_parser("flip")
    f.add_argument("--base-file", required=True)
    f.add_argument("--head-file", required=True)
    f.add_argument("--body-file", required=True)
    f.add_argument("--changed-files", required=True, help="file with one changed path per line")
    g = sub.add_parser("flip-git")
    g.add_argument("--base-rev", required=True)
    g.add_argument("--head-rev", required=True)
    g.add_argument("--body-file", required=True)
    args = ap.parse_args(argv)

    if args.cmd == "promote":
        res = decide_promote(args.head_ref, _read(args.base_file), _read(args.head_file))
        print(json.dumps(res, sort_keys=True))
        if res["frozen"]:
            print(f"::notice::production freeze ({DOC_ID}): {res['reason']}", file=sys.stderr)
            return 1 if args.fail_if_frozen else 0
        return 0
    if args.cmd == "flip-git":
        try:
            res = decide_flip_git(args.base_rev, args.head_rev, _read(args.body_file) or "")
        except RuntimeError as exc:
            print(json.dumps({"ok": False, "reason": str(exc)}, sort_keys=True))
            print(f"::error::production freeze marker ({DOC_ID}): {exc}", file=sys.stderr)
            return 1
        print(json.dumps(res, sort_keys=True))
        if not res["ok"]:
            print(f"::error::production freeze marker ({DOC_ID}): {res['reason']}", file=sys.stderr)
            return 1
        return 0
    changed = [l.strip() for l in (_read(args.changed_files) or "").splitlines() if l.strip()]
    res = decide_flip(_read(args.base_file), _read(args.head_file), _read(args.body_file) or "", changed)
    print(json.dumps(res, sort_keys=True))
    if not res["ok"]:
        print(f"::error::production freeze marker ({DOC_ID}): {res['reason']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
