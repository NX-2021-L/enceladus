#!/usr/bin/env python3
"""Production-freeze decisions (DOC-40D13241DF46 section 6, E1 to E3).

The marker is .github/production-freeze.json: {"state": "open"|"frozen",
"governed_by": "DOC-40D13241DF46"}. A missing file means open.

Rule for a promote (head branch auto/promote-v4main-to-main-*): it FAILS iff
the marker on the BASE (main) is frozen AND the marker on the HEAD is frozen.
A marker that cannot be parsed counts as frozen on either side (fail closed),
so a malformed marker on a frozen base fails, and a malformed marker on main
fails every later promote until a promote carries a good "open" marker.
Any other head branch is not touched.

Subcommands (files are read from disk; a path that does not exist = missing):
  promote   --head-ref REF --base-file P --head-file P [--fail-if-frozen]
  flip      --base-file P --head-file P --body-file P   (marker state change
            needs DOC-40D13241DF46 in the pull request body)
Exit 0 = pass, 1 = fail, 2 = usage error.
"""
from __future__ import annotations

import argparse
import json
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


def effective(state: str) -> str:
    """Malformed counts as frozen (fail closed)."""
    return OPEN if state == OPEN else FROZEN


def decide_promote(head_ref: str, base_text: Optional[str], head_text: Optional[str]) -> dict:
    if not head_ref.startswith(PROMOTE_PREFIX):
        return {"frozen": False, "reason": f"head branch {head_ref!r} is not a promote branch; freeze check does not apply"}
    b_state, b_detail = parse_marker(base_text)
    h_state, h_detail = parse_marker(head_text)
    frozen = effective(b_state) == FROZEN and effective(h_state) == FROZEN
    reason = f"base marker: {b_state} ({b_detail}); head marker: {h_state} ({h_detail}); "
    if frozen:
        reason += "production is frozen: main's marker is frozen and the promote head does not open it"
    else:
        reason += "not frozen: the rule needs both base and head frozen"
    return {"frozen": frozen, "reason": reason, "base": b_state, "head": h_state}


def decide_flip(base_text: Optional[str], head_text: Optional[str], body: str) -> dict:
    b_state, b_detail = parse_marker(base_text)
    h_state, h_detail = parse_marker(head_text)
    if h_state == MALFORMED:
        return {"ok": False, "reason": f"marker on the head is malformed: {h_detail}"}
    if b_state == MALFORMED:
        # repairing a malformed base to a valid marker is a state change by definition
        changed = True
    else:
        changed = b_state != h_state
    if not changed:
        return {"ok": True, "reason": f"marker state unchanged ({h_state})"}
    if DOC_ID in (body or ""):
        return {"ok": True, "reason": f"marker state {b_state} -> {h_state}; pull request body names {DOC_ID}"}
    return {"ok": False, "reason": f"marker state {b_state} -> {h_state} but the pull request body does not name {DOC_ID}"}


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
    args = ap.parse_args(argv)

    if args.cmd == "promote":
        res = decide_promote(args.head_ref, _read(args.base_file), _read(args.head_file))
        print(json.dumps(res, sort_keys=True))
        if res["frozen"]:
            print(f"::notice::production freeze ({DOC_ID}): {res['reason']}")
            return 1 if args.fail_if_frozen else 0
        return 0
    res = decide_flip(_read(args.base_file), _read(args.head_file), _read(args.body_file) or "")
    print(json.dumps(res, sort_keys=True))
    if not res["ok"]:
        print(f"::error::production freeze marker ({DOC_ID}): {res['reason']}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
