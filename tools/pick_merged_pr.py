#!/usr/bin/env python3
"""ENC-ISS-964: pick the pull request a deployed commit belongs to.

GitHub's "pull requests that contain this commit" list (commits/{sha}/pulls) holds every pull
request whose branch merely contains the commit, merged or not, in no useful order. The deploy
workflows used to take the first element, which was often an open pull request of another lane, so
the DPL record named the wrong pull request or failed.

Rule (and nothing else):
  1. a pull request that is MERGED and whose merge_commit_sha equals the deployed commit;
  2. else the number in the commit message's "Merge pull request #N" line (or the "(#N)" that ends
     the first line of a squash message);
  3. else nothing. An open pull request is never chosen.

Usage:
  pick_merged_pr.py --commit SHA --pulls FILE [--message TEXT]
FILE holds the list, either one JSON object per line (what `gh api --paginate --jq '.[] | {number,
merged_at, merge_commit_sha, state}'` prints) or one JSON array. Prints "<number>\t<merged_at>" (both
empty when nothing qualifies), always exit 0 for a readable input. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any, Iterable, List, Optional, Tuple

_MERGE_LINE = re.compile(r"^Merge pull request #(\d+)\b")
_SQUASH_SUFFIX = re.compile(r"\(#(\d+)\)\s*$")


def parse_pulls(text: str) -> List[dict]:
    """Accept a JSON array, or one JSON object per line. Unreadable lines are skipped."""
    text = (text or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return [p for p in data if isinstance(p, dict)]
        if isinstance(data, dict):
            return [data]
    except ValueError:
        pass
    out: List[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            out.append(item)
        elif isinstance(item, list):
            out.extend(p for p in item if isinstance(p, dict))
    return out


def _number_from_message(message: str) -> Optional[int]:
    first = (message or "").strip().splitlines()[0] if (message or "").strip() else ""
    m = _MERGE_LINE.match(first) or _SQUASH_SUFFIX.search(first)
    return int(m.group(1)) if m else None


def pick(pulls: Iterable[dict], commit_sha: str, message: str = "") -> Tuple[Optional[int], str]:
    """Return (number, merged_at); (None, "") when nothing qualifies."""
    sha = (commit_sha or "").strip().lower()
    merged: List[Tuple[str, int, Any]] = []
    for p in pulls:
        number = p.get("number")
        merged_at = p.get("merged_at") or ""
        merge_sha = str(p.get("merge_commit_sha") or "").strip().lower()
        if not isinstance(number, int) or not merged_at or not sha or merge_sha != sha:
            continue
        merged.append((str(merged_at), number, p))
    if merged:
        merged.sort(key=lambda t: (t[0], t[1]))  # earliest merge, then lowest number: deterministic
        return merged[0][1], merged[0][0]
    number = _number_from_message(message)
    return (number, "") if number is not None else (None, "")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--commit", required=True, help="the deployed commit (40 hex)")
    ap.add_argument("--pulls", default="-", help="file with the pull request list, or - for stdin")
    ap.add_argument("--message", default="", help="the commit message (for the fall-back)")
    args = ap.parse_args(argv)
    text = sys.stdin.read() if args.pulls == "-" else open(args.pulls, encoding="utf-8").read()
    number, merged_at = pick(parse_pulls(text), args.commit, args.message)
    sys.stdout.write(f"{'' if number is None else number}\t{merged_at}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
