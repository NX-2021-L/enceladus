#!/usr/bin/env python3
"""ENC-ISS-927: what does main carry that a v4/main commit does not?

Two callers:
  - sync-main-to-v4main.yml (`report`): should a sync PR be opened?
  - _deploy.yml promote_preflight (`guard`): refuse a gamma deploy built from a
    v4/main that would roll gamma back to code older than main's.

Drift is measured by content, not commit count. Merging a promote PR always
leaves main one merge commit ahead of v4/main with nothing in it; counting that
as drift would block gamma after every promote and make sync and promote PRs
trigger each other forever.

A path has drifted when main changed it since EVERY best merge base AND it
still differs at the v4/main commit (so a change already ported over is not
drift). Two syncs that each carried a different branch of main leave two best
merge bases, and main has nothing to port that one of them already holds.

Stdlib only; shells out to `git`. Needs full history.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.promote_preflight import (  # noqa: E402
    DEPLOYABLE_PATH_PREFIXES,
    merge_bases,
    run_git,
)


def _git(args: List[str]) -> str:
    result = run_git(args)
    if result.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed (exit {result.returncode}): {result.stderr.strip()}"
        )
    return result.stdout


def _changed(a: str, b: str) -> List[str]:
    # --no-renames: a rename must list the old path too, not only the new one.
    return [p for p in _git(["diff", "--name-only", "--no-renames", "-z", a, b]).split("\0") if p]


def drifted_paths(main_ref: str, v4_ref: str) -> List[str]:
    drifted = set(_changed(v4_ref, main_ref))
    for base in merge_bases(main_ref, v4_ref):
        drifted &= set(_changed(base, main_ref))
    return sorted(drifted)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["report", "guard"])
    parser.add_argument("--main-ref", default="origin/main")
    parser.add_argument("--v4-ref", default="HEAD")
    args = parser.parse_args(argv)

    try:
        paths = drifted_paths(args.main_ref, args.v4_ref)
    except RuntimeError as exc:
        print(f"::error::ENC-ISS-927 drift check: {exc}", file=sys.stderr)
        return 1

    if args.mode == "report":
        for path in paths:
            print(path)
        return 0

    deployable = [p for p in paths if p.startswith(DEPLOYABLE_PATH_PREFIXES)]
    if deployable:
        print(
            f"::error::ENC-ISS-927: {args.main_ref} has {len(deployable)} deployable change(s) "
            f"that {args.v4_ref} lacks, so this deploy would roll gamma back. Merge the open "
            "'main -> v4/main' sync PR with a merge commit; that merge deploys gamma. Paths:"
        )
        for path in deployable:
            print(f"  {path}")
        return 1
    print(f"OK: {args.v4_ref} has every deployable change on {args.main_ref}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
