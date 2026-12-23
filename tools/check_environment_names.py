#!/usr/bin/env python3
"""Environment-name guard (ENC-TSK-T84): the GitHub environments are prod and gamma.

The pipeline used to call them v3-prod, v4-gamma (and a never-used v4-prod). This guard fails on any tracked text file that
still carries one of the old spellings, unless tools/environment_names_allowlist.json lists it with a reason. An allow-list
entry is {"path": <exact path or fnmatch glob>, "contains": <literal that must appear on the line>, "reason": <why>}; an
entry that matches nothing, or has no reason, fails too (a stale allow-list is how a guard stops meaning anything).

Forbidden spellings: v3-prod, v4-gamma, v4-prod (not v3-production), the CamelCase forms V3Prod, V4Gamma, V4Prod, and the
underscore forms v3_prod, v4_gamma, v4_prod.
Exit 0 = clean, 1 = violations, 2 = could not run.
"""
from __future__ import annotations

import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
ALLOWLIST_PATH = "tools/environment_names_allowlist.json"
# The guard, its test and the allow-list name the forbidden spellings by necessity; they are the only files not scanned.
SELF_FILES = ("tools/check_environment_names.py", "tools/test_check_environment_names.py", ALLOWLIST_PATH)
FORBIDDEN = re.compile(r"v3-prod(?!uction)|v4-gamma|v4-prod|V3Prod|V4Gamma|V4Prod|v3_prod(?!uction)|v4_gamma|v4_prod")


def tracked_files(root: Path) -> List[str]:
    out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True).stdout
    return [f for f in out.split("\n") if f and f not in SELF_FILES]


def hits(root: Path, files: List[str]) -> List[Tuple[str, int, str]]:
    found = []
    for rel in files:
        try:
            text = (root / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable
        for n, line in enumerate(text.split("\n"), 1):
            if FORBIDDEN.search(line):
                found.append((rel, n, line))
    return found


def load_allowlist(root: Path) -> List[Dict[str, str]]:
    data = json.loads((root / ALLOWLIST_PATH).read_text())
    entries = data.get("entries")
    if not isinstance(entries, list):
        raise ValueError(f"{ALLOWLIST_PATH}: no 'entries' list")
    return entries


def evaluate(found, entries) -> Tuple[List[str], Dict[int, int]]:
    """Return (violations, use counts per entry index)."""
    problems: List[str] = []
    used: Dict[int, int] = {i: 0 for i in range(len(entries))}
    for i, e in enumerate(entries):
        if not all(isinstance(e.get(k), str) and e.get(k).strip() for k in ("path", "contains", "reason")):
            problems.append(f"allow-list entry {i} needs non-empty path, contains and reason: {e}")
    for rel, n, line in found:
        for i, e in enumerate(entries):
            if (fnmatch.fnmatchcase(rel, str(e.get("path", ""))) and str(e.get("contains", "")) in line
                    and str(e.get("reason", "")).strip()):
                used[i] += 1
                break
        else:
            problems.append(f"{rel}:{n}: old environment name outside the allow-list: {line.strip()[:140]}")
    for i, e in enumerate(entries):
        if used[i] == 0:
            problems.append(f"allow-list entry {i} matches nothing (stale): path={e.get('path')!r} contains={e.get('contains')!r}")
    return problems, used


def main(argv=None) -> int:
    try:
        entries = load_allowlist(ROOT)
        found = hits(ROOT, tracked_files(ROOT))
        problems, used = evaluate(found, entries)
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] environment-name guard could not run: {exc}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"[FAIL] {p}")
    allowed = sum(used.values())
    if problems:
        print(f"[ERROR] environment-name guard: {len(problems)} problem(s); {allowed} allow-listed hit(s) in {len(entries)} entries")
        return 1
    print(f"[SUCCESS] environment-name guard: no old environment name outside the allow-list ({allowed} allow-listed hit(s) in {len(entries)} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
