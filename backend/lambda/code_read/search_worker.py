"""search_worker.py -- the bounded search subprocess.

ENC-TSK-T64-0D (BRD DOC-DAA271DB76AF section 5.3). The parent starts this with a minimal
environment (no key, no AWS value) and a hard time bound, kills it when the bound passes,
and keeps whatever matches already arrived. A regular expression cannot be interrupted
from inside the interpreter, which is why the search is not run in the handler's process.

stdin: one JSON request. stdout: JSON lines, each one of
  {"m": {"path", "line", "text", "before": [...], "after": [...]}}   a match (first max_results only)
  {"p": count, "f": files}                                           progress, about every 0.2 s
  {"done": true, "count": n, "count_exact": bool, "files": k}        the end
  {"error": "pattern_invalid"}                                       the pattern did not compile
"""

from __future__ import annotations

import json
import os
import re
import sys
import time

from reads import BINARY_SNIFF_BYTES, glob_to_regex, is_binary_bytes


def _emit(obj) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> int:
    req = json.loads(sys.stdin.read())
    root = req["root"]
    pattern = req["pattern"]
    max_results = int(req["max_results"])
    count_bound = int(req["count_bound"])
    context = int(req["context_lines"])
    line_max = int(req["line_max"])
    text_max = int(req["text_max"])
    file_max = int(req["file_max_bytes"])
    glob_rx = glob_to_regex(req["path_glob"]) if req.get("path_glob") else None
    if req["regex"]:
        try:
            rx = re.compile(pattern)
        except re.error:
            _emit({"error": "pattern_invalid"})
            return 0
        hit = lambda s: rx.search(s) is not None  # noqa: E731
    else:
        hit = lambda s: pattern in s  # noqa: E731

    count = emitted = files = 0
    last_progress = time.monotonic()
    exact = True
    stack = [root]
    paths = []
    while stack:  # a sorted walk that never follows a link
        directory = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        subdirs = []
        for e in entries:
            if e.is_symlink():
                continue
            if e.is_dir(follow_symlinks=False):
                subdirs.append(e.path)
            else:
                paths.append(e.path)
        stack.extend(reversed(subdirs))
    paths.sort()

    for path in paths:
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if glob_rx is not None and not glob_rx.match(rel):
            continue
        try:
            if os.path.getsize(path) > file_max:
                continue
            with open(path, "rb") as fh:
                head = fh.read(BINARY_SNIFF_BYTES)
                if is_binary_bytes(head):
                    continue
                fh.seek(0)
                lines = [ln.decode("utf-8", "replace").rstrip("\r\n") for ln in fh]
        except OSError:
            continue
        files += 1
        for idx, line in enumerate(lines):
            if hit(line[:line_max]):
                count += 1
                if emitted < max_results:
                    emitted += 1
                    _emit({"m": {
                        "path": rel, "line": idx + 1, "text": line[:text_max],
                        "before": [s[:text_max] for s in lines[max(0, idx - context):idx]] if context else [],
                        "after": [s[:text_max] for s in lines[idx + 1:idx + 1 + context]] if context else [],
                    }})
                if count >= count_bound:
                    exact = False
                    break
            now = time.monotonic()
            if now - last_progress >= 0.2:
                _emit({"p": count, "f": files})
                last_progress = now
        if not exact:
            break
    _emit({"done": True, "count": count, "count_exact": exact, "files": files})
    return 0


if __name__ == "__main__":
    sys.exit(main())
