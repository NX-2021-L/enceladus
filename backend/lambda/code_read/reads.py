"""reads.py -- the three reads over an unpacked snapshot: tree, get and the search request.

ENC-TSK-T64-0D (BRD DOC-DAA271DB76AF section 5.3). Pure of AWS and of the network: it
works on a directory that ``snapshot.py`` unpacked, and every limit of the BRD lives here
as a named constant so a test can pin it.
"""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Dict, List, Optional

MAX_LINES = 400  # code.get: at most 400 lines ...
MAX_BYTES = 64 * 1024  # ... or 64 KB a call
READ_FILE_MAX_BYTES = 20 * 1024 * 1024  # a file over this is not read through code.get
TREE_DEPTH_CAP = 4
TREE_MAX_ENTRIES = 2000
SEARCH_DEFAULT_RESULTS = 50
SEARCH_MAX_RESULTS = 200
SEARCH_COUNT_BOUND = 1000  # the exact count stops here and says so
SEARCH_CONTEXT_MAX = 5
SEARCH_PATTERN_MAX = 500
SEARCH_FILE_MAX_BYTES = 2 * 1024 * 1024  # a larger file is skipped by search, never partly read
SEARCH_LINE_MAX = 2000  # a line is matched on its first 2000 characters
MATCH_TEXT_MAX = 400  # a returned match line is cut here
PATH_MAX = 1024
BINARY_SNIFF_BYTES = 8192


class ReadError(Exception):
    """A refusal with a stable code and the HTTP status to return (BRD 5.3 errors)."""

    def __init__(self, status: int, code: str, message: str, **details: Any):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details


def _int_arg(value: Any, name: str, *, minimum: int, maximum: Optional[int] = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ReadError(400, "INVALID_INPUT", f"{name} must be an integer")
    if value < minimum or (maximum is not None and value > maximum):
        bound = f"between {minimum} and {maximum}" if maximum is not None else f"at least {minimum}"
        raise ReadError(400, "INVALID_INPUT", f"{name} must be {bound}")
    return value


def normalize_rel_path(raw: Any) -> List[str]:
    """Split a caller path into safe parts. Refuses absolute paths, parent references and NUL."""
    if raw is None:
        return []
    if not isinstance(raw, str):
        raise ReadError(400, "INVALID_INPUT", "path must be a string")
    if len(raw) > PATH_MAX or "\x00" in raw:
        raise ReadError(400, "INVALID_INPUT", "path is too long or holds a NUL byte")
    if raw.startswith("/"):
        raise ReadError(400, "INVALID_INPUT", "path must be relative to the repo root")
    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ReadError(400, "INVALID_INPUT", "path must not hold a parent reference")
    return parts


def resolve(root: str, parts: List[str]) -> str:
    """Absolute path of ``parts`` under ``root``; PATH_NOT_FOUND when absent, link or off-root."""
    real_root = os.path.realpath(root)
    path = os.path.join(real_root, *parts) if parts else real_root
    shown = "/".join(parts) or "."
    if os.path.islink(path) or not os.path.lexists(path):
        raise ReadError(404, "PATH_NOT_FOUND", f"'{shown}' was not found in this snapshot")
    if os.path.commonpath([os.path.realpath(path), real_root]) != real_root:
        raise ReadError(404, "PATH_NOT_FOUND", f"'{shown}' was not found in this snapshot")
    return path


def is_binary_bytes(head: bytes) -> bool:
    return b"\x00" in head


def _is_binary_file(path: str) -> bool:
    with open(path, "rb") as fh:
        return is_binary_bytes(fh.read(BINARY_SNIFF_BYTES))


def _link_refusal(shown: str) -> "ReadError":
    return ReadError(422, "LINK_NOT_READABLE", f"'{shown}' is a link; links are not read or followed", type="link")


def _children_links(links: Optional[List[str]]) -> Dict[str, List[str]]:
    by_parent: Dict[str, List[str]] = {}
    for p in links or []:
        parent, _, name = p.rpartition("/")
        by_parent.setdefault(parent, []).append(name)
    return by_parent


def tree(root: str, args: Dict[str, Any], links: Optional[List[str]] = None) -> Dict[str, Any]:
    parts = normalize_rel_path(args.get("path"))
    link_paths = set(links or [])
    if "/".join(parts) in link_paths:
        raise _link_refusal("/".join(parts))
    link_children = _children_links(links)
    depth_in = args.get("depth")
    depth = 1 if depth_in is None else _int_arg(depth_in, "depth", minimum=1)
    capped = depth > TREE_DEPTH_CAP
    depth = min(depth, TREE_DEPTH_CAP)
    base = resolve(root, parts)
    shown = "/".join(parts)
    entries: List[Dict[str, Any]] = []
    truncated = False

    if not os.path.isdir(base):
        return {"path": shown, "depth": 0, "entries": [
            {"path": shown, "name": parts[-1] if parts else "", "type": "file", "size": os.path.getsize(base)}],
            "truncated": False, "depth_capped": False}

    def walk(directory: str, rel: str, level: int) -> None:
        nonlocal truncated
        try:
            with os.scandir(directory) as it:
                children = sorted(it, key=lambda e: (not e.is_dir(follow_symlinks=False), e.name))
        except OSError:
            return
        items = [(c.name, c) for c in children if not c.is_symlink()]
        items += [(lname, None) for lname in link_children.get(rel, [])]  # skipped links, listed, never followed
        items.sort(key=lambda t: (t[1] is None or not t[1].is_dir(follow_symlinks=False), t[0]))
        for name, child in items:
            if len(entries) >= TREE_MAX_ENTRIES:
                truncated = True
                return
            child_rel = f"{rel}/{name}" if rel else name
            if child is None:
                entries.append({"path": child_rel, "name": name, "type": "link"})
            elif child.is_dir(follow_symlinks=False):
                entries.append({"path": child_rel, "name": name, "type": "dir"})
                if level < depth:
                    walk(child.path, child_rel, level + 1)
                    if truncated:
                        return
            else:
                entries.append({"path": child_rel, "name": name, "type": "file",
                                "size": child.stat(follow_symlinks=False).st_size})

    walk(base, shown, 1)
    return {"path": shown, "depth": depth, "depth_capped": capped, "entries": entries, "truncated": truncated}


def get_file(root: str, args: Dict[str, Any], links: Optional[List[str]] = None) -> Dict[str, Any]:
    parts = normalize_rel_path(args.get("path"))
    if not parts:
        raise ReadError(400, "INVALID_INPUT", "path is required")
    if "/".join(parts) in set(links or []):
        raise _link_refusal("/".join(parts))
    start = 1 if args.get("line_start") is None else _int_arg(args["line_start"], "line_start", minimum=1)
    end_in = args.get("line_end")
    explicit_end = end_in is not None
    end = None
    if explicit_end:
        end = _int_arg(end_in, "line_end", minimum=start)
        if end - start + 1 > MAX_LINES:
            raise ReadError(413, "RANGE_TOO_LARGE", f"a range is at most {MAX_LINES} lines; ask for line_start to line_end within that",
                            max_lines=MAX_LINES, max_bytes=MAX_BYTES)
    path = resolve(root, parts)
    shown = "/".join(parts)
    if os.path.isdir(path):
        raise ReadError(400, "INVALID_INPUT", f"'{shown}' is a directory; use code.tree")
    size = os.path.getsize(path)
    if _is_binary_file(path):
        raise ReadError(415, "BINARY_FILE", f"'{shown}' is a binary file; only its type and size are returned",
                        type="binary", size=size)
    if size > READ_FILE_MAX_BYTES:
        raise ReadError(413, "RANGE_TOO_LARGE", f"'{shown}' is over {READ_FILE_MAX_BYTES} bytes and is not read whole",
                        size=size, max_bytes=MAX_BYTES)

    limit_end = end if explicit_end else start + MAX_LINES - 1
    sha = hashlib.sha1(b"blob %d\x00" % size)
    chunks: List[bytes] = []
    used = 0
    total = 0
    last_taken = start - 1
    byte_cut = False
    with open(path, "rb") as fh:
        for raw in fh:
            total += 1
            sha.update(raw)
            if total < start or total > limit_end or byte_cut:
                continue
            if used + len(raw) > MAX_BYTES:
                if explicit_end:
                    raise ReadError(413, "RANGE_TOO_LARGE", f"the range holds more than {MAX_BYTES} bytes; ask for fewer lines",
                                    max_lines=MAX_LINES, max_bytes=MAX_BYTES)
                byte_cut = True
                if used == 0:  # one line larger than the bound: take its first 64 KB and say so
                    chunks.append(raw[:MAX_BYTES])
                    used = MAX_BYTES
                    last_taken = total
                continue
            chunks.append(raw)
            used += len(raw)
            last_taken = total
    if start > max(total, 1):
        raise ReadError(400, "INVALID_INPUT", f"line_start {start} is past the end of the file ({total} lines)", total_lines=total)
    truncated = byte_cut or (not explicit_end and total > limit_end)
    out: Dict[str, Any] = {
        "path": shown,
        "text": b"".join(chunks).decode("utf-8", "replace"),
        "line_start": start,
        "line_end": last_taken,
        "total_lines": total,
        "blob_id": sha.hexdigest(),
        "size": size,
        "truncated": truncated,
    }
    if truncated and last_taken < total:
        out["next_line_start"] = last_taken + 1
    return out


def glob_to_regex(glob: str) -> "re.Pattern[str]":
    """A path glob: ``**`` crosses directories, ``*`` and ``?`` do not. No slash means any basename."""
    out = []
    i = 0
    while i < len(glob):
        c = glob[i]
        if c == "*":
            if glob[i:i + 3] == "**/":
                out.append("(?:.*/)?")
                i += 3
                continue
            if glob[i:i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(c))
        i += 1
    body = "".join(out)
    if "/" not in glob:
        body = "(?:.*/)?" + body
    return re.compile("^" + body + "$")


def validate_search(args: Dict[str, Any]) -> Dict[str, Any]:
    """Check a code.search request and return the request the worker takes. Raises ReadError."""
    pattern = args.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        raise ReadError(400, "INVALID_INPUT", "pattern is required")
    if len(pattern) > SEARCH_PATTERN_MAX or "\x00" in pattern:
        raise ReadError(422, "PATTERN_INVALID", f"a pattern is at most {SEARCH_PATTERN_MAX} characters and holds no NUL byte")
    use_regex = args.get("regex", False)
    if not isinstance(use_regex, bool):
        raise ReadError(400, "INVALID_INPUT", "regex must be true or false")
    if use_regex:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ReadError(422, "PATTERN_INVALID", f"the pattern is not a valid regular expression: {exc}")
    glob = args.get("path_glob")
    if glob is not None:
        if not isinstance(glob, str) or not glob or len(glob) > 300:
            raise ReadError(400, "INVALID_INPUT", "path_glob must be a non-empty string of at most 300 characters")
    ctx_in = args.get("context_lines")
    context = 0 if ctx_in is None else _int_arg(ctx_in, "context_lines", minimum=0, maximum=SEARCH_CONTEXT_MAX)
    max_in = args.get("max_results")
    max_results = SEARCH_DEFAULT_RESULTS if max_in is None else _int_arg(max_in, "max_results", minimum=1, maximum=SEARCH_MAX_RESULTS)
    return {
        "pattern": pattern, "regex": use_regex, "path_glob": glob, "context_lines": context,
        "max_results": max_results, "count_bound": SEARCH_COUNT_BOUND,
        "file_max_bytes": SEARCH_FILE_MAX_BYTES, "line_max": SEARCH_LINE_MAX, "text_max": MATCH_TEXT_MAX,
    }
