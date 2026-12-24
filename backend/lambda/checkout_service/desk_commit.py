"""desk_commit.py -- github.commit.create: a commit through the MCP for a session with no host credential.

ENC-TSK-T66-0O (ENC-PLN-109 lane C; io's requirement: everything an agent does with ids, CCI, PR, merge and reads,
from task creation to close, is supported through the MCP). BRD DOC-DAA271DB76AF section 3.2 refused a commit
through the service until io asked for it; this is that ask. The module sits beside desk_writes.py and reuses its
caller checks, its refusal type and its GitHub client, so no IAM grant, function, table or cost is added.

What it does, with GitHub's Git Data API (blobs, trees, commits, refs), never the contents API and never a push:

1. the caller checks of the pull request verbs (a server-minted session with a valid Session Claim ID that holds the
   checkout on the task; the repo registered and writable; the delivery lease on a repo that needs it), then the
   task must be where a commit belongs: coding-complete (the Commit Approval ID exists) or, to re-commit, committed
   or pr, and the task's arc must use GitHub;
2. the branch must be ``agent/*``. ``base_sha`` must be the branch's current tip; for a branch that does not exist
   yet it must be a commit on the repo's working branch. The ref is only ever created, or moved forward with
   ``force: false``: if it moved, nothing changes and the answer is HEAD_MOVED;
3. a new tree is built on the tree of ``base_sha`` (text files inline, binary files as blobs, existing modes kept),
   then a commit with ``base_sha`` as its one parent, then the ref. The commit sha comes back for
   ``checkout.advance committed``.

Refused before any GitHub call (the answer names the path, never the match): a branch that is not agent/*, a bad
sha, a path under .github/workflows, an absolute path, a ``..`` segment, any ``.git`` segment, content matching the
repo's own secret patterns (tools/secrets_guard.sh), and anything over the limits below. The token is
``contents: write`` on the one repo and nothing else, so GitHub itself refuses a workflow change too.

``revert_of`` (40 hex) replaces ``files``: the service builds the inverse of that one commit (a merge commit against
its first parent) on ``base_sha``, only where every path the commit touched still holds, at ``base_sha``, exactly what
the commit left. Otherwise REVERT_CONFLICT lists the paths and the agent sends the files itself.

No content is ever logged or returned: the audit line on the task carries ids and counts only.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

import desk_writes as _dw
import transition_type_matrix as _ttm

logger = logging.getLogger(__name__)

PERMISSIONS: Mapping[str, str] = {"contents": "write"}  # never workflows, never pull_requests

# ---------------------------------------------------------------------------------------------------------------
# Limits. They come from what the pieces in between really carry, and they are named in every refusal and in the
# action's description (tools/enceladus-mcp-server/mcp_server/desk_write.py):
#   * the MCP function and API Gateway (HTTP API) integration answer within 30 s, the MCP client waits 26 s, and a
#     Lambda request is 6 MiB of JSON. 2 MiB of file bytes becomes about 2.7 MiB as base64 and a little more with
#     JSON escaping, which leaves room for the other arguments;
#   * every binary file is one GitHub call, every directory level of an existing path is one read.
# ---------------------------------------------------------------------------------------------------------------
MAX_FILES = 50
MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_MESSAGE_CHARS = 8000
MAX_PATH_CHARS = 240
MAX_REVERT_PATHS = 200
DEADLINE_SECONDS = 20.0  # the function times out at 30 s and a GitHub call may take 10: leave room for the last two writes
LIMITS_TEXT = (
    f"at most {MAX_FILES} files per call, {MAX_FILE_BYTES // 1024} KiB per file and {MAX_TOTAL_BYTES // (1024 * 1024)} MiB "
    f"in all (decoded bytes); a revert may touch at most {MAX_REVERT_PATHS} paths; commit several times for more"
)

#: The repo's own secret patterns: the PATTERN line of tools/secrets_guard.sh, as the shell expands it. A test
#: reads that file and asserts this string is identical, so the two cannot drift apart.
SECRET_PATTERN = (
    r"(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|-----BEGIN (RSA|OPENSSH|EC|DSA|PRIVATE KEY)-----|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{35}|sk_(live|test)_[0-9A-Za-z]{16,}"
    r"|api[_-]?key\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]|secret[_-]?key\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"
    r"|authorization:\s*bearer\s+[A-Za-z0-9._\-]+)"
)
_SECRET_RE = re.compile(SECRET_PATTERN)  # case-sensitive, exactly as the shell guard reads it

BRANCH_RE = re.compile(r"^agent/[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$")
MODES = ("100644", "100755")
COMMIT_STATES = ("coding-complete", "committed", "pr")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_FILE_KEYS = frozenset({"path", "content", "content_base64", "delete", "mode"})

AGENT_BRANCH_RULE = (
    "A commit through the desk goes to an agent/* branch only (BRD DOC-DAA271DB76AF 3.2): never to the working branch "
    "or production. Name the branch agent/<task id in lower case>-<slug>."
)


# The desk's Deps stays as lane A defines it (its ``log`` field writes the audit line). The one extra, a clock that tests
# replace, is an optional attribute read with getattr.
def _clock_of(deps: Any) -> Callable[[], float]:
    return getattr(deps, "clock", None) or time.monotonic


# ---------------------------------------------------------------------------------------------------------------
# The request, checked without a single call
# ---------------------------------------------------------------------------------------------------------------


@dataclass
class FileOp:
    path: str
    mode: Optional[str]  # None: keep the existing mode, 100644 for a new file
    delete: bool = False
    text: Optional[str] = None
    raw: Optional[bytes] = None  # binary content (decoded)
    size: int = 0


@dataclass
class Request:
    branch: str
    base_sha: str
    message: Optional[str]
    files: List[FileOp]
    revert_of: Optional[str]
    total_bytes: int = 0


def _fail(status: int, code: str, message: str, **details: Any) -> "_dw.DeskWriteError":
    return _dw.DeskWriteError(status, code, message, **details)


def _check_path(path: Any, index: int) -> str:
    if not isinstance(path, str) or not path:
        raise _fail(400, "INVALID_INPUT", f"files[{index}].path is required and must be a non-empty string")
    if len(path) > MAX_PATH_CHARS:
        raise _fail(400, "PATH_INVALID", f"a path is longer than {MAX_PATH_CHARS} characters", path=path[:80] + "...")
    if _CTRL_RE.search(path) or "\\" in path:
        raise _fail(400, "PATH_INVALID", f"files[{index}].path holds a control character or a backslash", path=_CTRL_RE.sub("?", path)[:120])
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        raise _fail(400, "PATH_INVALID", "an absolute path is refused: paths are relative to the repo root", path=path)
    parts = path.split("/")
    if any(p == "" for p in parts):
        raise _fail(400, "PATH_INVALID", "a path may not hold an empty segment (a doubled or trailing slash)", path=path)
    if any(p in (".", "..") for p in parts):
        raise _fail(400, "PATH_INVALID", "a '.' or '..' segment is refused", path=path)
    if any(p.lower() == ".git" for p in parts):
        raise _fail(400, "PATH_INVALID", "a .git segment is refused", path=path)
    if len(parts) >= 2 and parts[0].lower() == ".github" and parts[1].lower() == "workflows":
        raise _workflow_refusal(path)
    return path


def _workflow_refusal(path: str) -> "_dw.DeskWriteError":
    return _fail(
        403,
        "WORKFLOW_PATH_REFUSED",
        "a path under .github/workflows is refused: the gates are io's alone and the desk's token has no workflows "
        "permission, by design. A human commits workflow changes.",
        path=path,
    )


def _secret_in(data: str) -> bool:
    return bool(_SECRET_RE.search(data))


def parse_request(body: Mapping[str, Any]) -> Request:
    """Every input refusal, in order, before any call. Raises DeskWriteError."""
    branch = body.get("branch")
    if not isinstance(branch, str) or not branch.strip():
        raise _fail(400, "INVALID_INPUT", "branch is required (an agent/* branch name)")
    if not branch.startswith("agent/"):
        raise _fail(403, "BRANCH_NOT_ALLOWED", AGENT_BRANCH_RULE, branch=branch[:120])
    if len(branch) > 160 or not BRANCH_RE.match(branch) or ".." in branch or branch.endswith(".lock") or branch.endswith("."):
        raise _fail(400, "INVALID_INPUT", "branch is not a valid agent/* name (letters, digits, '.', '_', '-' and '/' between non-empty segments)", branch=branch[:120])

    base_sha = body.get("base_sha")
    if not isinstance(base_sha, str) or not _dw.SHA_RE.match(base_sha):
        raise _fail(400, "INVALID_INPUT", "base_sha is required: 40 lowercase hex characters, the branch's current tip (or a working-branch commit for a new branch)")

    files_in = body.get("files")
    revert_of = body.get("revert_of")
    message = body.get("message")
    if files_in is not None and revert_of is not None:
        raise _fail(400, "INVALID_INPUT", "send files or revert_of, not both")
    if files_in is None and revert_of is None:
        raise _fail(400, "INVALID_INPUT", "send files (the change) or revert_of (a commit to invert)")

    if message is not None:
        if not isinstance(message, str) or not message.strip() or "\x00" in message:
            raise _fail(400, "INVALID_INPUT", "message must be a non-empty string without NUL")
        if len(message) > MAX_MESSAGE_CHARS:
            raise _fail(400, "MESSAGE_TOO_LONG", f"the commit message is over {MAX_MESSAGE_CHARS} characters")
        if _secret_in(message):
            raise _fail(
                422, "SECRET_PATTERN_REFUSED",
                "the commit message matches one of the repo's secret patterns (tools/secrets_guard.sh), so nothing was written. "
                "Remove the value from the message.",
                field="message",
            )
    elif revert_of is None:
        raise _fail(400, "INVALID_INPUT", "message is required")

    if revert_of is not None:
        if not isinstance(revert_of, str) or not _dw.SHA_RE.match(revert_of):
            raise _fail(400, "INVALID_INPUT", "revert_of must be 40 lowercase hex characters (the commit to invert)")
        return Request(branch=branch, base_sha=base_sha, message=message, files=[], revert_of=revert_of)

    if not isinstance(files_in, list) or not files_in:
        raise _fail(400, "INVALID_INPUT", "files must be a non-empty list of {path, content | content_base64 | delete: true, mode?}")
    if len(files_in) > MAX_FILES:
        raise _fail(413, "TOO_MANY_FILES", f"{len(files_in)} files is over the limit: {LIMITS_TEXT}", files=len(files_in), limit=MAX_FILES)

    ops: List[FileOp] = []
    seen: Dict[str, int] = {}
    total = 0
    for i, f in enumerate(files_in):
        if not isinstance(f, dict):
            raise _fail(400, "INVALID_INPUT", f"files[{i}] must be an object")
        unknown = sorted(set(f) - _FILE_KEYS)
        if unknown:
            raise _fail(400, "INVALID_INPUT", f"files[{i}] has unknown keys {unknown}; accepted: path, content, content_base64, delete, mode")
        path = _check_path(f.get("path"), i)
        given = [k for k in ("content", "content_base64") if f.get(k) is not None] + (["delete"] if f.get("delete") is not None else [])
        if len(given) != 1:
            raise _fail(400, "INVALID_INPUT", "each file needs exactly one of content, content_base64 or delete: true", path=path)
        mode = f.get("mode")
        if mode is not None and mode not in MODES:
            raise _fail(400, "INVALID_INPUT", f"mode must be one of {list(MODES)}; symlinks and submodules are not written by the desk", path=path)
        key = path
        if key in seen:
            raise _fail(400, "INVALID_INPUT", "a path appears twice in files", path=path)
        seen[key] = i
        if f.get("delete") is not None:
            if f.get("delete") is not True or mode is not None:
                raise _fail(400, "INVALID_INPUT", "delete must be true and takes no mode", path=path)
            ops.append(FileOp(path=path, mode=None, delete=True))
            continue
        if f.get("content") is not None:
            text = f["content"]
            if not isinstance(text, str):
                raise _fail(400, "INVALID_INPUT", "content must be a string; use content_base64 for binary", path=path)
            try:
                size = len(text.encode("utf-8"))
            except UnicodeEncodeError:
                raise _fail(400, "INVALID_INPUT", "content is not valid UTF-8 text; use content_base64", path=path)
            if "\x00" in text:
                raise _fail(400, "INVALID_INPUT", "content holds a NUL; use content_base64 for binary", path=path)
            op = FileOp(path=path, mode=mode, text=text, size=size)
            scan = text
        else:
            b64 = f["content_base64"]
            if not isinstance(b64, str):
                raise _fail(400, "INVALID_INPUT", "content_base64 must be a base64 string", path=path)
            try:
                raw = base64.b64decode(b64, validate=True)
            except (binascii.Error, ValueError):
                raise _fail(400, "INVALID_INPUT", "content_base64 is not valid base64", path=path)
            op = FileOp(path=path, mode=mode, raw=raw, size=len(raw))
            scan = raw.decode("latin-1")
        if op.size > MAX_FILE_BYTES:
            raise _fail(413, "FILE_TOO_LARGE", f"a file is {op.size} bytes, over the limit: {LIMITS_TEXT}", path=path, size=op.size, limit=MAX_FILE_BYTES)
        total += op.size
        if total > MAX_TOTAL_BYTES:
            raise _fail(413, "REQUEST_TOO_LARGE", f"the files are over {MAX_TOTAL_BYTES} bytes in all: {LIMITS_TEXT}", limit=MAX_TOTAL_BYTES)
        if _secret_in(scan):
            raise _fail(
                422, "SECRET_PATTERN_REFUSED",
                "a file matches one of the repo's secret patterns (tools/secrets_guard.sh), so nothing was written. "
                "Remove the value and refer to it by name or from the environment.",
                path=path,
            )
        ops.append(op)
    # a path that is a directory of another path in the same call
    paths = sorted(seen)
    for a in paths:
        prefix = a + "/"
        clash = next((b for b in paths if b.startswith(prefix)), None)
        if clash:
            raise _fail(400, "INVALID_INPUT", "a path is both a file and the directory of another path in this call", path=a)
    return Request(branch=branch, base_sha=base_sha, message=message, files=ops, revert_of=None, total_bytes=total)


# ---------------------------------------------------------------------------------------------------------------
# GitHub, through the desk's one client: a token for this repo with contents write and nothing else
# ---------------------------------------------------------------------------------------------------------------


class _Gh:
    def __init__(self, deps: Any, caller: "_dw.Caller", deadline: float):
        self.deps = deps
        self.caller = caller
        self.deadline = deadline
        self.now = _clock_of(deps)
        self.calls = 0

    def check_time(self) -> None:
        if self.now() > self.deadline:
            raise _fail(
                504, "DEADLINE_EXCEEDED",
                f"the call ran out of its {int(DEADLINE_SECONDS)} second budget before it changed anything on the branch; "
                "send fewer or smaller files",
            )

    def __call__(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Tuple[int, Any]:
        self.calls += 1
        return self.deps.gh(method, f"/repos/{self.caller.repo}{path}", dict(PERMISSIONS), body)

    def ok(self, method: str, path: str, what: str, body: Optional[Dict[str, Any]] = None, ok: Tuple[int, ...] = (200,)) -> Any:
        status, data = self(method, path, body)
        if status in ok:
            return data
        raise _dw._map_github_error(status, data, what)


def _ref_path(branch: str) -> str:
    return urllib.parse.quote(branch, safe="/")


def _commit_tree(gh: _Gh, sha: str, what: str) -> Tuple[str, List[str]]:
    status, data = gh("GET", f"/git/commits/{sha}")
    if status == 404 or (status == 422 and isinstance(data, dict)):
        raise _fail(422, "BASE_NOT_FOUND", f"{what} {sha[:12]} is not a commit of {gh.caller.repo}", sha=sha)
    data = _dw._expect_ok(status, data, f"the commit {sha[:12]}")
    tree = str(((data or {}).get("tree") or {}).get("sha") or "")
    parents = [str(p.get("sha")) for p in ((data or {}).get("parents") or []) if isinstance(p, dict)]
    if not _dw.SHA_RE.match(tree):
        raise _fail(502, "UPSTREAM_GITHUB", "GitHub did not return the commit's tree")
    return tree, parents


class _Trees:
    """Reads of trees, cached, one directory level per call. ``entry(root, path)`` is (mode, type, sha) or None."""

    def __init__(self, gh: _Gh):
        self.gh = gh
        self.cache: Dict[str, Dict[str, Tuple[str, str, str]]] = {}

    def listing(self, tree_sha: str) -> Dict[str, Tuple[str, str, str]]:
        if tree_sha not in self.cache:
            self.gh.check_time()
            data = self.gh.ok("GET", f"/git/trees/{tree_sha}", "a tree")
            if (data or {}).get("truncated"):
                raise _fail(422, "DIRECTORY_TOO_LARGE", "a directory of the repo is too large to read in full; the desk cannot place a file in it")
            self.cache[tree_sha] = {
                str(e.get("path")): (str(e.get("mode")), str(e.get("type")), str(e.get("sha")))
                for e in ((data or {}).get("tree") or []) if isinstance(e, dict)
            }
        return self.cache[tree_sha]

    def entry(self, root: str, path: str) -> Optional[Tuple[str, str, str]]:
        parts = path.split("/")
        tree = root
        for i, part in enumerate(parts):
            e = self.listing(tree).get(part)
            if e is None:
                return None
            if i == len(parts) - 1:
                return e
            if e[1] != "tree":
                return None  # a file sits where a directory would be: the path does not exist
            tree = e[2]
        return None

    def blocked_by_file(self, root: str, path: str) -> Optional[str]:
        """The first parent directory of ``path`` that is a file in this tree, if any."""
        parts = path.split("/")
        tree = root
        walked: List[str] = []
        for part in parts[:-1]:
            e = self.listing(tree).get(part)
            if e is None:
                return None
            walked.append(part)
            if e[1] != "tree":
                return "/".join(walked)
            tree = e[2]
        return None


# ---------------------------------------------------------------------------------------------------------------
# The ref: the branch tip and the working branch
# ---------------------------------------------------------------------------------------------------------------


def _branch_tip(gh: _Gh, branch: str) -> Optional[str]:
    status, data = gh("GET", f"/git/ref/heads/{_ref_path(branch)}")
    if status == 404:
        return None
    data = _dw._expect_ok(status, data, f"the branch {branch}")
    sha = str(((data or {}).get("object") or {}).get("sha") or "")
    if not _dw.SHA_RE.match(sha):
        raise _fail(502, "UPSTREAM_GITHUB", "GitHub did not return the branch tip")
    return sha


def _working_branch(deps: Any, caller: "_dw.Caller", gh: _Gh) -> str:
    working = str(caller.entry.get("default_ref") or "")
    if working:
        return working
    default_branch = _dw._repo_default_branch(deps, caller, PERMISSIONS)
    return default_branch


def _on_working_branch(gh: _Gh, working: str, sha: str) -> bool:
    """Is ``sha`` the tip of the working branch or one of its ancestors? compare working...sha is 'behind' or 'identical'."""
    status, data = gh("GET", f"/compare/{urllib.parse.quote(working, safe='/')}...{sha}?per_page=1")
    if status == 404 or status == 422:
        return False
    data = _dw._expect_ok(status, data, "the comparison with the working branch")
    return str((data or {}).get("status") or "") in ("behind", "identical")


# ---------------------------------------------------------------------------------------------------------------
# Building the tree
# ---------------------------------------------------------------------------------------------------------------


def _entries_for_files(gh: _Gh, trees: _Trees, base_tree: str, ops: List[FileOp]) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    missing: List[str] = []
    for op in ops:
        gh.check_time()
        existing = trees.entry(base_tree, op.path)
        if op.delete:
            if existing is None:
                missing.append(op.path)
                continue
            if existing[1] == "tree":
                raise _fail(422, "PATH_IS_DIRECTORY", "delete names a directory; delete its files one by one", path=op.path)
            if existing[0] == "160000":
                raise _fail(422, "PATH_NOT_A_FILE", "the path is a submodule; the desk does not change it", path=op.path)
            entries.append({"path": op.path, "mode": existing[0], "type": "blob", "sha": None})
            continue
        if existing is not None and existing[1] == "tree":
            raise _fail(422, "PATH_IS_DIRECTORY", "the path is a directory in the base commit", path=op.path)
        if existing is not None and existing[0] in ("120000", "160000"):
            raise _fail(422, "PATH_NOT_A_FILE", "the path is a symlink or a submodule in the base commit; the desk does not write it", path=op.path)
        blocker = trees.blocked_by_file(base_tree, op.path) if existing is None else None
        if blocker:
            raise _fail(422, "PATH_CONFLICT", "a parent of this path is a file in the base commit", path=op.path, parent=blocker)
        mode = op.mode or (existing[0] if existing is not None else "100644")
        if op.text is not None and op.text != "":
            entries.append({"path": op.path, "mode": mode, "type": "blob", "content": op.text})
            continue
        # binary, or an empty file (the tree API does not take empty inline content): a blob first
        gh.check_time()
        if op.raw is not None:
            blob_body = {"content": base64.b64encode(op.raw).decode("ascii"), "encoding": "base64"}
        else:
            blob_body = {"content": "", "encoding": "utf-8"}
        blob = gh.ok("POST", "/git/blobs", "a blob", blob_body, ok=(201,))
        sha = str((blob or {}).get("sha") or "")
        if not _dw.SHA_RE.match(sha):
            raise _fail(502, "UPSTREAM_GITHUB", "GitHub did not return the blob's sha")
        entries.append({"path": op.path, "mode": mode, "type": "blob", "sha": sha})
    if missing:
        raise _fail(422, "PATH_NOT_FOUND", "delete names path(s) that do not exist in the base commit", paths=sorted(missing)[:50], count=len(missing))
    return entries


def _entries_for_revert(gh: _Gh, trees: _Trees, base_tree: str, base_sha: str, revert_of: str) -> Tuple[List[Dict[str, Any]], int]:
    r_tree, parents = _commit_tree(gh, revert_of, "revert_of")
    if not parents:
        raise _fail(422, "REVERT_ROOT_COMMIT", "revert_of is a root commit and has no parent to restore", sha=revert_of)
    p_tree, _ = _commit_tree(gh, parents[0], "the first parent of revert_of")

    # the commit must be part of the branch's history, or the inverse means nothing
    if revert_of != base_sha:
        status, data = gh("GET", f"/compare/{revert_of}...{base_sha}?per_page=1")
        data = _dw._expect_ok(status, data, "the comparison of revert_of with base_sha")
        if str((data or {}).get("status") or "") not in ("ahead", "identical"):
            raise _fail(422, "REVERT_NOT_IN_HISTORY", "revert_of is not in the history of base_sha, so there is nothing to invert on this branch", sha=revert_of)

    touched: Set[str] = set()
    page = 1
    while True:
        gh.check_time()
        data = gh.ok("GET", f"/compare/{parents[0]}...{revert_of}?per_page=100&page={page}", "the commit's changed files")
        files = [f for f in ((data or {}).get("files") or []) if isinstance(f, dict)]
        for f in files:
            if f.get("filename"):
                touched.add(str(f["filename"]))
            if f.get("previous_filename"):
                touched.add(str(f["previous_filename"]))
        if len(touched) > MAX_REVERT_PATHS:
            raise _fail(413, "REVERT_TOO_LARGE", f"the commit touches more than {MAX_REVERT_PATHS} paths: {LIMITS_TEXT}", limit=MAX_REVERT_PATHS)
        if len(files) < 100 or page >= 4:
            break
        page += 1
    if not touched:
        raise _fail(422, "NOTHING_TO_REVERT", "the commit changes no file", sha=revert_of)
    for path in sorted(touched):  # a revert is refused on a workflow path exactly as a write is
        low = path.lower().split("/")
        if len(low) >= 2 and low[0] == ".github" and low[1] == "workflows":
            raise _workflow_refusal(path)
        if any(p == ".git" for p in low):
            raise _fail(400, "PATH_INVALID", "a .git segment is refused", path=path)

    entries: List[Dict[str, Any]] = []
    conflicts: List[str] = []
    for path in sorted(touched):
        gh.check_time()
        left = trees.entry(r_tree, path)      # what the commit left
        before = trees.entry(p_tree, path)    # what it replaced
        now = trees.entry(base_tree, path)    # what the branch holds now
        if left == before:
            continue
        if now != left:
            conflicts.append(path)
            continue
        if before is None:
            entries.append({"path": path, "mode": left[0] if left else "100644", "type": "blob", "sha": None})
        else:
            entries.append({"path": path, "mode": before[0], "type": before[1], "sha": before[2]})
    if conflicts:
        raise _fail(
            409, "REVERT_CONFLICT",
            f"{len(conflicts)} path(s) changed since that commit, so the inverse cannot be applied cleanly; "
            "send the files yourself (files) instead of revert_of. Nothing was written.",
            paths=conflicts[:50], count=len(conflicts),
        )
    if not entries:
        raise _fail(409, "NOTHING_TO_COMMIT", "the revert would change nothing: the branch already matches the commit's parent on every path it touched")
    return entries, len(entries)


# ---------------------------------------------------------------------------------------------------------------
# The verb
# ---------------------------------------------------------------------------------------------------------------


def _message_of(req: Request, task_id: str, provider: str) -> str:
    text = (req.message or f"Revert commit {req.revert_of}").rstrip()
    return f"{text}\n\nEnceladus-Task: {task_id}\nEnceladus-Session: {provider}\n"


def _branch_prefix(task_id: str) -> str:
    return "agent/" + task_id.strip().lower()


def _name_is_this_tasks(branch: str, task_id: str, task: Mapping[str, Any]) -> bool:
    """agent/<task id, lower case> then the end or '-'. A parent's id is a prefix of its children's, so a branch that
    belongs to one of the task's own children (by the task's subtask_ids) is not this task's."""
    prefix = _branch_prefix(task_id)
    if not (branch == prefix or branch.startswith(prefix + "-")):
        return False
    for child in task.get("subtask_ids") or []:
        c = _branch_prefix(str(child))
        if branch == c or branch.startswith(c + "-"):
            return False
    return True


def _branch_rule(task_id: str) -> str:
    return (
        f"A commit goes only to this task's own branch: name it {_branch_prefix(task_id)}-<slug> (or exactly "
        f"{_branch_prefix(task_id)}). An existing branch of another name is accepted only while its tip is this task's own commit."
    )


def _check_task_state(caller: "_dw.Caller", task_id: str) -> None:
    task = caller.task
    status = str(task.get("status") or "").lower()
    ttype = str(task.get("transition_type") or task.get("checkout_transition_type") or "")
    if not _ttm.uses_github_pr(ttype):
        raise _fail(
            409, "NOT_AT_COMMIT_STAGE",
            f"{task_id} uses the '{ttype or 'undeclared'}' arc, which has no commit step through GitHub", task_status=status,
        )
    if status not in COMMIT_STATES or not str(task.get("commit_approval_id") or "").strip():
        raise _fail(
            409, "NOT_AT_COMMIT_STAGE",
            f"{task_id} is '{status}'. A commit belongs after coding-complete (which issues the Commit Approval ID); "
            "advance the task to coding-complete first. To commit again after committed or pr, call this again and then "
            "advance to committed with the new commit sha.",
            task_status=status,
        )


def _state_after(op: FileOp) -> Optional[Tuple[Optional[str], str]]:
    """What the path is once ``op`` is committed: None when it is gone, else (mode or None, git blob sha)."""
    if op.delete:
        return None
    data = op.raw if op.raw is not None else (op.text or "").encode("utf-8")
    return op.mode, hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def _check_scope(deps: Any, gh: _Gh, project_id: str, task_id: str, req: Request,
                 after: Callable[[], Mapping[str, Optional[Tuple[Optional[str], str]]]]) -> None:
    """Refuse a commit with a path outside the task's component scope (ENC-TSK-U27-0D). Only in enforce."""
    check = getattr(deps, "scope_commit", None)
    if check is None:
        return
    started = gh.now()
    refused = check(project_id, task_id, gh.caller.task, gh.caller.entry, req.base_sha, after)
    gh.deadline += gh.now() - started  # its time is not the caller's: it must never cause a DEADLINE_EXCEEDED
    if refused:
        raise _fail(refused["status"], refused["code"], refused["message"], **refused["details"])


def commit_create(deps: Any, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    req = parse_request(body)  # no call yet
    caller = _dw.check_caller(deps, project_id, task_id, body)
    _check_task_state(caller, task_id)

    now = _clock_of(deps)
    gh = _Gh(deps, caller, now() + DEADLINE_SECONDS)
    trees = _Trees(gh)

    owned = _name_is_this_tasks(req.branch, task_id, caller.task)
    own_commit = str(caller.task.get("commit_sha") or "").lower()
    if not owned and not _dw.SHA_RE.match(own_commit):
        raise _fail(403, "BRANCH_NOT_THIS_TASKS", _branch_rule(task_id), branch=req.branch)
    tip = _branch_tip(gh, req.branch)
    if not owned and tip != own_commit:  # another name: only a branch that still ends at this task's own commit
        raise _fail(403, "BRANCH_NOT_THIS_TASKS", _branch_rule(task_id), branch=req.branch)
    created_branch = tip is None
    if tip is not None:
        if tip != req.base_sha:
            raise _fail(
                409, "HEAD_MOVED",
                f"the branch is at {tip[:12]}, not at base_sha {req.base_sha[:12]}; nothing was changed. "
                "Read the tip, rebuild your change on it and call again; the desk never forces a ref.",
                branch_tip=tip, base_sha=req.base_sha,
            )
    else:
        working = _working_branch(deps, caller, gh)
        if not _on_working_branch(gh, working, req.base_sha):
            raise _fail(
                422, "BASE_NOT_ON_WORKING_BRANCH",
                f"the branch does not exist yet, so base_sha must be a commit on the working branch ({working}); "
                f"{req.base_sha[:12]} is not.",
                working_branch=working, base_sha=req.base_sha,
            )

    base_tree, _ = _commit_tree(gh, req.base_sha, "base_sha")
    gh.check_time()
    # ENC-TSK-U27-0D (AT-6): the scope check comes before the first write to GitHub. _entries_for_files writes blobs,
    # so files are checked from the request; _entries_for_revert only reads, and is what names a revert's paths.
    if req.revert_of:
        entries, n_changed = _entries_for_revert(gh, trees, base_tree, req.base_sha, req.revert_of)
        _check_scope(
            deps, gh, project_id, task_id, req,
            lambda: {e["path"]: (e["mode"], e["sha"]) if e["sha"] else None for e in entries},
        )
    else:
        _check_scope(deps, gh, project_id, task_id, req, lambda: {op.path: _state_after(op) for op in req.files})
        entries = _entries_for_files(gh, trees, base_tree, req.files)
        n_changed = len(entries)

    gh.check_time()
    tree = gh.ok("POST", "/git/trees", "the tree", {"base_tree": base_tree, "tree": entries}, ok=(201,))
    tree_sha = str((tree or {}).get("sha") or "")
    if not _dw.SHA_RE.match(tree_sha):
        raise _fail(502, "UPSTREAM_GITHUB", "GitHub did not return the new tree's sha")
    if tree_sha == base_tree:
        raise _fail(409, "NOTHING_TO_COMMIT", "the change leaves every file exactly as it is in base_sha; no commit was made")

    gh.check_time()
    commit = gh.ok(
        "POST", "/git/commits", "the commit",
        {"message": _message_of(req, task_id, caller.provider), "tree": tree_sha, "parents": [req.base_sha]}, ok=(201,),
    )
    commit_sha = str((commit or {}).get("sha") or "")
    if not _dw.SHA_RE.match(commit_sha):
        raise _fail(502, "UPSTREAM_GITHUB", "GitHub did not return the new commit's sha")

    gh.check_time()
    _move_ref(gh, req, tip, commit_sha)

    audit_logged = _audit(deps, project_id, task_id, body, caller, req, commit_sha, n_changed)
    out = _dw._ok(
        "commit_create", caller,
        branch=req.branch, commit_sha=commit_sha, parent_sha=req.base_sha, tree_sha=tree_sha,
        created_branch=created_branch, changed=n_changed, audit_logged=audit_logged,
        next_step=f"checkout.advance {task_id} to committed with transition_evidence.commit_sha = {commit_sha}",
    )
    if req.revert_of:
        out["reverted"] = req.revert_of
    else:
        out["bytes"] = req.total_bytes
    return 200, out


def _move_ref(gh: _Gh, req: Request, tip: Optional[str], commit_sha: str) -> None:
    if tip is None:
        status, data = gh("POST", "/git/refs", {"ref": f"refs/heads/{req.branch}", "sha": commit_sha})
        ok = status == 201
        raced = status == 422
    else:
        status, data = gh("PATCH", f"/git/refs/heads/{_ref_path(req.branch)}", {"sha": commit_sha, "force": False})
        ok = status == 200
        raced = status in (409, 422)
    if ok:
        return
    if raced:
        new_tip = None
        try:
            new_tip = _branch_tip(gh, req.branch)
        except Exception:  # noqa: BLE001
            pass
        if new_tip == commit_sha:
            return
        if tip is None and new_tip is None:
            raise _fail(
                422, "REF_CONFLICT",
                "GitHub refused to create the branch (a ref whose name clashes with it may exist, for example a branch "
                "called agent or a parent path of this name). Nothing was changed; pick another branch name.",
                branch=req.branch, upstream_status=status,
            )
        raise _fail(
            409, "HEAD_MOVED",
            "the branch moved while the commit was being made, so the ref was not changed (the desk never forces a ref). "
            "Read the tip, rebuild on it and call again.",
            branch_tip=new_tip, base_sha=req.base_sha,
        )
    # an answer that is not a refusal: did the ref move or not?
    try:
        new_tip = _branch_tip(gh, req.branch)
    except Exception:  # noqa: BLE001
        new_tip = None
    if new_tip == commit_sha:
        return
    if new_tip is not None:
        raise _dw._map_github_error(status, data, "moving the branch")
    raise _fail(
        502, "COMMIT_OUTCOME_UNKNOWN",
        "the commit was made but the answer for the branch did not arrive; the branch may or may not point at it. "
        "Read the branch tip before calling again.",
        commit_sha=commit_sha, upstream_status=status,
    )


def _audit(deps: Any, project_id: str, task_id: str, body: Mapping[str, Any], caller: "_dw.Caller", req: Request,
           commit_sha: str, changed: int) -> bool:
    """One worklog line, ids and counts only. Never a path, a message or any content."""
    writer = getattr(deps, "log", None)  # lane A's Deps.log: the function's own worklog append, (status, body)
    if writer is None:
        return False
    what = f"revert_of={req.revert_of} paths={changed}" if req.revert_of else f"files={changed} bytes={req.total_bytes}"
    line = (
        f"[INFO] github.commit.create session={caller.provider} repo={caller.repo} branch={req.branch} "
        f"base={req.base_sha} commit={commit_sha} {what}"
    )
    try:
        status, _ = writer(project_id, task_id, line, caller.provider, body.get("governance_hash"))
    except Exception as exc:  # noqa: BLE001 - the commit stands; say the line is missing
        logger.warning("[WARNING] commit audit line not written: %s", type(exc).__name__)
        return False
    if status not in (200, 201):
        logger.warning("[WARNING] commit audit line not written: worklog answered %s", status)
        return False
    return True


VERBS = {"commit_create": commit_create}


def run(verb: str, deps: Any, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """Run the verb; every refusal becomes (status, {success: False, code, message, ...})."""
    try:
        if not deps.lease_repos or not str(deps.lease_api_base or "").strip():
            missing = [n for n, v in (("DELIVERY_LEASE_REPOS", deps.lease_repos), ("DELIVERY_LEASE_API_BASE", deps.lease_api_base)) if not v or not str(v).strip()]
            raise _fail(
                503, "DESK_NOT_CONFIGURED",
                "the desk write verbs are not configured on this plane (" + ", ".join(missing) + " unset); nothing was done",
                missing=missing,
            )
        return VERBS[verb](deps, project_id, task_id, body or {})
    except _dw.DeskWriteError as exc:
        out = {"success": False, "verb": verb, "code": exc.code, "message": exc.message}
        out.update({k: v for k, v in exc.details.items() if v is not None})
        return exc.status, out
    except Exception as exc:  # noqa: BLE001 - nothing escapes as a bare 500
        logger.exception("[ERROR] desk verb %s stopped on an unexpected %s", verb, type(exc).__name__)
        return 500, {
            "success": False, "verb": verb, "code": "DESK_INTERNAL",
            "message": "the verb stopped on an unexpected error after its checks passed; a commit may exist but no branch "
                       "was moved unless the answer says so. Read the branch tip before calling again.",
            "error_type": type(exc).__name__,
        }
