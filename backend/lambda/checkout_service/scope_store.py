"""scope_store.py -- what a scope verdict reads (ENC-PLN-116 stage S3).

ENC-TSK-U27-0A and the reading side of 0H. Build contract DOC-BAB9E188BDBD sections
4 and 6; BRD DOC-1CF837073748 sections 5.1 and 5.6 (R4.2, R4.6).

Two rows of the component registry table, read with GetItem only (the checkout
function's role has no Scan on it), and one change set read from GitHub. Nothing here
writes. The DynamoDB client and the GitHub transport are parameters.

``transport(path) -> (status, parsed JSON body)`` is one GitHub REST GET of a full path
such as ``/repos/owner/name/compare/a...b``, with the App's token. In checkout_service::

    lambda path: _github_request(path, repo=repo)

The repository's ``default_ref`` comes from the code registry, which the caller holds::

    code_repos.lookup(code_repos.load_registry(_ddb, PROJECTS_TABLE), repo)["entry"].get("default_ref")
"""

from __future__ import annotations

import logging
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

try:  # vendored to the function root by .build_extras
    from component_ownership import MANIFEST_RECORD_KIND, exempt_until, manifest_key
except ImportError:  # repo checkout: the one source lives beside coordination_api
    sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "coordination_api"))
    from component_ownership import MANIFEST_RECORD_KIND, exempt_until, manifest_key

__all__ = [
    "SCOPE_MODE_KEY_PREFIX",
    "SCOPE_MODE_RECORD_KIND",
    "NO_REPO",
    "MODES",
    "STAGES",
    "COMPARE_FILE_LIMIT",
    "ScopeUnavailable",
    "mode_key",
    "load_mode",
    "load_manifest",
    "read_change_set",
]

logger = logging.getLogger(__name__)

#: ``fn(path) -> (status, parsed JSON body)`` for a GitHub REST GET.
Transport = Callable[[str], Tuple[int, Any]]

SCOPE_MODE_KEY_PREFIX = "ownership-mode#"
SCOPE_MODE_RECORD_KIND = "scope_mode"
#: The mode row of the checks that have no repository (tracker.create and tracker.set).
NO_REPO = "*"
MODES = ("off", "observe", "enforce")
STAGES = ("A", "B")
_DEFAULT_MODE, _DEFAULT_STAGE = "observe", "A"

#: GitHub lists at most this many files for a whole comparison ("Compare two commits":
#: "up to 300 changed files for the entire comparison"). A list this long may be cut.
COMPARE_FILE_LIMIT = 300

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_BAD_REF_RE = re.compile(r"\.\.|[\x00-\x20\x7f~^:?*\[\\]")


class ScopeUnavailable(Exception):
    """A change set or a manifest could not be read in full. Never judge without it.

    ``reason`` is short, stable and holds no file name, so it may go in a log line. The
    caller answers it as SCOPE_CHANGE_SET_UNAVAILABLE.
    """

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------------------
# The two registry rows
# ---------------------------------------------------------------------------


def mode_key(repo: str) -> str:
    return SCOPE_MODE_KEY_PREFIX + repo.lower()


def _get_row(ddb: Any, table: str, key: str) -> Optional[Dict[str, Any]]:
    from boto3.dynamodb.types import TypeDeserializer

    resp = ddb.get_item(TableName=table, Key={"component_id": {"S": key}}, ConsistentRead=True)
    item = resp.get("Item")
    if not item:
        return None
    deserializer = TypeDeserializer()
    return {name: deserializer.deserialize(value) for name, value in item.items()}


def load_mode(ddb: Any, table: str, repo: str, task_id: str = "", closed_at: Any = None,
              now: Optional[datetime] = None) -> Dict[str, Any]:
    """``{repo, mode, stage, version}`` of one repository (or of NO_REPO). Never raises.

    A missing row, an unknown value or a read error is observe, stage A, version 0
    (R4.6: a deploy cannot start refusing by accident). Nothing is cached.

    For a task that was in work when the repository started to refuse, the mode is observe,
    with ``exempt_until``, the end of that exemption (R5.2).
    """
    default = {"repo": str(repo).lower(), "mode": _DEFAULT_MODE, "stage": _DEFAULT_STAGE, "version": 0}
    try:
        row = _get_row(ddb, table, mode_key(repo))
        if row is None:
            return default
        if row.get("mode") not in MODES or row.get("stage") not in STAGES:
            logger.warning("[SCOPE] error=mode_row_unknown_value repo=%s", default["repo"])
            return default
        found = {**default, "mode": row["mode"], "stage": row["stage"], "version": int(row.get("version") or 0)}
        end = exempt_until(row, task_id, closed_at=closed_at, now=now)
        return {**found, "mode": "observe", "exempt_until": end} if end else found
    except Exception as exc:  # noqa: BLE001 -- an unreadable row reads as observe
        logger.warning("[SCOPE] error=mode_unreadable repo=%s type=%s", default["repo"], type(exc).__name__)
        return default


def load_manifest(ddb: Any, table: str, repo: str) -> Dict[str, Any]:
    """The stored S1 manifest of one repository. A missing row is an empty manifest with
    a null hash. Raises ScopeUnavailable when the row cannot be read."""
    try:
        row = _get_row(ddb, table, manifest_key(repo))
        if row is None:
            return {
                "component_id": manifest_key(repo),
                "record_kind": MANIFEST_RECORD_KIND,
                "repo": repo,
                "claims": [],
                "companions": [],
                "manifest_hash": None,
            }
        row["claims"] = [dict(claim) for claim in row.get("claims") or []]
        row["companions"] = [str(path) for path in row.get("companions") or []]
        row.setdefault("manifest_hash", None)
        return row
    except Exception as exc:  # noqa: BLE001
        raise ScopeUnavailable(f"manifest_unreadable:{type(exc).__name__}") from exc


# ---------------------------------------------------------------------------
# The change set (R4.2)
# ---------------------------------------------------------------------------


class _Github:
    """GETs of one repository, inside the caller's time budget."""

    def __init__(self, transport: Transport, repo: str, deadline: Optional[float], clock: Callable[[], float]):
        self.transport = transport
        self.root = f"/repos/{repo}"
        self.deadline = deadline
        self.clock = clock

    def request(self, path: str) -> Tuple[int, Any]:
        if self.deadline is not None and self.clock() >= self.deadline:
            raise ScopeUnavailable("budget_spent")
        try:
            status, body = self.transport(self.root + path)
        except ScopeUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001 -- any failure to read is "unavailable"
            raise ScopeUnavailable(f"transport:{type(exc).__name__}") from exc
        return status, body

    def get(self, path: str, what: str) -> Mapping[str, Any]:
        status, body = self.request(path)
        if status != 200 or not isinstance(body, Mapping):
            raise ScopeUnavailable(f"{what}:{status}")
        return body


def _quote(ref: Any, what: str) -> str:
    text = ref if isinstance(ref, str) else ""
    if not text or len(text) > 255 or text.startswith(("/", "-")) or text.endswith("/") or _BAD_REF_RE.search(text):
        raise ScopeUnavailable(f"invalid_{what}")
    return urllib.parse.quote(text, safe="/")


def _sha_of(value: Any, what: str) -> str:
    sha = str((value or {}).get("sha") or "") if isinstance(value, Mapping) else ""
    if not _SHA_RE.match(sha):
        raise ScopeUnavailable(f"{what}:no_sha")
    return sha


def _compared(body: Mapping[str, Any]) -> Tuple[int, str]:
    """(commits head is ahead by, merge base) of one compare answer."""
    ahead = body.get("ahead_by")
    if not isinstance(ahead, int) or isinstance(ahead, bool) or ahead < 0:
        raise ScopeUnavailable("compare:malformed")
    return ahead, _sha_of(body.get("merge_base_commit"), "compare")


def _listed_paths(body: Mapping[str, Any]) -> Optional[List[str]]:
    """The paths of a compare answer, or None when its file list may be cut."""
    files = body.get("files")
    if not isinstance(files, list):
        raise ScopeUnavailable("compare:no_file_list")
    if len(files) >= COMPARE_FILE_LIMIT:
        return None
    paths = set()
    for entry in files:
        if not isinstance(entry, Mapping) or not entry.get("filename"):
            raise ScopeUnavailable("compare:malformed_file")
        paths.add(str(entry["filename"]))
        if entry.get("status") == "renamed":
            if not entry.get("previous_filename"):
                raise ScopeUnavailable("compare:rename_without_old_path")
            paths.add(str(entry["previous_filename"]))
    return sorted(paths)


def _tree(github: _Github, commit_sha: str) -> Dict[str, Tuple[str, str]]:
    """path -> (mode, object sha) of every file, symlink and submodule of one commit."""
    commit = github.get(f"/git/commits/{commit_sha}", "commit")
    tree_sha = _sha_of(commit.get("tree"), "commit_tree")
    tree = github.get(f"/git/trees/{tree_sha}?recursive=1", "tree")
    if tree.get("truncated") is not False or not isinstance(tree.get("tree"), list):
        raise ScopeUnavailable("tree:truncated")
    try:
        return {
            str(e["path"]): (str(e.get("mode")), str(e["sha"]))
            for e in tree["tree"]
            if e["type"] in ("blob", "commit")
        }
    except (KeyError, TypeError) as exc:
        raise ScopeUnavailable("tree:malformed") from exc


def _tree_paths(github: _Github, old_sha: Optional[str], new_sha: str) -> List[str]:
    """Every path that differs between two commits (no old commit: every path is added)."""
    old = _tree(github, old_sha) if old_sha else {}
    new = _tree(github, new_sha)
    return sorted(path for path in set(old) | set(new) if old.get(path) != new.get(path))


def read_change_set(
    transport: Transport,
    repo: str,
    head: str,
    *,
    default_ref: Optional[str] = None,
    default_branch: Optional[str] = None,
    base: Optional[str] = None,
    deadline: Optional[float] = None,
    clock: Callable[[], float] = time.monotonic,
) -> Dict[str, Any]:
    """The files ``head`` changes, read from GitHub (contract section 4).

    ``repo``            "owner/name".
    ``head``            the commit under judgment (a sha; a short one is resolved).
    ``default_ref``     the code registry's ``default_ref`` of the repository, or None.
    ``default_branch``  GitHub's default branch; read from GitHub when not given.
    ``base``            a pull request's own base commit (``pull.base.sha``). When given,
                        ``default_ref`` and ``default_branch`` are not used.
    ``deadline``        a ``clock()`` value after which no further request is made.
                        A request already under way is bounded by the transport only.

    Without ``base`` the base is the one of default_ref and the default branch from
    which ``head`` is ahead by the fewest commits (a tie goes to default_ref). A head
    already contained in the base is judged alone, against its first parent.

    To read a stored verdict's change set again, pass its ``merge_base`` as ``base``.

    Returns ``{repo, head, merge_base, base_ref, ahead_by, paths, method}``. ``paths``
    is sorted and unique and a rename gives both paths. ``method`` is "compare" or
    "trees". ``merge_base`` is None only for a commit without a parent.
    Raises ScopeUnavailable; a list that may be cut is never returned.
    """
    if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo) or any(p in (".", "..") for p in repo.split("/")):
        raise ScopeUnavailable("invalid_repo")
    if not isinstance(head, str) or not _HEX_RE.fullmatch(head):
        raise ScopeUnavailable("invalid_head")
    github = _Github(transport, repo, deadline, clock)

    head_sha = head.lower()
    if not _SHA_RE.match(head_sha):
        head_sha = _sha_of(github.get(f"/commits/{head_sha}", "head"), "head")

    if base:
        candidates = [base]
    else:
        if not default_branch:
            default_branch = str(github.get("", "repo").get("default_branch") or "")
            if not default_branch:
                raise ScopeUnavailable("repo:no_default_branch")
        candidates = [default_ref, default_branch] if default_ref and default_ref != default_branch else [default_branch]

    # The first candidate is read whole, since it is almost always the answer. The others
    # are only measured: per_page=1 keeps their commit list short.
    best: Optional[Tuple[int, str, str, Optional[Mapping[str, Any]]]] = None
    for index, ref in enumerate(candidates):
        suffix = "" if index == 0 else "?per_page=1"
        status, body = github.request(f"/compare/{_quote(ref, 'base')}...{head_sha}{suffix}")
        if status == 404 and len(candidates) > 1:
            continue  # this ref is not in the repository; the other one may be
        if status != 200 or not isinstance(body, Mapping):
            raise ScopeUnavailable(f"compare:{status}")
        ahead, merge_base = _compared(body)
        if best is None or ahead < best[0]:
            best = (ahead, ref, merge_base, body if index == 0 else None)
    if best is None:
        raise ScopeUnavailable("compare:404")
    ahead, base_ref, merge_base, answer = best

    if ahead == 0:  # contained in the base: this commit alone
        commit = github.get(f"/git/commits/{head_sha}", "commit")
        parents = commit.get("parents") or []
        merge_base = _sha_of(parents[0], "parent") if parents else None
        answer = None

    paths: Optional[List[str]] = None
    method = "compare"
    if merge_base:
        if answer is None:  # from the merge base itself, so a ref that moves meanwhile changes nothing
            answer = github.get(f"/compare/{merge_base}...{head_sha}", "compare")
        paths = _listed_paths(answer)
    if paths is None:
        method = "trees"
        paths = _tree_paths(github, merge_base, head_sha)

    return {
        "repo": repo,
        "head": head_sha,
        "merge_base": merge_base,
        "base_ref": base_ref,
        "ahead_by": ahead,
        "paths": paths,
        "method": method,
    }
