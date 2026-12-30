"""component_ownership_store.py -- where ownership is stored and how files are listed.

ENC-TSK-U25-0C and 0D (ENC-PLN-116 stage S1; build contract DOC-55C8B13918F7 sections
4, 5, 7 and 10). The rules themselves are in ``component_ownership``; this module holds
the storage shapes and the one read of a repository's tracked files.

Everything lives in the existing component registry table. One row per repository holds
the manifest, one the companion list and one the scope mode (ENC-TSK-U27-0H, stage S3;
contract DOC-BAB9E188BDBD section 6); none has ``project_id`` or ``category``, so the two
indexes never carry them. Nothing here writes: the ``*_transact_items`` functions return
``transact_write_items`` entries for the caller's one transaction.

The manifest row is the lock. A stored manifest has ``compiled_at``; one compiled here
because the row is missing has not, and its write is conditioned on the row still not
existing.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import re
import urllib.parse
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from component_ownership import (
    COMPANION_RECORD_KIND,
    MANIFEST_RECORD_KIND,
    WORK_STATUSES,
    companion_key,
    compile_manifest,
    exemption_end,
    manifest_key,
    validate_companion_entries,
)

__all__ = [
    "TreeUnavailable",
    "CompanionError",
    "is_ownership_row",
    "load_manifest",
    "load_companions",
    "manifest_transact_items",
    "companion_transact_items",
    "list_tracked_files",
    "github_transport",
    "SCOPE_MODE_RECORD_KIND",
    "SCOPE_MODE_ALL",
    "SCOPE_MODES",
    "SCOPE_STAGES",
    "scope_mode_key",
    "scope_mode_of",
    "read_scope_mode",
    "load_scope_mode",
    "scope_mode_transact_items",
    "load_scope_settings",
    "starts_to_refuse",
    "tasks_in_work",
]

logger = logging.getLogger()

#: The mode of the scope check, one row per repository (contract DOC-BAB9E188BDBD section 6).
#: ``*`` is the row for checks that have no repository (tracker.create and tracker.set).
SCOPE_MODE_RECORD_KIND = "scope_mode"
SCOPE_MODE_KEY_PREFIX = "ownership-mode#"
SCOPE_MODE_ALL = "*"
SCOPE_MODES = ("off", "observe", "enforce")
SCOPE_STAGES = ("A", "B")
_DEFAULT_MODE, _DEFAULT_STAGE = "observe", "A"
#: On a row that refuses: the tasks that finish without refusal, since when, and until when (R5.2).
_EXEMPTION_FIELDS = ("exempt_tasks", "enforce_since", "exempt_until")

#: transport(path) -> (status, parsed JSON body) for a GitHub REST GET.
Transport = Callable[[str], Tuple[int, Any]]

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")
_TREE_CACHE_MAX = 16
_tree_cache: "OrderedDict[Tuple[str, str], Tuple[str, ...]]" = OrderedDict()


class TreeUnavailable(Exception):
    """A repository's tracked files could not be read in full. Fail closed."""

    def __init__(self, repo: str, reason: str):
        super().__init__(f"files of {repo} unavailable: {reason}")
        self.repo = repo
        self.reason = reason


class CompanionError(ValueError):
    """A companion list was refused. ``code`` is the first problem's."""

    def __init__(self, problems: List[Dict[str, Any]]):
        super().__init__("; ".join(p["message"] for p in problems))
        self.problems = problems
        self.code = problems[0]["code"]


def _table_name(table: Optional[str]) -> str:
    # The same variable and default as coordination_api's COMPONENTS_TABLE.
    return table or os.environ.get("COMPONENTS_TABLE", "component-registry")


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _deserialize(item: Mapping[str, Any]) -> Dict[str, Any]:
    from boto3.dynamodb.types import TypeDeserializer

    d = TypeDeserializer()
    return {k: d.deserialize(v) for k, v in item.items()}


def _serialize(item: Mapping[str, Any]) -> Dict[str, Any]:
    from boto3.dynamodb.types import TypeSerializer

    s = TypeSerializer()
    return {k: s.serialize(v) for k, v in item.items() if v is not None}


def is_ownership_row(row: Mapping[str, Any]) -> bool:
    """Whether a registry row is a manifest, companion or scope mode row. Every reader
    of whole-table results skips these. Takes a plain or a DynamoDB-typed item."""
    kind = row.get("record_kind") if row else None
    if isinstance(kind, Mapping):
        kind = kind.get("S")
    return kind in (MANIFEST_RECORD_KIND, COMPANION_RECORD_KIND, SCOPE_MODE_RECORD_KIND)


def _get_row(ddb: Any, table: str, key: str) -> Optional[Dict[str, Any]]:
    resp = ddb.get_item(TableName=table, Key={"component_id": {"S": key}}, ConsistentRead=True)
    item = resp.get("Item")
    return _deserialize(item) if item else None


def _scan_rows(ddb: Any, table: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    kwargs: Dict[str, Any] = {"TableName": table, "ConsistentRead": True}
    while True:
        resp = ddb.scan(**kwargs)
        rows.extend(_deserialize(i) for i in resp.get("Items", []))
        if not resp.get("LastEvaluatedKey"):
            return rows
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def load_companions(ddb: Any, table: str, repo: str) -> Dict[str, Any]:
    """The companion list of one repository. ``version`` 0 means there is no row."""
    row = _get_row(ddb, table, companion_key(repo))
    if row is None:
        return {"component_id": companion_key(repo), "record_kind": COMPANION_RECORD_KIND,
                "repo": repo, "version": 0, "entries": []}
    row["version"] = int(row.get("version") or 0)
    row["entries"] = list(row.get("entries") or [])
    return row


def load_manifest(ddb: Any, table: str, repo: str) -> Dict[str, Any]:
    """The stored manifest, strongly consistent; compiled from a full scan when the
    row is missing (and then without ``compiled_at``)."""
    row = _get_row(ddb, table, manifest_key(repo))
    if row is not None:
        row["claims"] = list(row.get("claims") or [])
        row["companions"] = list(row.get("companions") or [])
        return row
    return compile_manifest(repo, _scan_rows(ddb, table), load_companions(ddb, table, repo))


def manifest_transact_items(
    before: Optional[Mapping[str, Any]],
    after: Mapping[str, Any],
    *,
    table: Optional[str] = None,
    now: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """The put of ``after``, conditioned on ``before`` still being what is stored.
    Empty when the hash did not change (R2.3)."""
    if before and before.get("manifest_hash") == after["manifest_hash"]:
        return []
    put: Dict[str, Any] = {
        "TableName": _table_name(table),
        "Item": _serialize({**after, "compiled_at": now or _now()}),
    }
    if before and before.get("compiled_at"):
        put["ConditionExpression"] = "manifest_hash = :read_hash"
        put["ExpressionAttributeValues"] = {":read_hash": {"S": before["manifest_hash"]}}
    else:
        put["ConditionExpression"] = "attribute_not_exists(component_id)"
    return [{"Put": put}]


def companion_transact_items(
    before: Mapping[str, Any],
    entries: Any,
    actor: str,
    now: str,
    *,
    table: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """The put that replaces a repository's companion list. Empty when no path or rule
    changed. ``before`` is what ``load_companions`` returned. Raises CompanionError.

    The caller compares ``expected_version`` with ``before['version']`` (412); the
    condition here covers a write that lands in between.
    """
    clean, problems = validate_companion_entries(entries)
    if problems:
        raise CompanionError(problems)
    held = {(e["path"], e.get("rule")): e for e in before.get("entries") or []}
    if set(held) == {(e["path"], e["rule"]) for e in clean} and len(held) == len(before.get("entries") or []):
        return []
    new_entries = []
    for entry in clean:
        kept = held.get((entry["path"], entry["rule"]))
        new_entries.append(dict(kept) if kept else {**entry, "added_by": actor, "added_at": now})

    version = int(before.get("version") or 0)
    put: Dict[str, Any] = {
        "TableName": _table_name(table),
        "Item": _serialize({
            "component_id": companion_key(before["repo"]),
            "record_kind": COMPANION_RECORD_KIND,
            "repo": before["repo"],
            "version": version + 1,
            "entries": new_entries,
        }),
    }
    if version:
        put["ConditionExpression"] = "#v = :read_version"
        put["ExpressionAttributeNames"] = {"#v": "version"}
        put["ExpressionAttributeValues"] = {":read_version": {"N": str(version)}}
    else:
        put["ConditionExpression"] = "attribute_not_exists(component_id)"
    return [{"Put": put}]


def scope_mode_key(repo: str) -> str:
    return SCOPE_MODE_KEY_PREFIX + repo.lower()


def scope_mode_of(row: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """{mode, stage, version} of a stored row. A missing row or an unknown value reads as
    observe, stage A, version 0, so that nothing refuses by accident (R4.6)."""
    default = {"mode": _DEFAULT_MODE, "stage": _DEFAULT_STAGE, "version": 0}
    if not row or row.get("record_kind") != SCOPE_MODE_RECORD_KIND:
        return default
    if row.get("mode") not in SCOPE_MODES or row.get("stage") not in SCOPE_STAGES:
        return default
    try:
        version = int(row.get("version") or 0)
    except (TypeError, ValueError):
        return default
    found = {"mode": row["mode"], "stage": row["stage"], "version": version}
    if row["mode"] == "enforce" and row.get("exempt_until"):  # R5.2: how many tasks finish without refusal
        found.update({"exempt_tasks": len(row.get("exempt_tasks") or []), "exempt_until": row["exempt_until"]})
    return found


def read_scope_mode(ddb: Any, table: str, repo: str) -> Dict[str, Any]:
    """The stored row, or what a repository with none has (``version`` 0). Raises on a
    read error: a writer must not take a failed read for a missing row."""
    row = _get_row(ddb, table, scope_mode_key(repo))
    if row is None:
        return {"component_id": scope_mode_key(repo), "record_kind": SCOPE_MODE_RECORD_KIND,
                "repo": repo, "mode": _DEFAULT_MODE, "stage": _DEFAULT_STAGE, "version": 0}
    row["version"] = int(row.get("version") or 0)
    return row


def load_scope_mode(ddb: Any, table: str, repo: str) -> Dict[str, Any]:
    """{mode, stage, version} of one repository. Never raises: a read error is observe."""
    try:
        return scope_mode_of(_get_row(ddb, table, scope_mode_key(repo)))
    except Exception as exc:  # noqa: BLE001 -- contract section 6
        logger.warning("[SCOPE] error=mode read for %s failed: %s", repo, type(exc).__name__)
        return scope_mode_of(None)


def load_scope_settings(ddb: Any, table: str) -> Dict[str, Dict[str, Any]]:
    """Every stored mode row and companion list, by repository in lower case, as
    ``{mode, stage, version, updated_at, companions, companions_version}``.

    For io's switch card (ENC-TSK-U28-0G). ``version`` is the stored one even when the row
    holds an unknown value and so reads as observe: a write has to name it. Raises on a read
    error: a repository that refuses must not be shown as one that observes.
    """
    settings: Dict[str, Dict[str, Any]] = {}
    kwargs: Dict[str, Any] = {
        "TableName": table, "ConsistentRead": True,
        "FilterExpression": "record_kind IN (:mode, :companions)",
        "ExpressionAttributeValues": {":mode": {"S": SCOPE_MODE_RECORD_KIND},
                                      ":companions": {"S": COMPANION_RECORD_KIND}},
    }
    while True:
        resp = ddb.scan(**kwargs)
        for row in map(_deserialize, resp.get("Items", [])):
            kind, repo = row.get("record_kind"), str(row["component_id"]).partition("#")[2]
            if kind == SCOPE_MODE_RECORD_KIND:
                settings.setdefault(repo, {}).update({
                    **scope_mode_of(row), "version": int(row.get("version") or 0),
                    "repo": row.get("repo") or repo, "updated_at": row.get("updated_at")})
            elif kind == COMPANION_RECORD_KIND:
                held = settings.setdefault(repo, {})
                held.setdefault("repo", row.get("repo") or repo)
                held.update({"companions": list(row.get("entries") or []),
                             "companions_version": int(row.get("version") or 0)})
        if not resp.get("LastEvaluatedKey"):
            return settings
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def starts_to_refuse(before: Mapping[str, Any], mode: str) -> bool:
    """Does this write make the repository refuse? Then the tasks in work are exempt (R5.2)."""
    return mode == "enforce" and scope_mode_of(before)["mode"] != "enforce"


def tasks_in_work(ddb: Any, tracker_table: str) -> List[str]:
    """The id of every task between open and closed, of every project: a task may change a
    repository that is not its project's. Raises on a read error.

    The index holds id and status, so no task row is read. It follows the table by a moment: a
    task checked out within that moment is not listed, and is judged like one that starts later.
    """
    found: List[str] = []
    names = {f":s{i}": {"S": status} for i, status in enumerate(WORK_STATUSES)}
    kwargs: Dict[str, Any] = {
        "TableName": tracker_table, "IndexName": "type-updated-index",
        "KeyConditionExpression": "record_type = :task",
        "FilterExpression": f"#status IN ({', '.join(names)})",
        "ProjectionExpression": "item_id",
        "ExpressionAttributeNames": {"#status": "status"},
        "ExpressionAttributeValues": {":task": {"S": "task"}, **names},
    }
    while True:
        resp = ddb.query(**kwargs)
        found.extend(str(item["item_id"]["S"]).upper() for item in resp.get("Items", []) if item.get("item_id"))
        if not resp.get("LastEvaluatedKey"):
            return sorted(set(found))
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def scope_mode_transact_items(
    before: Mapping[str, Any],
    mode: str,
    stage: str,
    actor: str,
    now: str,
    *,
    table: Optional[str] = None,
    in_work: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """The put of one mode row. Empty when neither value changes. ``before`` is what
    ``read_scope_mode`` returned; ``mode`` and ``stage`` are already checked.

    ``in_work`` is needed when the repository starts to refuse (``starts_to_refuse``): the
    tasks that finish without refusal, for at most ``EXEMPT_DAYS`` days. A later write
    that keeps enforce carries the list and its end over as they are; any other drops them.

    The caller compares ``expected_version`` with ``before['version']`` (412); the
    condition here covers a write that lands in between.
    """
    if (before.get("mode"), before.get("stage")) == (mode, stage):
        return []
    version = int(before.get("version") or 0)
    exemption: Dict[str, Any] = {}
    if starts_to_refuse(before, mode):
        if in_work is None:
            raise ValueError("the tasks in work are needed when a repository starts to refuse")
        exemption = {"exempt_tasks": list(in_work), "enforce_since": now, "exempt_until": exemption_end(now)}
    elif mode == "enforce":
        exemption = {name: before[name] for name in _EXEMPTION_FIELDS if name in before}
    put: Dict[str, Any] = {
        "TableName": _table_name(table),
        "Item": _serialize({
            **exemption,
            "component_id": scope_mode_key(before["repo"]),
            "record_kind": SCOPE_MODE_RECORD_KIND,
            "repo": before["repo"],
            "mode": mode,
            "stage": stage,
            "version": version + 1,
            "updated_at": now,
            "updated_by": actor,
        }),
    }
    if version:
        put["ConditionExpression"] = "#v = :read_version"
        put["ExpressionAttributeNames"] = {"#v": "version"}
        put["ExpressionAttributeValues"] = {":read_version": {"N": str(version)}}
    else:
        put["ConditionExpression"] = "attribute_not_exists(component_id)"
    return [{"Put": put}]


def _get(transport: Transport, repo: str, path: str) -> Mapping[str, Any]:
    try:
        status, body = transport(path)
    except Exception as exc:  # noqa: BLE001 -- any failure to read is "unavailable"
        raise TreeUnavailable(repo, f"{type(exc).__name__}: {exc}") from exc
    if status != 200 or not isinstance(body, Mapping):
        raise TreeUnavailable(repo, f"GitHub answered {status}")
    return body


def list_tracked_files(repo: str, ref: Optional[str], transport: Transport) -> Dict[str, Any]:
    """{commit, files}: every tracked file (blobs, symlinks and submodule entries) at
    ``ref`` (the registry's ``default_ref``; none means the default branch).

    The ref is resolved on every call; the tree of a commit is cached. A list GitHub
    cut short is unavailable, never a partial answer. Raises TreeUnavailable.
    """
    if not _REPO_RE.fullmatch(repo or "") or any(p in (".", "..") for p in repo.split("/")):
        raise TreeUnavailable(str(repo), "not an 'owner/repo' name")
    quoted = urllib.parse.quote(ref or "HEAD", safe="/")
    head = _get(transport, repo, f"/repos/{repo}/commits/{quoted}")
    commit = str(head.get("sha") or "")
    try:
        tree_sha = str(head["commit"]["tree"]["sha"])
    except (KeyError, TypeError):
        tree_sha = ""
    if not _SHA_RE.match(commit) or not _SHA_RE.match(tree_sha):
        raise TreeUnavailable(repo, "the ref did not resolve to a commit and a tree")

    key = (repo.lower(), commit)
    files = _tree_cache.get(key)
    if files is None:
        tree = _get(transport, repo, f"/repos/{repo}/git/trees/{tree_sha}?recursive=1")
        if tree.get("truncated") is not False or not isinstance(tree.get("tree"), list):
            raise TreeUnavailable(repo, "GitHub cut the file list short")
        try:
            files = tuple(sorted(str(e["path"]) for e in tree["tree"] if e["type"] in ("blob", "commit")))
        except (KeyError, TypeError) as exc:
            raise TreeUnavailable(repo, "GitHub sent a malformed file list") from exc
        _tree_cache[key] = files
        while len(_tree_cache) > _TREE_CACHE_MAX:
            _tree_cache.popitem(last=False)
    else:
        _tree_cache.move_to_end(key)
    return {"commit": commit, "files": list(files)}


def github_transport(config: Any, repo: str) -> Transport:
    """The real transport: the shared mint, scoped to this one repository and
    ``contents: read``. ``config`` is a GitHubAppConfig."""
    try:  # vendored to the function root by .build_extras
        from github_app_auth import github_request
    except ImportError:  # source tree, tests, or a layer that carries the scoped mint
        from enceladus_shared.github_app_auth import github_request

    scope = {"repositories": [repo.split("/")[-1].lower()], "permissions": {"contents": "read"}}

    def transport(path: str) -> Tuple[int, Any]:
        return github_request(config, "GET", path, scope=scope, repo=repo, timeout=20)

    return transport
