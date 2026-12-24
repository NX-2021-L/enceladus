"""component_scope.py -- the tracker's side of the component scope verdict.

ENC-TSK-U27-0B (ENC-PLN-116 stage S3; build contract DOC-BAB9E188BDBD sections 6, 7, 8
and 10; BRD DOC-1CF837073748 sections 5.2 and 5.6). Three rules:

  * ``components`` of a task, at tracker.create and tracker.set, names live components of
    the registry, and a documentation component only of the task's own project (I7);
  * four task fields are written by the checkout service only;
  * while a task carries a scope latch, tracker.set is refused to everyone else.

The mode of a check is a row of the component registry table, ``ownership-mode#<repo>``,
or ``ownership-mode#*`` for a check without a repository. A missing row, an unknown value
or a failed read is ``observe``. In ``observe`` and ``off`` nothing that depends on the
mode refuses, and no check here raises into its caller.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from boto3.dynamodb.types import TypeDeserializer

try:  # vendored to the function root by .build_extras
    import component_ownership
except ImportError:  # source tree and tests
    sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "coordination_api"))
    import component_ownership

logger = logging.getLogger()

#: Task fields only the checkout service writes (contract section 7).
SCOPE_FIELDS = ("checkout_components", "scope_evidence", "scope_latch", "scope_corrections")

MODE_KEY_PREFIX = "ownership-mode#"
MODE_ALL = "*"
_MODE_RECORD_KIND = "scope_mode"
_MODES = ("off", "observe", "enforce")

#: The User-Agent of the MCP server, the surface an agent's tracker.set arrives on.
MCP_SERVER_USER_AGENT = "enceladus-mcp-server"

#: Registry rows that are not components.
_NOT_A_COMPONENT = ("proposal", "ownership_manifest", "companion_list", _MODE_RECORD_KIND)
_NOT_LIVE_STATES = frozenset({"proposed", "rejected", "archived"})
_BATCH_KEYS = 100


# ---------------------------------------------------------------------------
# Who is writing
# ---------------------------------------------------------------------------


def is_agent_surface(event: Optional[Mapping[str, Any]], claims: Optional[Mapping[str, Any]]) -> bool:
    """Whether a request cannot be the checkout service's: a signed-in person, or the
    MCP server. Used while CHECKOUT_SERVICE_KEY is not configured, when the key gate
    lets everyone through. It is a guard rail and not an authentication: a caller that
    holds the internal key chooses its own User-Agent.
    """
    if claims and claims.get("auth_mode") != "internal-key":
        return True
    event = event or {}
    headers = event.get("headers") or {}
    http = (event.get("requestContext") or {}).get("http") or {}
    agents = (headers.get("user-agent"), headers.get("User-Agent"), http.get("userAgent"))
    return any(str(value or "").startswith(MCP_SERVER_USER_AGENT) for value in agents)


# ---------------------------------------------------------------------------
# The mode row
# ---------------------------------------------------------------------------


def mode_key(repo: str) -> str:
    return MODE_KEY_PREFIX + str(repo or "").lower()


def load_mode(ddb: Any, table: str, repo: str) -> str:
    """``off``, ``observe`` or ``enforce``. Never raises."""
    try:
        row = _rows(ddb, table, [mode_key(repo)]).get(mode_key(repo))
    except Exception as exc:  # noqa: BLE001 -- a read error never refuses
        logger.warning("[SCOPE] error=mode read for %s failed: %s", repo, type(exc).__name__)
        return "observe"
    if not row or row.get("record_kind") != _MODE_RECORD_KIND or row.get("mode") not in _MODES:
        return "observe"
    return row["mode"]


def _rows(ddb: Any, table: str, keys: Sequence[str]) -> Dict[str, Dict[str, Any]]:
    """key -> plain row, for the keys that have one. Raises when any key was not read."""
    deserializer = TypeDeserializer()
    items: List[Mapping[str, Any]] = []
    if len(keys) == 1:
        response = ddb.get_item(TableName=table, Key={"component_id": {"S": keys[0]}}, ConsistentRead=True)
        if response.get("Item"):
            items.append(response["Item"])
    else:
        for start in range(0, len(keys), _BATCH_KEYS):
            request: Dict[str, Any] = {table: {
                "Keys": [{"component_id": {"S": key}} for key in keys[start:start + _BATCH_KEYS]],
                "ConsistentRead": True,
            }}
            for _attempt in (1, 2, 3):
                response = ddb.batch_get_item(RequestItems=request)
                items.extend(response["Responses"].get(table, []))
                request = response.get("UnprocessedKeys") or {}
                if not request:
                    break
            if request:
                raise RuntimeError("the registry left keys unread")
    plain = [{name: deserializer.deserialize(value) for name, value in item.items()} for item in items]
    return {str(row.get("component_id")): row for row in plain}


# ---------------------------------------------------------------------------
# components at tracker.create and tracker.set (contract section 10)
# ---------------------------------------------------------------------------


def coerce_components(value: Any) -> Any:
    """The stored form of a ``components`` value: a JSON string becomes what it holds (or
    one id), and a list of strings loses its blanks. Anything else is returned as it is,
    so that a write the check only observes stores what the caller sent."""
    candidate = value
    if isinstance(candidate, str):
        try:
            candidate = json.loads(candidate)
        except (TypeError, ValueError):
            candidate = [candidate] if candidate.strip() else []
    if isinstance(candidate, list) and all(isinstance(item, str) for item in candidate):
        return [item.strip() for item in candidate if item.strip()]
    return value


def _is_live(row: Optional[Mapping[str, Any]]) -> bool:
    if not row or row.get("record_kind") in _NOT_A_COMPONENT:
        return False
    states = {str(row.get(name) or "").strip().lower() for name in ("lifecycle_status", "status")}
    return not states & _NOT_LIVE_STATES


def _component_problems(ddb: Any, table: str, value: Any, project_id: str) -> List[Dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return [{"code": "INVALID_INPUT", "component_id": None,
                 "message": "components must be a list of component ids."}]
    ids = list(dict.fromkeys(value))
    if not ids:
        return []
    rows = _rows(ddb, table, ids)
    problems: List[Dict[str, Any]] = []
    project = str(project_id or "").strip().lower()
    for cid in ids:
        row = rows.get(cid)
        if not _is_live(row):
            problems.append({"code": "COMPONENT_NOT_REGISTERED", "component_id": cid,
                             "message": f"'{cid}' is not a live component of the registry."})
            continue
        owner = str(row.get("project_id") or "").strip().lower()
        if owner and owner != project and component_ownership.ownership_class(row) == "documentation":
            problems.append({
                "code": "DOCUMENTATION_COMPONENT_FOREIGN", "component_id": cid,
                "message": (f"'{cid}' is the documentation component of project '{owner}'; "
                            f"a task of '{project}' uses only its own project's."),
            })
    return problems


def check_components(
    ddb: Any,
    table: str,
    raw: Any,
    *,
    project_id: str,
    point: str,
    task_id: str = "",
) -> Tuple[Any, Optional[Dict[str, Any]]]:
    """(value to store, refusal). The refusal is None to accept the write, or
    ``{message, code, details}`` to refuse it with 400.

    Follows ``ownership-mode#*``: in ``observe`` one ``[SCOPE]`` line and accept, in
    ``off`` nothing. Never raises, and a read error never refuses.
    """
    value = raw
    try:
        value = coerce_components(raw)
        mode = load_mode(ddb, table, MODE_ALL)
        if mode == "off":
            return value, None
        problems = _component_problems(ddb, table, value, project_id)
        if not problems:
            return value, None
        codes = sorted({p["code"] for p in problems})
        named = [p["component_id"] for p in problems if p["component_id"]]
        logger.info(
            "[SCOPE] point=%s mode=%s project=%s task=%s result=fail would_refuse=true codes=%s components=%s",
            point, mode, project_id, task_id or "-", ",".join(codes), ",".join(named)[:500] or "-",
        )
        if mode != "enforce":
            return value, None
        first = problems[0]
        more = f" (and {len(problems) - 1} more; see problems)" if len(problems) > 1 else ""
        return value, {
            "code": first["code"],
            "message": f"{first['message']}{more}",
            "details": {
                "field": "components",
                "problems": problems,
                "guidance": ("Use registered component ids. A new one is proposed with "
                             "component.propose and approved by io."),
            },
        }
    except Exception as exc:  # noqa: BLE001 -- contract section 2
        logger.warning("[SCOPE] error=components check at %s failed: %s", point, exc)
        return value, None


# ---------------------------------------------------------------------------
# The latch (contract section 8)
# ---------------------------------------------------------------------------


def latch_refusal(ddb: Any, table: str, task: Mapping[str, Any], *, task_id: str) -> Optional[Dict[str, Any]]:
    """None, or ``{message, code, details}`` for the 409 of a tracker.set on a latched task.

    A latch is a non-empty map. It refuses only while the latched repository's mode is
    ``enforce``, so that setting a repository back to observe releases its tasks. The
    caller has already let the checkout service through. Never raises.
    """
    try:
        latch = task.get("scope_latch")
        if not isinstance(latch, Mapping) or not latch:
            return None
        repo = str(latch.get("repo") or "")
        mode = load_mode(ddb, table, repo) if repo else "observe"
        logger.info(
            "[SCOPE] point=tracker.set mode=%s repo=%s task=%s result=latched would_refuse=true codes=SCOPE_LATCHED",
            mode, repo.lower() or "-", task_id,
        )
        if mode != "enforce":
            return None
        found = {name: latch.get(name) for name in ("repo", "head", "point", "codes", "manifest_hash", "set_at")}
        return {
            "code": "SCOPE_LATCHED",
            "message": (
                f"{task_id} is latched: commit {str(found['head'] or '')[:12]} of {repo} failed the "
                "scope check. Clear it in one of two ways: remove the files outside scope and push a "
                "new commit, or release the task and check it out again with the components that own "
                "them. A worklog line, a release and a checkout stay open."
            ),
            "details": {"scope_latch": found},
        }
    except Exception as exc:  # noqa: BLE001 -- contract section 2
        logger.warning("[SCOPE] error=latch check of %s failed: %s", task_id, exc)
        return None
