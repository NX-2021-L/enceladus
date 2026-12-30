"""scope_verdict.py -- the scope verdict of one change set (ENC-PLN-116 stage S3).

ENC-TSK-U27-0A and 0I. Requirement: BRD DOC-1CF837073748 sections 5.1, 5.2 and 5.6.
Shared names, shapes and codes: build contract DOC-BAB9E188BDBD sections 5, 7 and 8.

This module is PURE: no AWS import, no network, no environment read, no clock. The same
inputs give the same result, byte for byte (AT-11). Ownership itself is judged by
``component_ownership`` (stage S1), vendored to the function root by ``.build_extras``.

Nothing here refuses anything. ``verdict`` says whether a change set conforms; whether a
failing verdict is refused or only logged is the caller's choice, by the mode row.

``refusal`` also takes a partial result for the codes a verdict never produces::

    refusal({"codes": [SCOPE_NO_CLAIMS], "pinned": [...]}, task_id=..., point=...)
    refusal({"codes": [SCOPE_CHANGE_SET_UNAVAILABLE], "reason": "..."}, ...)
    refusal({"codes": [SCOPE_LATCHED], "latch": task["scope_latch"]}, ...)
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any, Dict, Iterable, List, Mapping, Optional

try:  # vendored to the function root by .build_extras
    from component_ownership import owners_of
except ImportError:  # repo checkout: the one source lives beside coordination_api
    sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "coordination_api"))
    from component_ownership import owners_of

__all__ = [
    "VERSION",
    "STAGE_A",
    "STAGE_B",
    "SCOPE_OUTSIDE",
    "SCOPE_UNOWNED",
    "SCOPE_COMPONENT_IDLE",
    "SCOPE_NO_CLAIMS",
    "SCOPE_NOT_PINNED",
    "SCOPE_CHANGE_SET_UNAVAILABLE",
    "SCOPE_CLAIM_REQUIRED",
    "SCOPE_LATCHED",
    "HTTP_STATUS",
    "EVIDENCE_POINTS",
    "MAX_NAMED_PATHS",
    "verdict",
    "change_set_hash",
    "evidence",
    "evidence_key",
    "refusal",
    "latch",
]

VERSION = 1
STAGE_A = "A"
STAGE_B = "B"

SCOPE_OUTSIDE = "SCOPE_OUTSIDE"
SCOPE_UNOWNED = "SCOPE_UNOWNED"
SCOPE_COMPONENT_IDLE = "SCOPE_COMPONENT_IDLE"
SCOPE_NO_CLAIMS = "SCOPE_NO_CLAIMS"
SCOPE_NOT_PINNED = "SCOPE_NOT_PINNED"
SCOPE_CHANGE_SET_UNAVAILABLE = "SCOPE_CHANGE_SET_UNAVAILABLE"
SCOPE_CLAIM_REQUIRED = "SCOPE_CLAIM_REQUIRED"
SCOPE_LATCHED = "SCOPE_LATCHED"

#: The HTTP status of each refusal. Order: the first code of a result that appears here
#: earliest names the refusal.
HTTP_STATUS: Mapping[str, int] = {
    SCOPE_LATCHED: 409,
    SCOPE_CLAIM_REQUIRED: 403,
    SCOPE_NOT_PINNED: 409,
    SCOPE_NO_CLAIMS: 409,
    SCOPE_CHANGE_SET_UNAVAILABLE: 503,
    SCOPE_OUTSIDE: 409,
    SCOPE_UNOWNED: 409,
    SCOPE_COMPONENT_IDLE: 409,
}

#: The points whose verdict is stored on the task (contract section 7).
EVIDENCE_POINTS = ("committed", "merged-main")

#: A refusal names at most this many files of each kind, and always the full count.
MAX_NAMED_PATHS = 50

#: What ``evidence`` keeps of a result: hashes, ids and counts only, no file names
#: (BRD 5.10). ``elsewhere`` is present only when it changed the outcome.
_EVIDENCE_FIELDS = (
    "v", "repo", "manifest_hash", "merge_base", "head", "pinned", "change_set_hash", "files",
    "companions", "owners", "unowned", "outside", "idle", "elsewhere", "stage", "result", "codes",
)


def _sorted_ids(values: Any) -> List[str]:
    if isinstance(values, str):
        values = [values]
    return sorted({str(v).strip() for v in values or () if str(v).strip()})


def _sorted_paths(paths: Iterable[str]) -> List[str]:
    if isinstance(paths, str):
        raise TypeError("paths is a list of paths, not one string")
    return sorted({str(p) for p in paths or () if p})


def change_set_hash(paths: Iterable[str]) -> str:
    """sha256 of the canonical JSON (no spaces, UTF-8) of the sorted, unique path list."""
    text = json.dumps(_sorted_paths(paths), separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def verdict(
    manifest: Optional[Mapping[str, Any]],
    pinned: Iterable[str],
    paths: Iterable[str],
    *,
    repo: str,
    merge_base: str,
    head: str,
    stage: str,
    tightness: bool = False,
    elsewhere: Iterable[str] = (),
) -> Dict[str, Any]:
    """The verdict of one repository's change set against the pinned components.

    ``manifest``   the S1 manifest of ``repo`` (``claims``, ``companions``,
                   ``manifest_hash``); None or {} is a repository without one.
    ``pinned``     the component ids pinned at checkout.
    ``paths``      every path of the change set, companion paths included.
    ``stage``      "B" also fails a path without an owner; anything else is stage A.
    ``tightness``  (at merged-main) a pinned component that owns no changed path fails,
                   unless the change set has no path at all.
    ``elsewhere``  ids of components that own changed paths in another repository of the
                   same task, for tightness only. At merged-main pass the union of the
                   ``owners`` keys of the task's stored evidence for other repositories.

    Companion paths are left out of outside and unowned. For tightness a component that
    owns a changed companion file is not idle (BRD I6 b says "one changed file").
    """
    manifest = manifest or {}
    pinned_ids = _sorted_ids(pinned)
    pinned_set = set(pinned_ids)
    path_list = _sorted_paths(paths)
    stage = STAGE_B if stage == STAGE_B else STAGE_A

    owners: Dict[str, int] = {}
    outside_paths: List[Dict[str, str]] = []
    unowned_paths: List[str] = []
    companion_paths: List[str] = []
    touched: set = set()
    for item in owners_of(manifest, path_list):
        owner = item["component_id"]
        if owner is not None:
            touched.add(owner)
        if item["companion"]:
            companion_paths.append(item["path"])
        elif owner is None:
            unowned_paths.append(item["path"])
        else:
            owners[owner] = owners.get(owner, 0) + 1
            if owner not in pinned_set:
                outside_paths.append({"path": item["path"], "owner": owner})

    idle = [cid for cid in pinned_ids if cid not in touched]
    excused = sorted(set(idle) & set(_sorted_ids(elsewhere)))

    codes = []
    if outside_paths:
        codes.append(SCOPE_OUTSIDE)
    if unowned_paths and stage == STAGE_B:
        codes.append(SCOPE_UNOWNED)
    # a merge without a changed file (a sync of one branch into another) has nothing for a component to own
    if tightness and path_list and set(idle) - set(excused):
        codes.append(SCOPE_COMPONENT_IDLE)

    result: Dict[str, Any] = {
        "v": VERSION,
        "repo": str(repo).lower(),
        "manifest_hash": manifest.get("manifest_hash"),
        "merge_base": merge_base,
        "head": head,
        "pinned": pinned_ids,
        "change_set_hash": change_set_hash(path_list),
        "files": len(path_list),
        "companions": len(companion_paths),
        "owners": {cid: owners[cid] for cid in sorted(owners)},
        "unowned": len(unowned_paths),
        "outside": len(outside_paths),
        "idle": idle,
        "stage": stage,
        "result": "fail" if codes else "pass",
        "codes": sorted(codes),
        "detail": {
            "outside_paths": outside_paths,
            "unowned_paths": unowned_paths,
            "companion_paths": companion_paths,
        },
    }
    if excused:
        result["elsewhere"] = excused
    return result


def evidence_key(repo: str, point: str) -> str:
    """The key of one verdict in the task's ``scope_evidence`` map."""
    return f"{str(repo).lower()}|{point}"


def evidence(result: Mapping[str, Any], *, point: str, mode: str, computed_at: str) -> Dict[str, Any]:
    """The stored form of a verdict (contract section 7): no ``detail``, no file name.

    ``point`` is not part of the value: it is in the map key (``evidence_key``). A second
    session recomputes with the stored ``pinned``, ``merge_base``, ``head``, ``stage``
    and ``elsewhere``, with ``tightness`` when the key's point is merged-main.
    """
    out: Dict[str, Any] = {}
    for field in _EVIDENCE_FIELDS:
        if field in result:
            value = result[field]
            if isinstance(value, Mapping):
                value = dict(value)
            elif isinstance(value, (list, tuple)):
                value = list(value)
            out[field] = value
    out["mode"] = mode
    out["would_refuse"] = result.get("result") == "fail"
    out["computed_at"] = computed_at
    return out


def latch(result: Mapping[str, Any], *, point: str, at: str) -> Dict[str, Any]:
    """The task's ``scope_latch`` for a failing verdict. Set it only in enforce."""
    return {
        "repo": result.get("repo"),
        "head": result.get("head"),
        "point": point,
        "codes": list(result.get("codes") or []),
        "manifest_hash": result.get("manifest_hash"),
        "set_at": at,
    }


#: The order that works: a checkout pins the task's ``components``, and that field stays open under a latch.
_CORRECTION = ("Set its components (tracker.set, field components), release the task and check it out again, "
               "which pins the new list.")


def _named(items: List[str], total: int) -> str:
    text = ", ".join(items)
    return f"{text} (and {total - len(items)} more)" if total > len(items) else text


def refusal(result: Mapping[str, Any], *, task_id: str, point: str) -> Optional[Dict[str, Any]]:
    """``{code, message, details}`` for a result with at least one code, else None.

    The message names files. Do not put it in a log line.
    """
    codes = list(result.get("codes") or [])
    if not codes:
        return None
    order = list(HTTP_STATUS)
    code = min(codes, key=lambda c: order.index(c) if c in order else len(order))

    detail = result.get("detail") or {}
    outside = list(detail.get("outside_paths") or [])
    unowned = list(detail.get("unowned_paths") or [])
    companions = list(detail.get("companion_paths") or [])
    pinned = list(result.get("pinned") or [])
    idle = [c for c in result.get("idle") or [] if c not in set(result.get("elsewhere") or [])]
    owners_needed = sorted({o["owner"] for o in outside})
    repo = result.get("repo")

    ways: List[str] = []
    parts: List[str] = []
    if SCOPE_OUTSIDE in codes:
        named = [f"{o['path']} (owned by {o['owner']})" for o in outside[:MAX_NAMED_PATHS]]
        parts.append(
            f"{len(outside)} changed file(s) are owned by a component that is not pinned to the task: "
            f"{_named(named, len(outside))}."
        )
    if SCOPE_UNOWNED in codes:
        parts.append(
            f"{len(unowned)} changed file(s) have no owner: "
            f"{_named(unowned[:MAX_NAMED_PATHS], len(unowned))}."
        )
    if SCOPE_COMPONENT_IDLE in codes:
        parts.append(f"Pinned component(s) that own none of the changed files: {', '.join(idle)}.")

    if SCOPE_OUTSIDE in codes or SCOPE_UNOWNED in codes:
        ways.append("Remove those files from the branch and push a new commit.")
    if SCOPE_OUTSIDE in codes:
        ways.append(
            f"If the change is meant, add the components that own the files to the task: {', '.join(owners_needed)}. "
            + _CORRECTION
        )
    if SCOPE_UNOWNED in codes:
        ways.append(
            "For a file with no owner: propose a component for it, or ask io to extend a claim, "
            "then check the task out again."
        )
    if SCOPE_COMPONENT_IDLE in codes:
        ways.append(f"Take the components that own none of the changed files off the task. {_CORRECTION}")

    if code == SCOPE_NO_CLAIMS:
        parts.append(
            f"None of the task's components ({', '.join(pinned) or 'none'}) has an ownership claim, "
            "so no code file could be in scope."
        )
        ways.append("Set the task's components to those that own the code it will change, then check it out again.")
    elif code == SCOPE_NOT_PINNED:
        parts.append("The task has no pinned component list, so its change cannot be judged.")
        ways.append("Release the task and check it out again.")
    elif code == SCOPE_CHANGE_SET_UNAVAILABLE:
        reason = result.get("reason")
        parts.append(
            "The server could not read the complete change set, so it cannot be judged"
            + (f" ({reason})." if reason else ".")
        )
        ways.append("Try again. A change too large for GitHub to list in full must be split.")
    elif code == SCOPE_CLAIM_REQUIRED:
        parts.append(
            "Pinning components, storing scope evidence and clearing a latch need the session claim "
            "of the session that holds the task."
        )
        ways.append("Claim the session (agent.claim) and send its sci.")
    elif code == SCOPE_LATCHED:
        held = result.get("latch") or {}
        parts.append(
            f"The task is scope latched since {held.get('set_at')} "
            f"({held.get('repo')} at {held.get('head')}, {', '.join(held.get('codes') or [])})."
        )
        ways.append("Remove the stray files, push a new commit and advance to committed with it.")
        ways.append(f"Give the task the components that own the files. {_CORRECTION}")

    if companions:
        parts.append(
            "Companion path(s) left out of the check: "
            f"{_named(companions[:MAX_NAMED_PATHS], len(companions))}."
        )

    where = f"{task_id} at {point}" + (f" ({repo})" if repo else "")
    message = f"{where}: {' '.join(parts) or code + '.'}"
    if ways:
        message += " To clear it: " + " Or: ".join(ways)

    details: Dict[str, Any] = {
        "task_id": task_id,
        "point": point,
        "repo": repo,
        "codes": sorted(codes),
        "stage": result.get("stage"),
        "merge_base": result.get("merge_base"),
        "head": result.get("head"),
        "manifest_hash": result.get("manifest_hash"),
        "pinned": pinned,
        "outside_paths": [dict(o) for o in outside[:MAX_NAMED_PATHS]],
        "outside_count": len(outside),
        "owners_needed": owners_needed,
        "unowned_paths": unowned[:MAX_NAMED_PATHS],
        "unowned_count": len(unowned),
        "idle": idle,
        "companion_paths": companions[:MAX_NAMED_PATHS],
        "companion_count": len(companions),
        "ways_to_clear": ways,
    }
    if result.get("reason"):
        details["reason"] = result["reason"]
    if result.get("latch"):
        details["latch"] = dict(result["latch"])
    return {"code": code, "message": message, "details": details}
