"""The status table the tracker.validation_rules preflight answers from (ENC-TSK-T66-0X, plan ENC-PLN-109).

Why this module exists. The preflight kept its own copy of the task lifecycle: ``committed -> pushed -> merged-main
-> deployed``. Those are the statuses from before ENC-FTR-035; the live arc is ``committed -> pr -> merged-main ->
deploy-init -> deploy-success -> closed`` (with the ``coding-updates`` re-entry), and the checkout service and the
tracker have enforced it ever since. So the preflight called ``deploy-init -> deploy-success`` an invalid transition
while the same ``checkout.advance`` went through, and it knew nothing of a task's arc (``transition_type``): a
``no_code`` task, which goes from ``coding-complete`` straight to ``closed``, was answered as if it were a
``github_pr_deploy`` task.

The MCP server is packaged apart from the Lambdas and cannot import them, so this module is a mirror, and the mirror is
held by a test: ``test_preflight_table_t66_0x.py`` reads the real tables (tracker_mutation, lifecycle_service,
checkout_service) and compares them with this one for every record type, every arc and every pair of statuses, so a
change to one without the other fails there.

What the live path decides, in the order it decides it (and what ``judge`` repeats):

1. checkout_service (tasks only): the target must be a status of the task's arc (``ALLOWED_TRANSITIONS_BY_TYPE``), unless
   it is ``in-progress`` (decided at checkout) or one of the non-forward moves ``mcp_lifecycle_gaps.classify`` allows.
2. tracker_mutation (every record type): the move must be a forward step of ``_VALID_TRANSITIONS`` or a revert of
   ``_REVERT_TRANSITIONS`` (a revert needs ``transition_evidence.revert_reason``). For a checkout-service request two
   arcs add one shortcut each: no_code ``coding-complete -> closed`` and code_only ``merged-main -> closed``.

Reads only: this changes what the preflight says, never what is accepted or refused.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

# tracker_mutation._VALID_TRANSITIONS (lifecycle_service._VALID_TRANSITIONS is the same table).
VALID_TRANSITIONS: Dict[str, Dict[str, Set[str]]] = {
    "feature": {
        "planned": {"in-progress"},
        "in-progress": {"completed"},
        "completed": {"production"},
        "production": {"deprecated"},
    },
    "task": {
        "open": {"in-progress"},
        "in-progress": {"coding-complete"},
        "coding-complete": {"committed"},
        "committed": {"pr"},
        "pr": {"merged-main"},
        "merged-main": {"deploy-init"},
        "deploy-init": {"deploy-success"},
        "deploy-success": {"closed", "coding-updates"},
        "coding-updates": {"coding-complete"},
        "deployed": {"deploy-success"},  # the legacy migration arc (ENC-TSK-704)
    },
    "issue": {
        "open": {"in-progress", "closed"},
        "in-progress": {"closed"},
    },
    "lesson": {
        "draft": {"proposed"},
        "proposed": {"accepted"},
        "accepted": {"active"},
        "active": {"superseded", "archived"},
        "superseded": {"archived"},
    },
    "plan": {
        "drafted": {"started"},
        "started": {"complete", "incomplete"},
        "incomplete": {"started"},
    },
}

# tracker_mutation._REVERT_TRANSITIONS: backward moves, each needing transition_evidence.revert_reason.
REVERT_TRANSITIONS: Dict[str, Dict[str, Set[str]]] = {
    "feature": {
        "in-progress": {"planned"},
        "completed": {"in-progress"},
        "production": {"completed"},
        "deprecated": {"production"},
    },
    "task": {
        "in-progress": {"open"},
        "coding-complete": {"in-progress"},
        "committed": {"coding-complete"},
        "pr": {"committed"},
        "merged-main": {"pr"},
        "deploy-init": {"merged-main"},
        "coding-updates": {"deploy-success"},
    },
    "issue": {
        "in-progress": {"open"},
    },
    "lesson": {
        "proposed": {"draft"},
        "accepted": {"proposed"},
        "active": {"accepted"},
    },
    "plan": {
        "started": {"incomplete"},
    },
}

DEFAULT_ARC = "github_pr_deploy"

# transition_type_matrix.ALLOWED_TRANSITIONS_BY_TYPE: the statuses each arc may be advanced to.
ARC_STATUSES: Dict[str, Tuple[str, ...]] = {
    "github_pr_deploy": ("in-progress", "coding-complete", "committed", "pr", "merged-main", "deploy-init", "deploy-success", "closed"),
    "lambda_deploy": ("in-progress", "coding-complete", "committed", "pr", "merged-main", "deploy-init", "deploy-success", "closed"),
    "web_deploy": ("in-progress", "coding-complete", "committed", "pr", "merged-main", "deploy-init", "deploy-success", "closed"),
    "code_only": ("in-progress", "coding-complete", "committed", "pr", "merged-main", "closed"),
    "no_code": ("in-progress", "coding-complete", "closed"),
}

# tracker_mutation: for a checkout-service request an arc that skips stages gets one extra forward step.
ARC_SHORTCUTS: Dict[str, Tuple[str, str]] = {
    "no_code": ("coding-complete", "closed"),
    "code_only": ("merged-main", "closed"),
}

# mcp_lifecycle_gaps (lane D): the one re-entry and the backward moves checkout.advance accepts, by current status.
REENTRY_TARGET = "coding-updates"
REVERT_TARGETS: Dict[str, Tuple[str, ...]] = {
    "coding-complete": ("in-progress",),
    "committed": ("coding-complete",),
    "pr": ("committed",),
    "merged-main": ("pr",),
    "deploy-init": ("merged-main",),
    "coding-updates": ("deploy-success",),
}

# What transition_evidence each gate wants, by target status. deploy-success and closed depend on the arc
# (transition_type_matrix.DEPLOY_SUCCESS_EVIDENCE and CLOSED_EVIDENCE).
DEPLOY_SUCCESS_KEY: Dict[str, str] = {
    "github_pr_deploy": "deploy_evidence",
    "lambda_deploy": "lambda_deploy_evidence",
    "web_deploy": "web_deploy_evidence",
}
CLOSED_KEY: Dict[str, str] = {
    "github_pr_deploy": "live_validation_evidence",
    "lambda_deploy": "live_validation_evidence",
    "web_deploy": "live_validation_evidence",
    "code_only": "code_on_main_evidence",
    "no_code": "no_code_evidence",
}


def arc_of(record: Mapping[str, Any]) -> str:
    """The arc checkout_service resolves for a task: its transition_type, an unknown or empty value being the default."""
    value = str((record or {}).get("transition_type") or "").strip().lower()
    return value if value in ARC_STATUSES else DEFAULT_ARC


def forward_targets(record_type: str, current: str, arc: Optional[str] = None) -> Set[str]:
    """The forward steps tracker_mutation takes from ``current`` (with the arc's shortcut for a task)."""
    nxt = set(VALID_TRANSITIONS.get(record_type, {}).get(current, set()))
    if record_type == "task" and arc in ARC_SHORTCUTS and ARC_SHORTCUTS[arc][0] == current:
        nxt.add(ARC_SHORTCUTS[arc][1])
    return nxt


def revert_targets(record_type: str, current: str) -> Set[str]:
    return set(REVERT_TRANSITIONS.get(record_type, {}).get(current, set()))


def _task_nonforward(current: str, target: str, arc: str) -> Optional[str]:
    """mcp_lifecycle_gaps.classify: 'reentry', 'revert' or None, for the arc's statuses."""
    allowed = ARC_STATUSES.get(arc, ())
    if not current or not target or current == target:
        return None
    has_deploy = "deploy-success" in allowed
    if target == REENTRY_TARGET:
        return "reentry" if current == "deploy-success" and has_deploy else None
    if target not in REVERT_TARGETS.get(current, ()):
        return None
    if current == REENTRY_TARGET:
        return "revert" if has_deploy else None
    if current not in allowed or target not in allowed:
        return None
    return "revert"


def judge(record_type: str, current: str, target: str, arc: Optional[str] = None) -> Dict[str, Any]:
    """Would the live path accept the move ``current -> target``? ``kind`` is forward, revert, reentry or same.

    For a task the answer is the checkout service's (arc statuses and non-forward moves) and then the tracker's; for any
    other record type it is the tracker's alone. ``reasons`` says why a refused move is refused.
    """
    current = (current or "").strip().lower()
    target = (target or "").strip().lower()
    if current == target:
        return {"allowed": True, "kind": "same", "reasons": ["No status change required."]}
    graph = VALID_TRANSITIONS.get(record_type)
    if graph is None:
        return {"allowed": False, "kind": None, "reasons": [f"Record type '{record_type}' has no status transitions."]}

    if record_type == "task":
        arc = arc if arc in ARC_STATUSES else DEFAULT_ARC
        nonforward = _task_nonforward(current, target, arc)
        if nonforward is None and target != "in-progress" and target not in ARC_STATUSES[arc]:
            return {
                "allowed": False,
                "kind": None,
                "reasons": [
                    f"Status '{target}' is not allowed for transition_type '{arc}'. Allowed: {list(ARC_STATUSES[arc])}"
                    + (" (checkout.release moves a task back to 'open'.)" if target == "open" else "")
                ],
            }

    forward = forward_targets(record_type, current, arc if record_type == "task" else None)
    back = revert_targets(record_type, current)
    if target in forward:
        if record_type == "task" and target == REENTRY_TARGET:
            return {"allowed": True, "kind": "reentry", "reasons": []}  # the one re-entry: no reason is asked
        return {"allowed": True, "kind": "forward", "reasons": []}
    if target in back:
        return {"allowed": True, "kind": "revert", "reasons": ["Revert transition requires transition_evidence.revert_reason."]}
    arc_note = f" for a '{arc}' task" if record_type == "task" else ""
    return {
        "allowed": False,
        "kind": None,
        "reasons": [
            f"Invalid transition from '{current}' to '{target}'{arc_note}. "
            f"Forward: {sorted(forward)}; backward (with a revert_reason): {sorted(back)}."
        ],
    }


def evidence_requirements(arc: str) -> Dict[str, Dict[str, Any]]:
    """The evidence each gate of a task's arc asks for, as the checkout service's own schemas name the fields."""
    arc = arc if arc in ARC_STATUSES else DEFAULT_ARC
    out: Dict[str, Dict[str, Any]] = {}
    statuses = ARC_STATUSES[arc]
    if "committed" in statuses:
        out["committed"] = {
            "required": ["transition_evidence.commit_sha"],
            "notes": "commit_sha must be a 40-char hex SHA on the task's repo; it returns the CCI.",
        }
    if "merged-main" in statuses:
        out["merged-main"] = {
            "required": ["transition_evidence.pr_id", "transition_evidence.merged_at"],
            "notes": "pr_id is the merged pull request number and merged_at its exact merged_at; github.pr.status returns both.",
        }
    if arc in DEPLOY_SUCCESS_KEY:
        key = DEPLOY_SUCCESS_KEY[arc]
        out["deploy-success"] = {
            "required": [f"transition_evidence.{key}"],
            "notes": "The deploy proof for this arc (matrix v1); a Jobs-API job object for github_pr_deploy (github.run.jobs returns one).",
        }
    key = CLOSED_KEY.get(arc)
    if key:
        out["closed"] = {"required": [f"transition_evidence.{key}"], "notes": "The closing evidence for this arc."}
    return out


def path_to_terminal(record_type: str, current: str, terminal: str, arc: Optional[str] = None) -> List[str]:
    """The forward statuses from ``current`` to ``terminal`` that ``judge`` accepts (an arc's shortcut included)."""
    path: List[str] = []
    seen = {current}
    cursor = current
    while cursor != terminal:
        options = sorted(t for t in forward_targets(record_type, cursor, arc) if judge(record_type, cursor, t, arc)["allowed"])
        if not options:
            return []
        # prefer the step that is not a re-entry
        nxt = next((o for o in options if o != REENTRY_TARGET), options[0])
        if nxt in seen:
            return []
        path.append(nxt)
        seen.add(nxt)
        cursor = nxt
    return path
