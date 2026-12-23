"""mcp_lifecycle_gaps.py -- lane D of ENC-PLN-109: an agent with only the MCP can go back.

ENC-TSK-T66-0P (G4 and G7 of DOC-D7ABE84D1344; io's requirement that everything an agent
does from task creation to close is supported through the MCP).

G4. ``checkout.advance`` accepts the one re-entry the lifecycle primer documents
    (deploy-success -> coding-updates, then coding-complete from there) and the backward moves of
    the tracker's own revert table, each with ``transition_evidence.revert_reason``. The tracker
    (tracker_mutation) already validates both; before this module only a human PWA override could
    reach them, because ``ALLOWED_TRANSITIONS_BY_TYPE`` lists forward statuses only.
    Evidence from the earlier pass must not satisfy the later gates:
      * moves that put the commit back in play (to coding-updates, in-progress or coding-complete) clear
        the CAI and CCI tokens, issue a fresh CAI at coding-complete, and write one worklog line with the
        reset marker; the reset time is read back from the task's history at the next gates;
      * merged-main then refuses a pull request merged before that time (the earlier pass's pull request);
      * deploy-success then refuses a deploy, lambda or web evidence object stamped before that time.
    Moves that leave the commit alone (to committed, pr, merged-main, deploy-init) keep the tokens.

G7. The code_only closed gate compares the commit with a base branch. It read ``github_base_branch``
    (default ``main``), a field no MCP action sets. The base now follows the task's deploy_target the way
    the pull request desk already does: gamma -> the repo registry's working branch (enceladus: v4/main);
    anything else, including a task that names no target, stays ``main``. A registry that cannot be read
    leaves ``main``, which is the stricter answer.

Pure functions only; nothing here imports AWS or GitHub. The wiring is in lambda_function.py.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Optional, Sequence

REENTRY_TARGET = "coding-updates"
RESET_MARKER = "[NON-FORWARD-RESET]"
NON_FORWARD_MARKER = "[NON-FORWARD]"

# tracker_mutation._REVERT_TRANSITIONS["task"], without the move to 'open' (that is checkout.release).
REVERT_TARGETS: Mapping[str, Sequence[str]] = {
    "coding-complete": ("in-progress",),
    "committed": ("coding-complete",),
    "pr": ("committed",),
    "merged-main": ("pr",),
    "deploy-init": ("merged-main",),
    "coding-updates": ("deploy-success",),
}

# A move that lands here may change which commit the task delivers: the earlier pass's evidence is stale.
PASS_RESETTING_TARGETS = frozenset({"in-progress", "coding-complete", REENTRY_TARGET})

# The deploy-success evidence objects and the one timestamp in each that says when the deploy happened.
EVIDENCE_TIME_FIELD: Mapping[str, str] = {
    "deploy_evidence": "completed_at",
    "lambda_deploy_evidence": "updated_at",
    "web_deploy_evidence": "checked_at",
}


@dataclass(frozen=True)
class NonForward:
    kind: str            # "reentry" or "revert"
    current: str
    target: str
    resets_pass: bool    # the earlier pass's evidence is stale from now on
    clear_tokens: bool   # clear the CAI and CCI of the earlier pass
    issue_cai: bool      # a fresh CAI belongs to the landing status (coding-complete)

    @property
    def needs_reason(self) -> bool:
        return self.kind == "revert"


def classify(
    current_status: str,
    target_status: str,
    transition_type: str,
    allowed_by_type: Mapping[str, Sequence[str]],
) -> Optional[NonForward]:
    """The move, if (current, target) is a legal non-forward pair for this arc; otherwise None.

    None means "not mine": the caller's existing arc check then answers exactly as it did before.
    """
    cur = (current_status or "").strip().lower()
    tgt = (target_status or "").strip().lower()
    allowed = list(allowed_by_type.get(transition_type, ()))
    if not cur or not tgt or cur == tgt:
        return None
    has_deploy = "deploy-success" in allowed

    if tgt == REENTRY_TARGET:
        if cur == "deploy-success" and has_deploy:
            return NonForward("reentry", cur, tgt, True, True, False)
        return None

    if tgt not in REVERT_TARGETS.get(cur, ()):
        return None
    if cur == REENTRY_TARGET:
        # undoing a re-entry: back to the finished deploy
        if not has_deploy:
            return None
        return NonForward("revert", cur, tgt, False, False, False)
    if cur not in allowed or tgt not in allowed:
        return None
    resets = tgt in PASS_RESETTING_TARGETS
    return NonForward("revert", cur, tgt, resets, resets, tgt == "coding-complete")


def revert_reason(transition_evidence: Any) -> str:
    """The reason, only when it is a non-empty string; a number or an object is not a reason."""
    if not isinstance(transition_evidence, dict):
        return ""
    value = transition_evidence.get("revert_reason")
    return value.strip() if isinstance(value, str) else ""


def _parse_time(value: Any) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def reset_time(history: Any) -> Optional[datetime]:
    """When the task's evidence was last reset by a non-forward move, read from its worklog; None if never."""
    latest: Optional[datetime] = None
    for entry in history or []:
        if not isinstance(entry, dict):
            continue
        if RESET_MARKER not in str(entry.get("description") or ""):
            continue
        stamp = _parse_time(entry.get("timestamp"))
        if stamp is not None and (latest is None or stamp > latest):
            latest = stamp
    return latest


def _prior_pr_id(merge_evidence: Any) -> Optional[int]:
    value: Any = merge_evidence
    if isinstance(value, str):
        text = value.strip()
        try:
            value = json.loads(text)
        except ValueError:
            match = re.search(r"pr_id\D{0,4}(\d+)", text)
            return int(match.group(1)) if match else None
    if isinstance(value, dict):
        try:
            return int(value.get("pr_id"))
        except (TypeError, ValueError):
            return None
    return None


def stale_merge_reason(
    reset_at: Optional[datetime],
    prior_merge_evidence: Any,
    pr_id: Any,
    merged_at: Any,
) -> Optional[str]:
    """Why a merged-main claim belongs to an earlier pass; None when it does not (or nothing was reset)."""
    if reset_at is None:
        return None
    merged = _parse_time(merged_at)
    stamp = reset_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    if merged is not None and merged <= reset_at:
        return (
            f"merged_at {merged_at} is not after {stamp}, when this task went back to rework its commit. "
            "That pull request belongs to the earlier pass; open and merge a new one for the new commit."
        )
    prior = _prior_pr_id(prior_merge_evidence)
    try:
        incoming = int(pr_id)
    except (TypeError, ValueError):
        incoming = None
    if prior is not None and incoming is not None and prior == incoming:
        return (
            f"pull request {incoming} was the merge evidence of the earlier pass (the task went back at {stamp}); "
            "it cannot satisfy this pass."
        )
    return None


def stale_evidence_reason(reset_at: Optional[datetime], evidence_key: str, evidence: Any) -> Optional[str]:
    """Why a deploy-success evidence object was made before the task went back; None when it was not."""
    field = EVIDENCE_TIME_FIELD.get(evidence_key)
    if reset_at is None or not field or not isinstance(evidence, dict):
        return None
    stamp = _parse_time(evidence.get(field))
    if stamp is None or stamp > reset_at:
        return None
    return (
        f"transition_evidence.{evidence_key}.{field} ({evidence.get(field)}) is not after "
        f"{reset_at.strftime('%Y-%m-%dT%H:%M:%SZ')}, when this task went back to rework its commit: "
        "it is the earlier pass's evidence. Deploy the new commit and give the new evidence."
    )


def audit_note(move: NonForward, provider: str, reason: str, cleared: Iterable[str], issued: Iterable[str]) -> str:
    parts = [
        f"{NON_FORWARD_MARKER} {move.kind} {move.current} -> {move.target} by {provider}.",
    ]
    if reason:
        parts.append(f"reason: {reason[:500]}")
    cleared = list(cleared)
    issued = list(issued)
    if cleared:
        parts.append("cleared: " + ", ".join(cleared) + ".")
    if issued:
        parts.append("issued: " + ", ".join(issued) + ".")
    if move.resets_pass:
        # the marker itself is written BEFORE the move (reset_marker_note); this line only says what followed
        parts.append("evidence of the earlier pass no longer satisfies the later gates.")
    return " ".join(parts)


def reset_marker_note(move: NonForward, provider: str, reason: str) -> str:
    """The worklog line that carries RESET_MARKER. Written before the status moves, so that a failed write refuses the
    move: a marker without a move only makes the later gates stricter, a move without a marker would let the earlier
    pass's evidence satisfy them again."""
    parts = [f"{RESET_MARKER} {move.kind} {move.current} -> {move.target} by {provider}."]
    if reason:
        parts.append(f"reason: {reason[:500]}")
    parts.append("evidence of the earlier pass no longer satisfies the later gates.")
    return " ".join(parts)


def is_recommit(move: Optional[NonForward], target: str, transition_evidence: Any) -> bool:
    """pr -> committed WITH a commit_sha is the normal way to commit again on an open pull request. It is not a plain
    revert: the committed gate runs in full (the commit is validated, a new CCI is issued, the old one is superseded)."""
    if move is None or move.kind != "revert" or move.current != "pr" or target != "committed":
        return False
    return isinstance(transition_evidence, Mapping) and bool(str(transition_evidence.get("commit_sha") or "").strip())


def closed_base_branch(task: Mapping[str, Any], registry_entry: Optional[Mapping[str, Any]]) -> str:
    """The branch a code_only close compares its commit with (G7)."""
    explicit = str(task.get("github_base_branch") or "").strip()
    if explicit:
        return explicit
    target = str(task.get("deploy_target") or "").strip().lower()
    if target == "gamma" and registry_entry:
        working = str(registry_entry.get("default_ref") or "").strip()
        if working:
            return working
    return "main"
