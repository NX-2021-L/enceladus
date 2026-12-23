"""delivery_lease.py -- the delivery lease: io's grant of one repo to one session.

ENC-TSK-T66-0A (BRD DOC-DAA271DB76AF section 5.5, D-24, A-14).

The server sees every surface as the same person on one OAuth client, so nothing in the sign-in
tells a chat from a delivery host. The fact the server does authenticate is the session: its id is
server-minted and its Session Claim ID is checked on agent-origin mutations. A lease binds one repo
to one such session, and io grants it.

How a lease comes to exist (the only way):

1. A session ASKS: it files an ENC-FTR-121 approval card, mutation_type ``delivery_lease``
   (tracker_mutation's mutation-handler registry). Filing writes a card, never a lease.
2. io APPROVES the card in his queue (an allow-listed human Cognito principal; coordination_api).
3. The approved card's apply handler (``grant``) is the single writer of a lease item. It runs only
   from ``escalation/{id}/apply``, which refuses any card that is not approved.

No function here is reachable from a session-callable action that writes: ``grant`` is called by the
apply handler, ``revoke`` by the io-only revoke route, and ``check`` / ``read`` only read.

The lease is one item in the existing tracker table, key (project, ``delivery-lease#<owner/repo>``),
so there is one lease per repo. A new grant REPLACES the old one by a conditional write on
``lease_seq`` AND on io's approval time: a grant whose approval is not later than the current
lease's approval, or than any revoke, is refused, so an older approved card that is re-driven
after a failure can never replace a newer lease or bring back a revoked one. The deadline counts
from io's approval, not from the apply. It ends on io's revoke, on the session's retirement, or at
its deadline (default 7 days, at most 14), and ``check`` reads all three at every call. A revoke
keeps the item in place as a marker; nothing is deleted. No scheduler is involved.

The item carries ``principal_kind``, empty for now: the seam for the reopen threshold in BRD 3.2.

Honest limit (BRD 5.5): a Session Claim ID is a bearer fact. The lease proves io chose that session;
it does not prove which process is speaking.

This module is pure: it imports nothing from AWS, and the DynamoDB helpers take a low-level client.
It is vendored to function roots through ``.build_extras`` from this one source.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Mapping, Optional

__all__ = [
    "RECORD_PREFIX",
    "DEFAULT_TTL_DAYS",
    "MAX_TTL_DAYS",
    "LeaseError",
    "LeaseCheck",
    "lease_record_id",
    "normalize_repo",
    "validate_request_payload",
    "grant",
    "revoke",
    "read",
    "check",
    "parse_timestamp",
    "WRITE_VERB_REFUSAL",
]

RECORD_PREFIX = "delivery-lease#"
DEFAULT_TTL_DAYS = 7
MAX_TTL_DAYS = 14

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SESSION_RE = re.compile(r"^ENC-SES-[A-Z0-9]{2,}$")
_TS = "%Y-%m-%dT%H:%M:%SZ"

#: Text for a write verb refused for want of a lease (BRD 5.5: the rule and the way to ask).
WRITE_VERB_REFUSAL = (
    "Write verbs on this repo need the delivery lease (BRD DOC-DAA271DB76AF section 5.5, A-14). "
    "io grants it to one server-minted session at a time. Ask for it by filing an escalation "
    "(mutation_type delivery_lease, payload {repo, session_id}) against the task you are delivering; "
    "io approves it in his queue."
)


class LeaseError(ValueError):
    """A lease rule was broken. ``code`` is stable."""

    def __init__(self, message: str, code: str = "INVALID_INPUT"):
        super().__init__(message)
        self.code = code


class LeaseCheck:
    """The answer of ``check``: allowed or not, why, and the lease read (never a secret)."""

    __slots__ = ("allowed", "reason", "lease")

    def __init__(self, allowed: bool, reason: str, lease: Optional[Dict[str, Any]] = None):
        self.allowed = allowed
        self.reason = reason  # "ok" or one of the refusal reasons below
        self.lease = lease

    def as_dict(self) -> Dict[str, Any]:
        return {"allowed": self.allowed, "reason": self.reason, "lease": self.lease}


# Refusal reasons returned by ``check`` (stable strings).
NO_LEASE = "no_lease"
NOT_HOLDER = "session_not_holder"
REVOKED = "revoked"
EXPIRED = "expired"
SESSION_RETIRED = "session_retired"
SESSION_UNKNOWN = "session_unknown"


def normalize_repo(value: Any) -> Optional[str]:
    text = str(value or "").strip()
    return text if _REPO_RE.match(text) and ".." not in text.split("/") else None


def lease_record_id(repo: str) -> str:
    name = normalize_repo(repo)
    if not name:
        raise LeaseError("repo must be 'owner/name'")
    return f"{RECORD_PREFIX}{name.lower()}"


def _now_default() -> datetime:
    return datetime.now(timezone.utc)


def _fmt(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime(_TS)


def _parse(value: Any) -> Optional[datetime]:
    """A UTC timestamp, in the stored second-resolution form or ISO 8601 with a Z or an offset."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.strptime(text, _TS).replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None  # a timestamp with no zone is not trusted
    return parsed.astimezone(timezone.utc).replace(microsecond=0)


def parse_timestamp(value: Any) -> Optional[datetime]:
    return _parse(value)


def validate_request_payload(payload: Any) -> str:
    """Request-time check of a lease card's payload. '' when fine, else the reason."""
    if not isinstance(payload, Mapping):
        return "payload must be an object"
    unknown = sorted(set(payload) - {"repo", "session_id", "ttl_days", "merge_when_green"})
    if unknown:
        return f"unknown payload field '{unknown[0]}'"
    if not normalize_repo(payload.get("repo")):
        return "payload.repo must be 'owner/name'"
    if not _SESSION_RE.match(str(payload.get("session_id") or "")):
        return "payload.session_id must be a server-minted ENC-SES id"
    ttl = payload.get("ttl_days")
    if ttl is not None:
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not (1 <= ttl <= MAX_TTL_DAYS):
            return f"payload.ttl_days must be an integer from 1 to {MAX_TTL_DAYS} (default {DEFAULT_TTL_DAYS})"
    mwg = payload.get("merge_when_green")
    if mwg is not None and not isinstance(mwg, bool):
        return "payload.merge_when_green must be true or false (default false)"
    return ""


# ---------------------------------------------------------------------------
# DynamoDB (low-level client; tracker table, key project_id + record_id)
# ---------------------------------------------------------------------------

def _s(value: str) -> Dict[str, str]:
    return {"S": value}


def _from_item(item: Mapping[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, raw in item.items():
        if "S" in raw:
            out[key] = raw["S"]
        elif "N" in raw:
            out[key] = int(raw["N"])
        elif "BOOL" in raw:
            out[key] = bool(raw["BOOL"])
    return out


def _write_source(write_source: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """The write_source map the governance audit reads: a known channel, never empty."""
    ws = dict(write_source or {})
    return {"M": {
        "channel": _s(str(ws.get("channel") or "mutation_api")),
        "provider": _s(str(ws.get("provider") or "")),
        "timestamp": _s(_fmt(_now_default())),
    }}


def read(ddb: Any, table: str, project_id: str, repo: str) -> Optional[Dict[str, Any]]:
    """The lease item for this repo (consistent read), or None."""
    resp = ddb.get_item(
        TableName=table,
        Key={"project_id": _s(project_id), "record_id": _s(lease_record_id(repo))},
        ConsistentRead=True,
    )
    item = resp.get("Item")
    return _from_item(item) if item else None


def _is_conditional_failure(exc: Exception) -> bool:
    return str(getattr(exc, "response", {}).get("Error", {}).get("Code", "")) == "ConditionalCheckFailedException"


def grant(
    ddb: Any,
    table: str,
    *,
    project_id: str,
    repo: str,
    session_id: str,
    escalation_id: str,
    granted_by: str,
    approved_at: datetime,
    now: Optional[datetime] = None,
    ttl_days: Optional[int] = None,
    merge_when_green: bool = False,
    write_source: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Write the lease for this repo, replacing any earlier one by a conditional write.

    The one writer. Callers: tracker_mutation's apply handler for an APPROVED ``delivery_lease``
    card, and nothing else. ``granted_by`` is io's decider identity and ``approved_at`` io's
    approval time, both taken from the approved card; either missing refuses. The deadline is
    ``approved_at`` plus the ttl, never the apply time, and a grant whose deadline has already
    passed is refused (a card re-driven long after its approval). A grant whose approval is not
    LATER than the current lease's approval, and than any revoke, is refused: the write condition
    carries the same rule, so a racing older card cannot slip past the read.
    """
    if not str(granted_by or "").strip():
        raise LeaseError("a lease needs the approver recorded on the approved card", "NO_APPROVER")
    approved = _parse(_fmt(approved_at)) if isinstance(approved_at, datetime) and approved_at.tzinfo else None
    if approved is None:
        raise LeaseError("a lease needs the approval time recorded on the approved card", "NO_APPROVAL_TIME")
    if not _SESSION_RE.match(str(session_id or "")):
        raise LeaseError("session_id must be a server-minted ENC-SES id")
    if not isinstance(merge_when_green, bool):
        raise LeaseError("merge_when_green must be true or false")
    ttl = DEFAULT_TTL_DAYS if ttl_days is None else ttl_days
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not (1 <= ttl <= MAX_TTL_DAYS):
        raise LeaseError(f"ttl_days must be an integer from 1 to {MAX_TTL_DAYS}")
    name = normalize_repo(repo)
    if not name:
        raise LeaseError("repo must be 'owner/name'")
    deadline = approved + timedelta(days=ttl)
    if deadline <= (now or _now_default()):
        raise LeaseError(
            f"the approval of {_fmt(approved)} plus {ttl} days has already ended; ask again and have io approve a new card",
            "APPROVAL_EXPIRED",
        )
    record_id = lease_record_id(name)
    key = {"project_id": _s(project_id), "record_id": _s(record_id)}

    prior = read(ddb, table, project_id, name)
    prior_seq = int(prior["lease_seq"]) if prior and "lease_seq" in prior else 0
    last_revoked = ""
    if prior:
        newest_prior_event = max(
            (t for t in (_parse(prior.get("approved_at")), _parse(prior.get("revoked_at")), _parse(prior.get("last_revoked_at"))) if t),
            default=None,
        )
        if newest_prior_event is not None and approved <= newest_prior_event:
            raise LeaseError(
                "this approval is not later than the current lease's approval or its revoke; an older card "
                "cannot replace a newer lease or bring back a revoked one",
                "STALE_APPROVAL",
            )
        last_revoked = str(prior.get("revoked_at") or prior.get("last_revoked_at") or "")
    stamp = _fmt(approved)
    item = {
        **key,
        "item_id": _s(record_id),
        "record_type": _s("delivery_lease"),
        # A marker write: the feed and graph stream pipes drop write_kind=marker (ENC-TSK-S47-0B). A
        # lease is internal authority state read by key, not a record that belongs in a feed.
        "write_kind": _s("marker"),
        "write_source": _write_source(write_source),  # a known channel, so the governance audit stays quiet
        "repo": _s(name),
        "session_id": _s(session_id),
        "granted_by": _s(str(granted_by).strip()),
        "escalation_id": _s(str(escalation_id or "")),
        "approved_at": _s(stamp),
        "granted_at": _s(stamp),
        "deadline": _s(_fmt(deadline)),
        "ttl_days": {"N": str(ttl)},
        # io's word for merges, recorded here and enforced by the merge verb (W3-B). Set fresh by every
        # grant, never inherited from the lease it replaces.
        "merge_when_green": {"BOOL": merge_when_green},
        "lease_seq": {"N": str(prior_seq + 1)},
        "principal_kind": _s(""),  # the seam for the reopen threshold, BRD 3.2: empty for now
    }
    if last_revoked:
        item["last_revoked_at"] = _s(last_revoked)  # memory of the revoke this grant followed
    if prior:
        condition = (
            "attribute_exists(record_id) AND lease_seq = :prior AND approved_at < :approved "
            "AND (attribute_not_exists(revoked_at) OR revoked_at < :approved)"
        )
        values = {":prior": {"N": str(prior_seq)}, ":approved": _s(stamp)}
    else:
        condition = "attribute_not_exists(record_id)"
        values = {}
    try:
        kwargs: Dict[str, Any] = {"TableName": table, "Item": item, "ConditionExpression": condition}
        if values:
            kwargs["ExpressionAttributeValues"] = values
        ddb.put_item(**kwargs)
    except Exception as exc:  # noqa: BLE001
        if _is_conditional_failure(exc):
            raise LeaseError(
                "another grant or a revoke landed first, or this approval is not the latest; "
                "the lease changed while this one was applied",
                "LEASE_CONFLICT",
            ) from None
        raise
    return {**_from_item(item), "replaced_session_id": (prior or {}).get("session_id", "")}


def revoke(
    ddb: Any,
    table: str,
    *,
    project_id: str,
    repo: str,
    revoked_by: str,
    now: Optional[datetime] = None,
    write_source: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """End the lease at io's word. Idempotent: an already-revoked lease is returned as it is.

    The item stays in place as a marker (revoked_at, revoked_by); nothing is deleted."""
    if not str(revoked_by or "").strip():
        raise LeaseError("a revoke needs the revoking principal", "NO_PRINCIPAL")
    name = normalize_repo(repo)
    if not name:
        raise LeaseError("repo must be 'owner/name'")
    lease = read(ddb, table, project_id, name)
    if not lease:
        raise LeaseError(f"no lease exists for {name}", "NO_LEASE")
    if lease.get("revoked_at"):
        return lease
    stamp = _fmt(now or _now_default())
    try:
        ddb.update_item(
            TableName=table,
            Key={"project_id": _s(project_id), "record_id": _s(lease_record_id(name))},
            UpdateExpression="SET revoked_at = :at, revoked_by = :by, write_kind = :wk, write_source = :ws",
            ConditionExpression="attribute_exists(record_id) AND attribute_not_exists(revoked_at) AND lease_seq = :seq",
            ExpressionAttributeValues={
                ":at": _s(stamp),
                ":by": _s(str(revoked_by).strip()),
                ":wk": _s("marker"),  # still internal authority state: the stream pipes drop it
                ":ws": _write_source(write_source),
                ":seq": {"N": str(lease.get("lease_seq", 0))},
            },
        )
    except Exception as exc:  # noqa: BLE001
        if _is_conditional_failure(exc):
            raise LeaseError("the lease changed while it was being revoked; read it and retry", "LEASE_CONFLICT") from None
        raise
    return {**lease, "revoked_at": stamp, "revoked_by": str(revoked_by).strip()}


def check(
    ddb: Any,
    table: str,
    *,
    project_id: str,
    repo: str,
    session_id: str,
    session_status: Callable[[str], Optional[str]],
    now: Optional[datetime] = None,
) -> LeaseCheck:
    """Does this session hold a live lease on this repo right now? Read at every call.

    Order: a lease must exist; it must name this session; it must not be revoked; its deadline must
    be ahead; the session must still be live. ``session_status(session_id)`` returns the session's
    status ('allocated', 'claimed', 'retired') or None when the record is gone.
    """
    name = normalize_repo(repo)
    if not name:
        return LeaseCheck(False, NO_LEASE)
    lease = read(ddb, table, project_id, name)
    if not lease:
        return LeaseCheck(False, NO_LEASE)
    view = _public_view(lease)
    if lease.get("session_id") != session_id:
        return LeaseCheck(False, NOT_HOLDER, view)
    if lease.get("revoked_at"):
        return LeaseCheck(False, REVOKED, view)
    deadline = _parse(lease.get("deadline"))
    if deadline is None or deadline <= (now or _now_default()):
        return LeaseCheck(False, EXPIRED, view)  # an unreadable deadline fails closed
    status = session_status(session_id)
    if status is None:
        return LeaseCheck(False, SESSION_UNKNOWN, view)
    if status not in ("allocated", "claimed"):
        return LeaseCheck(False, SESSION_RETIRED, view)
    return LeaseCheck(True, "ok", view)


def _public_view(lease: Mapping[str, Any]) -> Dict[str, Any]:
    """What any authenticated caller may read. The approver's and the revoker's identities stay on the
    stored item (and in the escalation's own record); here they read as a plain "io", since only io's
    approval can create a lease and only io's revoke can end one."""
    keys = (
        "repo", "session_id", "approved_at", "granted_at", "deadline", "ttl_days", "escalation_id",
        "lease_seq", "principal_kind", "revoked_at", "last_revoked_at",
    )
    view = {k: lease[k] for k in keys if k in lease}
    view["merge_when_green"] = lease.get("merge_when_green") is True  # absent (older item) reads false
    if lease.get("granted_by"):
        view["approved_by"] = "io"
    if lease.get("revoked_by"):
        view["revoked_by"] = "io"
    return view
