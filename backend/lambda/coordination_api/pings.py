"""ENC-FTR-154 governed pings: rows, condition check, claim-then-send (ENC-TSK-T48).

Design: DOC-419261DC0870 sections 4.1 to 4.7; io's rulings R1 to R4.

A ping is a one-shot push io asks for. It is a small row in the existing push table, never a
tracker record: it creates no feed item, graph node, escalation or gate card, and it changes no
other record. All pings share one partition (pk ``PING``), so the checker reads them with one
small query on the existing coordination clock. Finished rows are pruned by the checker after
RETAIN_FINISHED_DAYS, because the push table has no TTL.

Row contract (shared with the ping.* actions, ENC-TSK-T49)::

    pk            "PING"
    sk, ping_id   "PING-<12 hex>"  (server-minted)
    project_id    project that holds the target record (gamma keeps ENC-* ids under its own
                  project rows, so reads are keyed by project_id, never by id prefix)
    trigger_kind  status | criterion | plan_complete | judgment
    record_id     target record ("" allowed only for judgment)
    record_type   task | issue | feature | plan | lesson ("" for judgment without a record)
    target_status status kind only: fires when the record is at or past it
    criterion_index  criterion kind only: fires when that criterion's evidence is accepted
    label         short text io gave (<= 120 chars)
    state         armed | fired | cancelled | expired
    armed_at, deadline_at, expires_at   ISO 8601 UTC (Z)
    armed_by      arming session id (provenance only; a ping is not bound to a session)
    overdue_sent_at   set once the single overdue push went out (the ping stays armed)
    claim, claimed_at transient: an in-flight send ("fire" | "overdue"); stale after CLAIM_STALE_S
    fired_at, fired_status, fired_reason, evidence_id, delivered, finished_at

Rules (section 4.4): a ping fires once; a passed deadline sends one overdue push and the ping stays
armed; it expires silently EXPIRY_DAYS after arming; a record that reaches a terminal state by any
route fires it, and the detailed text gives the actual status. The host module is injected as in
notify_v2 (``d`` is late-bound so tests can patch the host's helpers).
"""
import datetime as dt
import os
import re
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

import notify_v2

d: Any = None  # the hosting lambda_function module

# The existing push table (no new table). A named constant so the write_kind guard classifies these
# writes as a non-tracker table (ENC-TSK-S47-0B): ping rows are not tracker or document records.
PINGS_TABLE = notify_v2.PUSH_SUBSCRIPTIONS_TABLE
PING_PK = "PING"
PING_KIND = "ping"  # notify v2 type id; off by default on every device (ES-R1)
DEFAULT_DEADLINE_HOURS = 8  # R3
EXPIRY_DAYS = 7
CLAIM_STALE_S = 300  # > the coordination function's 120 s timeout
RETAIN_FINISHED_DAYS = 7
CHECK_BUDGET_S = 40.0
LABEL_MAX = 120

TRIGGER_KINDS = ("status", "criterion", "plan_complete", "judgment")
RECORD_TRIGGERS = ("status", "criterion", "plan_complete")
LIVE_STATES = ("armed",)
FINISHED_STATES = ("fired", "cancelled", "expired")

_PING_ID_RE = re.compile(r"^PING-[0-9a-f]{12}$")
_RECORD_ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,7}-(TSK|ISS|FTR|PLN|LSN)-[0-9A-Z]{1,12}(-[0-9A-Z]{1,12})?$")
_DOC_ID_RE = re.compile(r"^DOC-[0-9A-F]{12}$")
_PROJECT_RE = re.compile(r"^[a-z][a-z0-9_\-]{0,63}$")
_SEGMENT_TYPE = {"TSK": "task", "ISS": "issue", "FTR": "feature", "PLN": "plan", "LSN": "lesson"}

# Status order per record type. A status trigger fires at or past its target, because a record can
# pass through a status between two checks. Aliases map legacy names onto the modern order.
_ORDER: Dict[str, List[str]] = {
    "task": ["open", "in-progress", "coding-complete", "committed", "pr", "merged-main",
             "deploy-init", "deploy-success", "closed"],
    "issue": ["open", "in-progress", "closed"],
    "feature": ["planned", "in-progress", "completed", "production"],
    "plan": ["drafted", "started", "complete"],
    "lesson": ["draft", "proposed", "accepted", "active"],
}
_ALIASES: Dict[str, Dict[str, str]] = {
    "task": {"pushed": "pr", "deployed": "deploy-success", "coding-updates": "in-progress"},
}
# Reached by any route, these end the record: every record trigger on it fires.
TERMINAL: Dict[str, Tuple[str, ...]] = {
    "task": ("closed",),
    "issue": ("closed",),
    "feature": ("production", "deprecated"),
    "plan": ("complete", "incomplete"),
    "lesson": ("superseded", "archived"),
}


# --------------------------------------------------------------------------- helpers

def _bind(host: Any) -> None:
    global d
    d = host


def _now() -> dt.datetime:
    return d._gate_now()


def _fmt(ts: dt.datetime) -> str:
    return d._gate_fmt(ts)


def _parse(value: Any) -> Optional[dt.datetime]:
    return d._gate_parse_ts(value)




def record_type_of(record_id: str) -> Optional[str]:
    parts = str(record_id or "").upper().split("-")
    return _SEGMENT_TYPE.get(parts[1]) if len(parts) >= 3 else None


def status_rank(record_type: str, status: str) -> Optional[int]:
    order = _ORDER.get(record_type) or []
    status = _ALIASES.get(record_type, {}).get(status, status)
    return order.index(status) if status in order else None


def valid_target_statuses(record_type: str) -> List[str]:
    return list(_ORDER.get(record_type, [])) + [s for s in TERMINAL.get(record_type, ()) if s not in _ORDER.get(record_type, [])]


def push_topic(ping_id: str) -> str:
    """Web Push Topic header for a ping (ENC-TSK-T56).

    Apple's push service decodes the Topic as base64url and answers 400 BadWebPushTopic for a value
    it cannot decode: the 17-character ping id (length 1 mod 4) was refused. The id without its dash
    is 16 URL-safe characters, still unique per ping, so a repeated push for one ping still collapses."""
    topic = re.sub(r"[^A-Za-z0-9_-]", "", ping_id.replace("-", ""))[:32]
    if len(topic) % 4 == 1:
        topic = topic[:-1]
    return topic or "ping"


def app_link(project_id: str, ref: str) -> str:
    """PWA deep link: /<project>/<type>/<id> for a tracker record, /document/<id> for a document."""
    base = notify_v2.APP_BASE_URL.rstrip("/")
    if _DOC_ID_RE.match(ref or ""):
        return f"{base}/document/{ref}"
    rtype = record_type_of(ref)
    if rtype and project_id:
        return f"{base}/{project_id}/{rtype}/{ref}"
    return f"{base}/"


# --------------------------------------------------------------------------- row contract

def validate_trigger(trigger: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    """Normalize a trigger spec. Returns (trigger, '') or (None, reason). Pure: no I/O.

    {"kind": "status", "record_id": X, "status": S}
    {"kind": "criterion", "record_id": X, "criterion_index": N}   (0-based)
    {"kind": "plan_complete", "record_id": ENC-PLN-...}
    {"kind": "judgment", "record_id": optional X}                  (fired by an agent with evidence)
    """
    if not isinstance(trigger, dict):
        return None, "trigger must be an object."
    kind = str(trigger.get("kind") or "").strip()
    if kind not in TRIGGER_KINDS:
        return None, f"trigger.kind must be one of {list(TRIGGER_KINDS)}."
    record_id = str(trigger.get("record_id") or "").strip().upper()
    if record_id and not _RECORD_ID_RE.match(record_id):
        return None, "trigger.record_id must be a tracker record id (e.g. ENC-TSK-T48)."
    if kind in RECORD_TRIGGERS and not record_id:
        return None, f"trigger.record_id is required for a {kind} trigger."
    rtype = record_type_of(record_id) if record_id else ""
    out: Dict[str, Any] = {"kind": kind, "record_id": record_id, "record_type": rtype or ""}
    if kind == "status":
        status = str(trigger.get("status") or "").strip().lower()
        if status not in valid_target_statuses(rtype):
            return None, f"trigger.status must be one of {valid_target_statuses(rtype)} for a {rtype}."
        out["target_status"] = status
    elif kind == "criterion":
        idx = trigger.get("criterion_index")
        if isinstance(idx, bool) or not isinstance(idx, int) or not 0 <= idx < 100:
            return None, "trigger.criterion_index must be a 0-based integer."
        out["criterion_index"] = idx
    elif kind == "plan_complete" and rtype != "plan":
        return None, "trigger.record_id must be a plan for a plan_complete trigger."
    return out, ""


def new_row(project_id: str, trigger: Dict[str, Any], label: str, armed_by: str,
            now: dt.datetime, deadline_at: Optional[dt.datetime] = None) -> Dict[str, Any]:
    """Build a fresh armed row (plain values; serialize with ``to_item``). ``trigger`` is validated."""
    deadline = deadline_at or (now + dt.timedelta(hours=DEFAULT_DEADLINE_HOURS))
    row: Dict[str, Any] = {
        "pk": PING_PK, "ping_id": f"PING-{uuid.uuid4().hex[:12]}",
        "project_id": project_id, "trigger_kind": trigger["kind"],
        "record_id": trigger.get("record_id") or "", "record_type": trigger.get("record_type") or "",
        "label": " ".join(str(label or "").split())[:LABEL_MAX],
        "state": "armed", "armed_at": _fmt(now), "deadline_at": _fmt(deadline),
        "expires_at": _fmt(now + dt.timedelta(days=EXPIRY_DAYS)),
        "armed_by": str(armed_by or "")[:64],
    }
    row["sk"] = row["ping_id"]
    if "target_status" in trigger:
        row["target_status"] = trigger["target_status"]
    if "criterion_index" in trigger:
        row["criterion_index"] = int(trigger["criterion_index"])
    return row


def to_item(row: Dict[str, Any]) -> Dict[str, Any]:
    return {k: d._serialize(v) for k, v in row.items() if v is not None}


def from_item(item: Dict[str, Any]) -> Dict[str, Any]:
    row = d._deserialize(item)
    if "criterion_index" in row:
        row["criterion_index"] = int(row["criterion_index"])
    if "delivered" in row:
        row["delivered"] = int(row["delivered"])
    return row


def public_view(row: Dict[str, Any], now: Optional[dt.datetime] = None) -> Dict[str, Any]:
    """Wire shape for ping.list / ping.arm. ``overdue`` is derived: armed with its overdue push sent."""
    keys = ("ping_id", "project_id", "trigger_kind", "record_id", "target_status", "criterion_index",
            "label", "state", "armed_at", "deadline_at", "expires_at", "armed_by", "overdue_sent_at",
            "fired_at", "fired_status", "fired_reason", "evidence_id", "delivered", "finished_at")
    out = {k: row[k] for k in keys if k in row and row[k] not in (None, "")}
    out["overdue"] = bool(row.get("state") == "armed" and row.get("overdue_sent_at"))
    return out


# --------------------------------------------------------------------------- storage

def put_new(row: Dict[str, Any]) -> None:
    d._get_ddb().put_item(TableName=PINGS_TABLE, Item=to_item(row),
                          ConditionExpression="attribute_not_exists(pk)")


def get_row(ping_id: str) -> Optional[Dict[str, Any]]:
    if not _PING_ID_RE.match(str(ping_id or "")):
        return None
    item = d._get_ddb().get_item(TableName=PINGS_TABLE, Key={"pk": {"S": PING_PK}, "sk": {"S": ping_id}},
                                 ConsistentRead=True).get("Item")
    return from_item(item) if item else None


def all_rows() -> List[Dict[str, Any]]:
    ddb, rows, kwargs = d._get_ddb(), [], {}
    while True:
        out = ddb.query(TableName=PINGS_TABLE, KeyConditionExpression="pk = :pk",
                        ExpressionAttributeValues={":pk": {"S": PING_PK}}, **kwargs)
        rows.extend(from_item(i) for i in out.get("Items", []))
        if not out.get("LastEvaluatedKey"):
            return rows
        kwargs = {"ExclusiveStartKey": out["LastEvaluatedKey"]}


def _key(row: Dict[str, Any]) -> Dict[str, Any]:
    return {"pk": {"S": PING_PK}, "sk": {"S": row["ping_id"]}}


def _conditional_failed(exc: Exception) -> bool:
    code = getattr(exc, "response", {}).get("Error", {}).get("Code") if hasattr(exc, "response") else None
    return code == "ConditionalCheckFailedException" or "ConditionalCheckFailed" in type(exc).__name__


def claim(row: Dict[str, Any], event: str, now: dt.datetime) -> Optional[str]:
    """Claim the row for one send. Returns the claim timestamp, or None if someone else holds it.

    The claim is a conditional write: only an armed row with no claim, or a stale one (older than
    CLAIM_STALE_S, i.e. a send that died before it finished), can be claimed. An overdue claim also
    requires that the overdue push was never sent. A crash between claim and finish therefore
    re-sends after the stale window: the rare failure is a duplicate push, never a lost ping."""
    stamp = _fmt(now)
    cond = "#s = :armed AND (attribute_not_exists(claimed_at) OR claimed_at < :stale)"
    if event == "overdue":
        cond += " AND attribute_not_exists(overdue_sent_at)"
    try:
        d._get_ddb().update_item(
            TableName=PINGS_TABLE, Key=_key(row),
            UpdateExpression="SET #c = :ev, claimed_at = :now",
            ConditionExpression=cond,
            ExpressionAttributeNames={"#s": "state", "#c": "claim"},
            ExpressionAttributeValues={":armed": {"S": "armed"}, ":ev": {"S": event}, ":now": {"S": stamp},
                                       ":stale": {"S": _fmt(now - dt.timedelta(seconds=CLAIM_STALE_S))}})
    except Exception as exc:  # noqa: BLE001
        if _conditional_failed(exc):
            return None
        raise
    return stamp


def _finish_claim(row: Dict[str, Any], stamp: str, set_expr: str, values: Dict[str, Any]) -> bool:
    try:
        d._get_ddb().update_item(
            TableName=PINGS_TABLE, Key=_key(row),
            UpdateExpression=f"SET {set_expr} REMOVE #c, claimed_at",
            ConditionExpression="claimed_at = :mine",
            # DynamoDB rejects a declared name no expression uses: the overdue finish never sets #s.
            ExpressionAttributeNames={"#c": "claim", **({"#s": "state"} if "#s" in set_expr else {})},
            ExpressionAttributeValues={":mine": {"S": stamp}, **{k: d._serialize(v) for k, v in values.items()}})
        return True
    except Exception as exc:  # noqa: BLE001
        if _conditional_failed(exc):
            d.logger.warning("ping %s claim was taken over before finish", row.get("ping_id"))
            return False
        raise


def set_final(row: Dict[str, Any], state: str, now: dt.datetime, condition_state: str = "armed") -> bool:
    """Move an unclaimed (or stale-claimed) armed row to cancelled/expired without a push."""
    try:
        d._get_ddb().update_item(
            TableName=PINGS_TABLE, Key=_key(row),
            UpdateExpression="SET #s = :st, finished_at = :now REMOVE #c, claimed_at",
            ConditionExpression="#s = :cur AND (attribute_not_exists(claimed_at) OR claimed_at < :stale)",
            ExpressionAttributeNames={"#s": "state", "#c": "claim"},
            ExpressionAttributeValues={":st": {"S": state}, ":now": {"S": _fmt(now)}, ":cur": {"S": condition_state},
                                       ":stale": {"S": _fmt(now - dt.timedelta(seconds=CLAIM_STALE_S))}})
        return True
    except Exception as exc:  # noqa: BLE001
        if _conditional_failed(exc):
            return False
        raise


# --------------------------------------------------------------------------- condition

def read_record(project_id: str, record_id: str) -> Optional[Dict[str, Any]]:
    rtype = record_type_of(record_id)
    if not rtype or not project_id:
        return None
    item = d._get_ddb().get_item(
        TableName=d.TRACKER_TABLE,
        Key={"project_id": d._serialize(project_id), "record_id": d._serialize(f"{rtype}#{record_id}")},
        ConsistentRead=True).get("Item")
    return d._deserialize(item) if item else None


def evaluate(row: Dict[str, Any], record: Optional[Dict[str, Any]]) -> Tuple[bool, str, str]:
    """(met, actual_status, reason) for a record trigger against the record as read now.

    reason is "condition" when the trigger itself is met and "terminal" when the record ended by
    another route (for example a task closed by escalation before the named criterion was stamped).
    A missing record never fires."""
    if not record:
        return False, "", ""
    rtype = row.get("record_type") or record_type_of(row.get("record_id", "")) or ""
    status = str(record.get("status") or "").strip().lower()
    kind = row.get("trigger_kind")
    met = False
    if kind == "status":
        target = row.get("target_status") or ""
        cur, want = status_rank(rtype, status), status_rank(rtype, target)
        met = status == target or (cur is not None and want is not None and cur >= want)
    elif kind == "criterion":
        crits = record.get("acceptance_criteria") or []
        idx = int(row.get("criterion_index", -1))
        if 0 <= idx < len(crits):
            c = crits[idx]
            met = isinstance(c, dict) and c.get("evidence_acceptance") is True
    elif kind == "plan_complete":
        met = status == "complete"
    if met:
        return True, status, "condition"
    if status in TERMINAL.get(rtype, ()):
        return True, status, "terminal"
    return False, status, ""


# --------------------------------------------------------------------------- push

def render(row: Dict[str, Any], event: str, level: int, actual_status: str = "",
           evidence_id: str = "") -> Dict[str, Any]:
    """Notify v2 DeclarativePushPayload for a ping (section 4.5).

    Generic text is fixed. Detailed text adds the record id, the actual status and the label. For a
    judgment trigger it names the cited evidence and does not claim the server checked the judgment.
    One tap opens the record, or the evidence document for a judgment trigger."""
    fired = event == "fire"
    project_id = row.get("project_id") or ""
    record_id = row.get("record_id") or ""
    label = row.get("label") or ""
    if fired and row.get("trigger_kind") == "judgment" and evidence_id:
        navigate = app_link(project_id, evidence_id)
    else:
        navigate = app_link(project_id, record_id) if record_id else app_link(project_id, evidence_id)
    if level == 0:
        title = "Ping"
        body = "A ping you set has fired." if fired else "A ping you set is overdue."
    else:
        title = "Ping fired" if fired else "Ping overdue"
        if fired and row.get("trigger_kind") == "judgment":
            head = f"{record_id} " if record_id else ""
            body = f"{head}evidence {evidence_id}: {label}"
        elif record_id:
            body = f"{record_id} {actual_status or 'status unknown'}: {label}"
        else:
            body = f"Still waiting: {label}"
    body = " ".join(body.split())
    if len(body) > 200:
        body = body[:199].rstrip() + "…"
    return {"web_push": 8030, "notification": {"title": title, "body": body, "navigate": navigate}}


def deliver(row: Dict[str, Any], event: str, now: dt.datetime, actual_status: str = "",
            reason: str = "", evidence_id: str = "",
            fanout: Optional[Callable[..., int]] = None) -> Optional[Dict[str, Any]]:
    """Claim, push, finish. Returns the outcome, or None when the claim was not won.

    ``event`` is "fire" (the ping ends: state fired) or "overdue" (one push; the ping stays armed)."""
    stamp = claim(row, event, now)
    if stamp is None:
        return None
    sender = fanout or (lambda kind, rend, topic: notify_v2.notify_fanout(d, kind, rend, topic))
    sent = sender(PING_KIND, lambda level: render(row, event, level, actual_status, evidence_id),
                  push_topic(row["ping_id"]))
    finished_at = _fmt(_now())
    if event == "fire":
        values = {":fired": "fired", ":at": finished_at, ":fs": actual_status or "",
                  ":fr": reason or "", ":n": int(sent)}
        expr = "#s = :fired, fired_at = :at, finished_at = :at, fired_status = :fs, fired_reason = :fr, delivered = :n"
        if evidence_id:
            values[":ev_id"] = evidence_id
            expr += ", evidence_id = :ev_id"
        _finish_claim(row, stamp, expr, values)
    else:
        _finish_claim(row, stamp, "overdue_sent_at = :at", {":at": finished_at})
    return {"ping_id": row["ping_id"], "event": event, "delivered": int(sent),
            "actual_status": actual_status, "reason": reason}


# --------------------------------------------------------------------------- checker

def check(host: Any, now: Optional[dt.datetime] = None, budget_s: float = CHECK_BUDGET_S) -> Dict[str, Any]:
    """One pass over every ping row, on the existing coordination clock (section 4.7).

    For each armed row: expire it after EXPIRY_DAYS; otherwise, for a record trigger, read the
    record once and fire if met; otherwise send the single overdue push once the deadline passed.
    Finished rows older than RETAIN_FINISHED_DAYS are deleted. With no rows the cost is one query.
    One bad row never stops the rest."""
    _bind(host)
    started = dt.datetime.now(dt.timezone.utc)
    now = now or _now()
    summary = {"rows": 0, "armed": 0, "fired": 0, "overdue": 0, "expired": 0, "pruned": 0, "errors": 0,
               "skipped_budget": 0}
    rows = all_rows()
    summary["rows"] = len(rows)
    retain_cut = now - dt.timedelta(days=RETAIN_FINISHED_DAYS)
    stale_cut = now - dt.timedelta(seconds=CLAIM_STALE_S)
    for row in rows:
        try:
            state = row.get("state")
            if state in FINISHED_STATES:
                fin = _parse(row.get("finished_at"))
                if fin is not None and fin < retain_cut:
                    d._get_ddb().delete_item(TableName=PINGS_TABLE, Key=_key(row))
                    summary["pruned"] += 1
                continue
            if state != "armed":
                continue
            summary["armed"] += 1
            if (dt.datetime.now(dt.timezone.utc) - started).total_seconds() > budget_s:
                summary["skipped_budget"] += 1
                continue
            claimed = _parse(row.get("claimed_at"))
            if claimed is not None and claimed >= stale_cut:
                continue  # a send is in flight (judgment fire or another checker)
            expires = _parse(row.get("expires_at"))
            if expires is not None and now >= expires:
                if set_final(row, "expired", now):
                    summary["expired"] += 1
                continue
            if row.get("trigger_kind") in RECORD_TRIGGERS:
                met, actual, reason = evaluate(row, read_record(row.get("project_id", ""), row.get("record_id", "")))
                if met:
                    if deliver(row, "fire", now, actual, reason):
                        summary["fired"] += 1
                    continue
            deadline = _parse(row.get("deadline_at"))
            if deadline is not None and now >= deadline and not row.get("overdue_sent_at"):
                current = ""
                if row.get("record_id"):
                    rec = read_record(row.get("project_id", ""), row.get("record_id", ""))
                    current = str((rec or {}).get("status") or "")
                if deliver(row, "overdue", now, current):
                    summary["overdue"] += 1
        except Exception as exc:  # noqa: BLE001 -- one row never stops the rest
            summary["errors"] += 1
            d.logger.warning("ping check failed ping=%s: %s", row.get("ping_id"), exc)
    return summary


def run_isolated(host: Any) -> Dict[str, Any]:
    """Entry from the scheduled coordination call. Never raises, so it cannot affect the batch poll."""
    try:
        if str(os.environ.get("PINGS_DISABLED", "")).lower() in ("1", "true"):
            return {"skipped": "disabled"}
        result = check(host)
        if result.get("armed") or result.get("pruned") or result.get("errors"):
            host.logger.info("[INFO] ping check %s", result)
        return result
    except Exception as exc:  # noqa: BLE001
        try:
            host.logger.error("ping check failed: %s", exc)
        except Exception:  # noqa: BLE001
            pass
        return {"error": str(exc)[:200]}


# --------------------------------------------------------------------------- routes (ENC-TSK-T49)

PATH_PREFIX = "/api/v1/coordination/pings"
MAX_LIVE_PINGS = 50  # bounds the checker's per-minute work
MAX_DEADLINE_HOURS = EXPIRY_DAYS * 24
LIST_LIMIT = 50
_SESSION_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")


def _caller_allowed(claims: Dict[str, Any]) -> bool:
    """Agents through the MCP server (service credential) or io in the PWA (allow-listed approver)."""
    mode = str((claims or {}).get("auth_mode") or "").strip().lower()
    if mode in ("internal-key", "managed-token"):
        return True
    try:
        return bool(d._is_cognito_session(claims) and d._is_human_cognito_principal(claims)
                    and d._is_allowlisted_escalation_decider(claims))
    except Exception:  # noqa: BLE001
        return False


def evidence_exists(project_id: str, evidence_id: str) -> bool:
    """A judgment fire must cite a record or document that exists. The server checks existence only."""
    ref = str(evidence_id or "").strip()
    if _DOC_ID_RE.match(ref):
        item = d._get_ddb().get_item(TableName=d.DOCUMENTS_TABLE, Key={"document_id": {"S": ref}},
                                     ProjectionExpression="document_id").get("Item")
        return bool(item)
    if _RECORD_ID_RE.match(ref):
        if read_record(project_id, ref):
            return True
        return bool(d._get_tracker_record(ref))  # another project's record, resolved by its prefix
    return False


def _parse_deadline(body: Dict[str, Any], now: dt.datetime) -> Tuple[Optional[dt.datetime], str]:
    if body.get("deadline_at") not in (None, ""):
        at = _parse(body.get("deadline_at"))
        if at is None:
            return None, "deadline_at must be an ISO 8601 time."
    elif body.get("deadline_hours") not in (None, ""):
        hours = body.get("deadline_hours")
        if isinstance(hours, bool) or not isinstance(hours, (int, float)):
            return None, "deadline_hours must be a number."
        at = now + dt.timedelta(hours=float(hours))
    else:
        return now + dt.timedelta(hours=DEFAULT_DEADLINE_HOURS), ""
    if at <= now or at > now + dt.timedelta(hours=MAX_DEADLINE_HOURS):
        return None, f"The deadline must be in the future and at most {MAX_DEADLINE_HOURS} hours away."
    return at, ""


def _arm(event: Dict[str, Any]) -> Dict[str, Any]:
    body = d._json_body(event) or {}
    project_id = str(body.get("project_id") or "").strip()
    if not _PROJECT_RE.match(project_id):
        return d._error(400, "project_id is required.", retryable=False)
    trigger, why = validate_trigger(body.get("trigger"))
    if trigger is None:
        return d._error(400, why, retryable=False)
    label = " ".join(str(body.get("label") or "").split())
    if not 1 <= len(label) <= LABEL_MAX:
        return d._error(400, f"label is required (1-{LABEL_MAX} characters).", retryable=False)
    armed_by = str(body.get("armed_by") or body.get("session_id") or body.get("provider") or "").strip()
    if armed_by and not _SESSION_RE.match(armed_by):
        return d._error(400, "armed_by must be a session id.", retryable=False)
    now = _now()
    deadline, why = _parse_deadline(body, now)
    if deadline is None:
        return d._error(400, why, retryable=False)
    devices = notify_v2.count_enabled_devices(d, PING_KIND)
    if trigger["record_id"]:
        record = read_record(project_id, trigger["record_id"])
        if not record:
            return d._error(404, f"{trigger['record_id']} was not found in project {project_id}.", retryable=False)
        if trigger["kind"] in RECORD_TRIGGERS:
            if trigger["kind"] == "criterion" and int(trigger["criterion_index"]) >= len(record.get("acceptance_criteria") or []):
                return d._error(400, f"{trigger['record_id']} has no acceptance criterion {trigger['criterion_index']} (0-based).",
                                retryable=False)
            probe = {"trigger_kind": trigger["kind"], "record_id": trigger["record_id"],
                     "record_type": trigger["record_type"], "target_status": trigger.get("target_status"),
                     "criterion_index": trigger.get("criterion_index", -1)}
            met, actual, reason = evaluate(probe, record)
            if met:
                return d._response(200, {"success": True, "armed": False, "already_true": True,
                                         "actual_status": actual, "reason": reason, "devices_enabled": devices,
                                         "message": "The condition is already true, so no ping was armed."})
    live = [r for r in all_rows() if r.get("state") == "armed"]
    if len(live) >= MAX_LIVE_PINGS:
        return d._error(429, f"At most {MAX_LIVE_PINGS} pings can be armed at once; cancel one first.",
                        retryable=False)
    row = new_row(project_id, trigger, label, armed_by, now, deadline)
    put_new(row)
    return d._response(201, {"success": True, "armed": True, "ping_id": row["ping_id"],
                             "ping": public_view(row), "devices_enabled": devices})


def _fire(ping_id: str, event: Dict[str, Any]) -> Dict[str, Any]:
    body = d._json_body(event) or {}
    row = get_row(ping_id)
    if not row:
        return d._error(404, f"Ping {ping_id} not found.", retryable=False)
    if row.get("trigger_kind") != "judgment":
        return d._error(409, "Only a judgment ping can be fired by an agent; record triggers are fired by the server.",
                        code="REQUEST_REJECTED", retryable=False)
    if row.get("state") != "armed":
        return d._error(409, f"Ping {ping_id} is {row.get('state')}, not armed.", retryable=False)
    evidence_id = str(body.get("evidence_id") or "").strip().upper()
    if not evidence_id:
        return d._error(400, "evidence_id is required: a record or document id that shows the condition holds.",
                        retryable=False)
    if not evidence_exists(row.get("project_id", ""), evidence_id):
        return d._error(400, f"Evidence {evidence_id} does not exist.", retryable=False)
    outcome = deliver(row, "fire", _now(), "", "judgment", evidence_id)
    if outcome is None:
        return d._error(409, f"Ping {ping_id} is being sent by another caller.", retryable=True)
    return d._response(200, {"success": True, "fired": True, **outcome, "evidence_id": evidence_id})


def _cancel(ping_id: str) -> Dict[str, Any]:
    row = get_row(ping_id)
    if not row:
        return d._error(404, f"Ping {ping_id} not found.", retryable=False)
    if row.get("state") != "armed":
        return d._error(409, f"Ping {ping_id} is {row.get('state')}, not armed.", retryable=False)
    if not set_final(row, "cancelled", _now()):
        return d._error(409, f"Ping {ping_id} changed while cancelling; read it again.", retryable=True)
    row.update({"state": "cancelled"})
    return d._response(200, {"success": True, "cancelled": True, "ping": public_view(get_row(ping_id) or row)})


def _list(event: Dict[str, Any]) -> Dict[str, Any]:
    q = event.get("queryStringParameters") or {}
    project_id = str(q.get("project_id") or "").strip()
    state = str(q.get("state") or "").strip().lower()
    if state and state not in LIVE_STATES + FINISHED_STATES + ("all",):
        return d._error(400, "state must be armed, fired, cancelled, expired or all.", retryable=False)
    rows = all_rows()
    if project_id:
        rows = [r for r in rows if r.get("project_id") == project_id]
    if state and state != "all":
        rows = [r for r in rows if r.get("state") == state]
    rows.sort(key=lambda r: r.get("armed_at") or "", reverse=True)
    return d._response(200, {"success": True, "pings": [public_view(r) for r in rows[:LIST_LIMIT]],
                             "count": len(rows), "devices_enabled": notify_v2.count_enabled_devices(d, PING_KIND)})


def handle(host: Any, method: str, path: str, event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """POST /pings (arm), GET /pings (list), POST /pings/{ping_id}/fire, POST /pings/{ping_id}/cancel."""
    _bind(host)
    if not _caller_allowed(claims):
        return d._error(403, "Pings require a service credential or an allow-listed approver.")
    rest = path[len(PATH_PREFIX):].strip("/") if path.startswith(PATH_PREFIX) else None
    try:
        if rest == "":
            if method == "POST":
                return _arm(event)
            if method == "GET":
                return _list(event)
            return d._error(405, "Method not allowed.")
        match = re.fullmatch(r"(PING-[0-9a-f]{12})/(fire|cancel)", rest or "")
        if match:
            if method != "POST":
                return d._error(405, "Method not allowed.")
            return _fire(match.group(1), event) if match.group(2) == "fire" else _cancel(match.group(1))
        return d._error(404, "Not found.")
    except ValueError as exc:
        return d._error(400, str(exc), retryable=False)
    except Exception as exc:  # noqa: BLE001
        d.logger.error("ping route failed: %s", exc)
        return d._error(500, "Ping request failed.")
