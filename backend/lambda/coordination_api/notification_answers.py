"""ENC-TSK-U10-0C (ENC-PLN-115): answer a notification button (contract DOC-E7C59DE2B722 2.3, 2.4).

POST /api/v1/coordination/notifications/answer. The handler is chosen by the prefix of the
opaque notification_id. The escalation handler never decides on its own: it reads the card,
refuses what a button cannot answer, and calls the same decide function as the inbox routes,
so principal, allow-list, self-review, step-up, state, expiry, precondition, hash-chain and
apply checks are all that function's. Nothing from the request is trusted beyond the
authenticated principal: the project, escalation and etag in notification_id are only used to
find the card and to refuse a changed one. The host module is injected, as in notify_v2.
"""
import base64
import hashlib
import json
import os
import re
from typing import Any, Callable, Dict, Optional, Tuple

from native_push import SUBJECT_VERSION_RE, server_risk
from notify_v2 import _NOTIFY_RISKS

ROUTE = "/api/v1/coordination/notifications/answer"
_BODY_MAX_BYTES = 16 * 1024
_NOTIFICATION_ID_MAX = 512
_ACTION_ID_MAX = 64
_TEXT_MAX = 1000
_IDEMPOTENCY_KEY_MAX = 200
_PROJECT_RE = re.compile(r"\A[a-z0-9_\-]{1,64}\Z")
_ESCALATION_RE = re.compile(r"\A[A-Za-z0-9\-]{1,64}\Z")
_ETAG_RE = re.compile(r"\A[0-9a-f]{32}\Z")
_ACTIONS = {"approve": "approve", "deny": "deny", "deny_with_note": "deny"}

_CHANGED = (False, "This request changed. Open Enceladus.", "card_changed")
_CHOOSE = (False, "Open Enceladus to choose.", "choose_in_app")
_OPEN = (False, "Open Enceladus to decide this one.", "open_app")
_ERROR = (False, "Something went wrong. Open Enceladus.", "error")
_UNKNOWN = (False, "Open Enceladus.", "unknown_notification")

Outcome = Tuple[bool, str, str]


# Card statuses after a verdict, as the person knows them.
_STATUS_WORDS = {"applying": "approved", "applied": "approved", "failed": "approved",
                 "denied_with_guidance": "denied"}


def _already(status: str) -> Outcome:
    word = _STATUS_WORDS.get(status, status.replace("_", " ")) or "decided"
    return (False, f"Already {word}.", "already_decided")


def _reply(d: Any, outcome: Outcome) -> Dict[str, Any]:
    ok, line, state = outcome
    return d._response(200, {"ok": ok, "line": line, "state": state})


def _parse(event: Dict[str, Any]) -> Optional[Tuple[str, str, str]]:
    """(notification_id, action_id, text), or None for a malformed body."""
    raw = event.get("body")
    if not isinstance(raw, str):
        return None
    try:
        if event.get("isBase64Encoded"):
            raw = base64.b64decode(raw).decode("utf-8")
        if len(raw.encode("utf-8")) > _BODY_MAX_BYTES:
            return None
        body = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(body, dict):
        return None
    notification_id, action_id, text = body.get("notification_id"), body.get("action_id"), body.get("text")
    text = "" if text is None else text
    if (not isinstance(notification_id, str) or not 1 <= len(notification_id) <= _NOTIFICATION_ID_MAX
            or not isinstance(action_id, str) or not 1 <= len(action_id) <= _ACTION_ID_MAX
            or not isinstance(text, str) or len(text) > _TEXT_MAX):
        return None
    return notification_id, action_id, text


def _replay(d: Any, escalation: Dict[str, Any], log: list, prior: Dict[str, Any]) -> Outcome:
    """The first result, rebuilt from the decision log; no write."""
    note = prior.get("note")
    if prior.get("verdict") == "deny":
        return (True, "Denied with your note.", "denied_with_note") if note else (True, "Denied.", "denied")
    outcome = next((e for e in log if e.get("event") in ("executed", "execution_failed")
                    and e.get("idempotencyKey") == prior.get("idempotencyKey")), None)
    if outcome is None:
        return (True, "Approved; open Enceladus to check it applied.", "approved")
    if outcome.get("event") == "execution_failed":
        return (True, "Approved; apply failed, open Enceladus.", "apply_failed")
    if d._escalation_subject_type(escalation) == d._PRODUCER_DELEGATED_SUBJECT:
        return (True, "Approved.", "approved")
    return (True, "Approved and applied.", "approved")


def _prior_decision(d: Any, escalation: Dict[str, Any], key: str, action_id: str, etag: str,
                    note: str, claims: Dict[str, Any]) -> Optional[Outcome]:
    """None when ``key`` is unused on this card. A used key answers the first result only for
    the same principal, action, card etag and note. Another approver (the same button gives the
    same key) is told the card's status; anything else is refused as changed."""
    log = d._escalation_decision_log(escalation)
    prior = next((e for e in log if e.get("event") == "decided" and e.get("idempotencyKey") == key), None)
    if prior is None:
        return None
    if not d._verify_decision_chain(log)[0]:
        return _OPEN
    actor = prior.get("actor") if isinstance(prior.get("actor"), dict) else {}
    if str(actor.get("sub") or "") != str(claims.get("sub") or ""):
        return _already(str(escalation.get("status") or ""))
    if (prior.get("proof_method") != f"notification_action:{action_id}"
            or d._gate_etag_norm(str(prior.get("cardEtag") or "")) != etag
            or str(prior.get("note") or "") != note):
        return _CHANGED
    return _replay(d, escalation, log, prior)


def _from_decide(d: Any, resp: Dict[str, Any], action_id: str) -> Optional[Outcome]:
    """Map the decide function's response; None means pass it through (auth refusal)."""
    status = int(resp.get("statusCode") or 0)
    try:
        out = json.loads(resp.get("body") or "{}")
    except (ValueError, TypeError):
        out = {}
    out = out if isinstance(out, dict) else {}
    details = (out.get("error_envelope") or {}).get("details") or {}
    reason = str(out.get("reason") or details.get("reason") or "")
    if status == 200:
        verdict = _ACTIONS[action_id]
        if verdict == "deny":
            return ((True, "Denied with your note.", "denied_with_note") if action_id == "deny_with_note"
                    else (True, "Denied.", "denied"))
        if out.get("apply_error"):
            return (True, "Approved; apply failed, open Enceladus.", "apply_failed")
        if out.get("applied"):
            return (True, "Approved and applied.", "approved")
        return (True, "Approved.", "approved")
    if status == 403:
        if reason == "self_review":
            return (False, "You filed this request.", "self_review")
        if reason in ("step_up_required", "passkey_required", "step_up_rejected"):
            return (False, "Open Enceladus to sign in again for this one.", "step_up_required")
        return None
    if status == 401:
        return None
    if status == 404:
        return (False, "This request no longer exists.", "not_found")
    if status == 410:
        return (False, "This request expired.", "expired")
    if status == 412 or reason in ("call_changed", "idempotency_key_reused"):
        return _CHANGED
    if reason == "candidate_required":
        return _CHOOSE
    if status == 409:
        current = str(out.get("status") or details.get("status") or "")
        return _OPEN if reason == "log_integrity" else _already(current)
    if status in (422, 428):
        return _OPEN
    return _ERROR


def _within_approve_limit(d: Any, escalation: Dict[str, Any]) -> bool:
    """True when the server's risk for the card (the one the push showed) is at or below
    NOTIFY_ANSWER_MAX_APPROVE_RISK (default critical). A missing or unknown stored risk takes the
    kind's default. An unknown setting refuses."""
    limit = os.environ.get("NOTIFY_ANSWER_MAX_APPROVE_RISK", "").strip().lower() or "critical"
    risk = server_risk(escalation, d._escalation_subject_type(escalation), d._GATE_KIND_DEFAULTS)
    return limit in _NOTIFY_RISKS and _NOTIFY_RISKS.index(risk) <= _NOTIFY_RISKS.index(limit)


def _answer_escalation(d: Any, notification_id: str, action_id: str, text: str,
                       event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    parts = notification_id.split(":")
    if len(parts) != 5:
        return _reply(d, _UNKNOWN)
    _prefix, project_id, escalation_id, etag, seen_version = parts
    if not (_PROJECT_RE.match(project_id) and _ESCALATION_RE.match(escalation_id) and _ETAG_RE.match(etag)
            and SUBJECT_VERSION_RE.match(seen_version)):
        return _reply(d, _UNKNOWN)
    verdict = _ACTIONS.get(action_id)
    if verdict is None:
        return _reply(d, (False, "Open Enceladus.", "unknown_action"))
    note = text.strip() if action_id == "deny_with_note" else ""
    if action_id == "deny_with_note" and not note:
        return _reply(d, (False, "Write a note to deny with a note.", "note_required"))
    key = d._gate_header(event, "Idempotency-Key")
    if len(key) > _IDEMPOTENCY_KEY_MAX:
        return d._error(400, "Idempotency-Key is too long.")
    key = key or hashlib.sha256(f"{notification_id}\n{action_id}".encode("utf-8")).hexdigest()

    escalation = d._read_escalation_item(project_id, escalation_id)
    if escalation is None:
        return _reply(d, (False, "This request no longer exists.", "not_found"))
    prior = _prior_decision(d, escalation, key, action_id, etag, note, claims)
    if prior is not None:
        return _reply(d, prior)
    status = str(escalation.get("status") or "")
    if status != "requested":
        return _reply(d, _already(status))
    if d._gate_etag_norm(d._escalation_etag(escalation)) != etag:
        return _reply(d, _CHANGED)
    if d._escalation_json_attr(escalation, "candidates"):
        return _reply(d, _CHOOSE)
    if verdict == "approve" and not _within_approve_limit(d, escalation):
        return _reply(d, _OPEN)

    body: Dict[str, Any] = {}
    if note:
        body["guidance_note"] = note
    if verdict == "approve":
        basis, _stored = d._escalation_call_basis(escalation, None)
        body["callHash"] = d._gate_call_hash(basis)
        # The target version the push showed, never a fresh read: the decide function's own
        # subject check then refuses a record that moved since the send.
        if seen_version != "-":
            body["subject_version"] = seen_version
    # If-Match carries the etag the push showed: the decide function compares it again on its
    # own read and pins the card's updated_at in the conditional write.
    decide_event = {"headers": {"If-Match": f'"{etag}"', "Idempotency-Key": key}, "body": json.dumps(body)}
    resp = d._handle_escalation_decision(
        project_id, escalation_id, verdict, decide_event, claims,
        proof_method=f"notification_action:{action_id}")
    outcome = _from_decide(d, resp, action_id)
    if outcome is None:
        return resp
    if outcome[2] == "already_decided":  # lost a race: a twin of this very request may have won
        current = d._read_escalation_item(project_id, escalation_id) or {}
        outcome = _prior_decision(d, current, key, action_id, etag, note, claims) or _already(
            str(current.get("status") or ""))
    return _reply(d, outcome)


# notification_id prefix -> handler
_HANDLERS: Dict[str, Callable[..., Dict[str, Any]]] = {"escalation": _answer_escalation}


def handle(d: Any, event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    # ENC-TSK-U13 / ENC-ISS-961: the same cross-site guard as approve/deny, before parsing.
    refusal = d._decision_request_guard(event)
    if refusal is not None:
        d._log_escalation_refusal("", "", "notification_answer", event, refusal)
        return refusal
    if (not d._is_cognito_session(claims) or not d._is_human_cognito_principal(claims)
            or not d._is_allowlisted_escalation_decider(claims)):
        return d._error(403, "Answering a notification requires an allow-listed human approver.")
    parsed = _parse(event)
    if parsed is None:
        return d._error(400, "notification_id and action_id are required; text is at most 1000 characters.")
    notification_id, action_id, text = parsed
    handler = _HANDLERS.get(notification_id.split(":", 1)[0])
    if handler is None:
        return _reply(d, _UNKNOWN)
    try:
        return handler(d, notification_id, action_id, text, event, claims)
    except Exception as exc:  # noqa: BLE001 -- the person gets a line, never a stack trace
        d.logger.error("notification answer failed: %s", type(exc).__name__)
        return _reply(d, _ERROR)
