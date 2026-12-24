"""ENC-TSK-Q83 notify v2: per-device escalation web push (contracts/notify/v2).

Routes, storage (PUSHDEV#<principal>/<device_id>) and the SNS-fed sender live
here; lambda_function.py keeps only single-line router hooks. To avoid a
circular import the hosting module is injected: every hook passes it as
``host`` and ``d`` below refers to it (late-bound, so tests may patch the host's
helpers such as _get_ddb or _load_escalation_approver_allowlist).
"""
import base64
import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

import native_push  # ENC-TSK-U10: native iPhone devices (SNS)

d: Any = None  # the hosting lambda_function module, bound by handle()/handle_escalation_push_sns()


def handle(host: Any, method: str, path: str, event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    global d
    d = host
    return _handle_notifications(method, path, event, claims)


PUSH_SUBSCRIPTIONS_TABLE = os.environ.get("PUSH_SUBSCRIPTIONS_TABLE", "enceladus-push-subscriptions")
APP_BASE_URL = os.environ.get("APP_BASE_URL", "https://enceladus.jreese.net/")
PUSH_TTL_SECONDS = 24 * 3600
_NOTIFY_RISKS = ("low", "medium", "high", "critical")
_NOTIFY_KIND_RE = re.compile(r"^[a-z0-9_\-]{1,40}$")
_NOTIFY_MAX_KINDS = 32
_NOTIFY_PATH_PREFIX = "/api/v1/coordination/notifications/"
_NOTIFY_DETAILS = ("detailed", "generic")
_NOTIFY_PLATFORMS = ("ios", "macos", "other")
_NOTIFY_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_.:\-]{8,128}$")
_NOTIFY_GENERIC_BODY = "New escalation awaiting your decision"


def _notify_default_prefs() -> Dict[str, Any]:
    """ES-R1: a new device receives nothing until it opts in per type (absent type == disabled)."""
    return {"types": {}, "detail": "detailed"}


def _notify_normalize_prefs(raw: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    """Validate a v2 devicePreferences body; returns (prefs, '') or (None, reason)."""
    if not isinstance(raw, dict):
        return None, "A JSON object body is required."
    if set(raw) - {"types", "detail"}:
        return None, "Only types and detail are allowed."
    types = raw.get("types")
    if not isinstance(types, dict) or len(types) > _NOTIFY_MAX_KINDS:
        return None, "types must be an object of at most 32 kinds."
    out_types: Dict[str, Any] = {}
    for kind, cfg in types.items():
        if not isinstance(kind, str) or not _NOTIFY_KIND_RE.match(kind) or not isinstance(cfg, dict):
            return None, f"Invalid type entry {kind!r}."
        if not {"enabled", "min_risk"} <= set(cfg) or set(cfg) - {"enabled", "min_risk", "detail"}:
            return None, f"types.{kind} requires enabled and min_risk, plus optional detail."
        if not isinstance(cfg["enabled"], bool):
            return None, f"types.{kind}.enabled must be a boolean."
        if cfg["min_risk"] not in _NOTIFY_RISKS:
            return None, f"types.{kind}.min_risk must be one of {list(_NOTIFY_RISKS)}."
        entry = {"enabled": cfg["enabled"], "min_risk": cfg["min_risk"]}
        if "detail" in cfg:
            if cfg["detail"] not in _NOTIFY_DETAILS:
                return None, f"types.{kind}.detail must be one of {list(_NOTIFY_DETAILS)}."
            entry["detail"] = cfg["detail"]
        out_types[kind] = entry
    if raw.get("detail") not in _NOTIFY_DETAILS:
        return None, f"detail must be one of {list(_NOTIFY_DETAILS)}."
    return {"types": out_types, "detail": raw["detail"]}, ""


def _notify_vapid() -> Dict[str, str]:
    key = os.environ.get("COORDINATION_INTERNAL_API_KEY", "")
    if not key:
        key = next(iter(sorted(d.COORDINATION_INTERNAL_API_KEYS)), "") if d.COORDINATION_INTERNAL_API_KEYS else ""
    return d._webpush.derive_vapid(key, os.environ.get("VAPID_SUBJECT") or "https://jreese.net")


def _notify_pk(email: str) -> str:
    return f"PUSHDEV#{email}"


def _notify_subscription_from_body(body: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    sub = body.get("subscription") if isinstance(body, dict) else None
    if not isinstance(sub, dict):
        return None, "A JSON push subscription is required."
    endpoint = sub.get("endpoint")
    keys = sub.get("keys") if isinstance(sub.get("keys"), dict) else {}
    if d._webpush is None or not d._webpush.endpoint_allowed(endpoint):
        return None, "endpoint must be an https URL on a known push service."
    p256dh, auth = keys.get("p256dh"), keys.get("auth")
    try:
        if (not isinstance(p256dh, str) or not isinstance(auth, str)
                or len(d._webpush.b64u_decode(p256dh)) != 65 or not d._webpush.b64u_decode(auth)):
            raise ValueError("bad keys")
    except Exception:  # noqa: BLE001
        return None, "keys.p256dh and keys.auth are required (base64url)."
    return {"endpoint": endpoint, "p256dh": p256dh, "auth": auth}, ""


def _notify_device_from_item(item: Dict[str, Any]) -> Dict[str, Any]:
    """Wire `device` (no endpoint/keys/prefs ever leave the server)."""
    return {
        "device_id": item["device_id"]["S"], "label": item["label"]["S"],
        "platform": item["platform"]["S"], "created_at": item["created_at"]["S"],
        "last_sent_at": (item.get("last_sent_at") or {}).get("S") or None,
    }


def _notify_prefs_from_item(item: Dict[str, Any]) -> Dict[str, Any]:
    try:
        prefs, _why = _notify_normalize_prefs(json.loads(item["prefs"]["S"]))
        if prefs is not None:
            return prefs
    except (ValueError, TypeError, KeyError):
        pass
    return _notify_default_prefs()


def _purge_legacy_push_rows(email: str) -> int:
    """Idempotent: delete this principal's v1 PUSHSUB#/PUSHPREF# rows. Returns rows deleted."""
    ddb, deleted = d._get_ddb(), 0
    for prefix in ("PUSHSUB#", "PUSHPREF#"):
        items = ddb.query(
            TableName=PUSH_SUBSCRIPTIONS_TABLE, KeyConditionExpression="pk = :pk",
            ExpressionAttributeValues={":pk": {"S": f"{prefix}{email}"}}).get("Items", [])
        for it in items:
            ddb.delete_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": it["pk"], "sk": it["sk"]})
            deleted += 1
    return deleted


_TOPIC_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")


def push_topic(raw: str) -> str:
    """A Web Push ``Topic`` value Apple accepts, stable per input (ENC-TSK-T59).

    Apple's push service decodes the Topic as base64url and answers 400 BadWebPushTopic for a value
    it cannot decode: one whose length is 1 mod 4 (proven on gamma 2026-12-22 with a 13- and a
    17-character id). RFC 8030 also caps it at 32 URL-safe characters. A value that is already valid
    is returned unchanged, so existing collapse keys stay the same. An invalid length gets one "A"
    appended (canonical base64url, accepted by Apple); an over-long or empty value is replaced by a
    hash of the input, so distinct ids keep distinct topics."""
    topic = _TOPIC_UNSAFE.sub("", raw or "")
    if not topic or len(topic) > 32:
        topic = base64.urlsafe_b64encode(hashlib.sha256((raw or "").encode("utf-8")).digest()).decode()[:32]
    if len(topic) % 4 == 1:
        topic += "A"
    return topic


def _notify_send_raw(item: Dict[str, Any], payload: Dict[str, Any], topic: str) -> int:
    endpoint = item["endpoint"]["S"]
    keys = item["keys"]["M"]
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    body = d._webpush.encrypt_aes128gcm(data, keys["p256dh"]["S"], keys["auth"]["S"])
    headers = {**d._webpush.vapid_headers(endpoint, _notify_vapid()),
               "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream",
               "TTL": str(PUSH_TTL_SECONDS), "Urgency": "high", "Topic": push_topic(topic)}
    return int(d._webpush.http_send(endpoint, body, headers))


def _notify_mark_sent(item: Dict[str, Any]) -> None:
    d._get_ddb().update_item(
        TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": item["pk"], "sk": item["sk"]},
        UpdateExpression="SET last_sent_at = :t", ExpressionAttributeValues={":t": {"S": d._gate_fmt(d._gate_now())}})


_NOTIFY_GENERIC_LABELS = frozenset({"iphone", "ipad", "android", "this device", "browser", "ios", "macos", "windows", "web"})


def _prefs_any_enabled(item: Dict[str, Any]) -> bool:
    types = _notify_prefs_from_item(item).get("types") or {}
    return any(isinstance(c, dict) and c.get("enabled") for c in types.values())


def _canonical_same_endpoint(pk: str, device_id: str, ehash: str) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """ENC-TSK-Q94: the principal's existing row to keep for this endpoint, plus the other same-endpoint rows.

    Preference: the row already under ``device_id`` (if it shares the endpoint), else the
    oldest same-endpoint row (the id the client first registered). (None, []) when none match.
    """
    rows = d._get_ddb().query(TableName=PUSH_SUBSCRIPTIONS_TABLE, KeyConditionExpression="pk = :pk",
                              ExpressionAttributeValues={":pk": {"S": pk}}).get("Items", [])
    same = [r for r in rows if (r.get("endpoint_hash") or {}).get("S") == ehash]
    if not same:
        return None, []
    keep = next((r for r in same if r["sk"]["S"] == device_id), None) or min(
        same, key=lambda r: (r.get("created_at") or {}).get("S", ""))
    return keep, [r for r in same if r["sk"]["S"] != keep["sk"]["S"]]


def _inherit_prefs(item: Dict[str, Any], donors: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Default/all-off ``item`` takes the most recently used enabled prefs (and generic label) from donors."""
    if _prefs_any_enabled(item):
        return item
    live = [r for r in donors if _prefs_any_enabled(r)]
    if not live:
        return item
    donor = max(live, key=lambda r: (r.get("last_sent_at") or r.get("created_at") or {}).get("S", ""))
    item = dict(item)
    item["prefs"] = donor["prefs"]
    if donor.get("label") and item["label"]["S"].strip().lower() in _NOTIFY_GENERIC_LABELS:
        item["label"] = donor["label"]
    return item


def _register_native(pk: str, body: Dict[str, Any]) -> Dict[str, Any]:
    """ENC-TSK-U10-0A: POST subscribe with platform ios_native (contract section 2.5)."""
    token, environment, label = body.get("token"), body.get("environment"), body.get("device_name")
    if not isinstance(token, str) or not native_push.TOKEN_RE.match(token):
        return d._error(400, "token must be the hex Apple device token.")
    if environment not in tuple(native_push.ENVIRONMENTS):
        return d._error(400, f"environment must be one of {list(native_push.ENVIRONMENTS)}.")
    if not isinstance(label, str) or not 1 <= len(label.strip()) <= 64:
        return d._error(400, "device_name is required (1-64 chars).")
    app_arn = native_push.platform_app_arn(environment)
    if not app_arn:
        return d._error(503, "native push not configured", retryable=False)
    token = token.lower()
    device_id = native_push.device_id_for(environment, token)
    try:
        arn = native_push.create_endpoint(d._get_sns(), app_arn, token)
        ddb = d._get_ddb()
        existing = ddb.get_item(TableName=PUSH_SUBSCRIPTIONS_TABLE,
                                Key={"pk": {"S": pk}, "sk": {"S": device_id}}).get("Item")
        item = dict(existing) if existing else {
            "pk": {"S": pk}, "sk": {"S": device_id}, "device_id": {"S": device_id},
            "label": {"S": label.strip()}, "created_at": {"S": d._gate_fmt(d._gate_now())},
            "prefs": {"S": json.dumps(_notify_default_prefs(), separators=(",", ":"))}}
        item.update({"platform": {"S": native_push.PLATFORM}, "environment": {"S": environment},
                     "endpoint": {"S": arn},
                     "endpoint_hash": {"S": hashlib.sha256(arn.encode("utf-8")).hexdigest()}})
        ddb.put_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Item=item)
    except native_push.NotConfigured as exc:
        d.logger.warning("native push not configured: %s", exc)
        return d._error(503, "native push not configured", retryable=False)
    except native_push.InvalidToken:
        return d._error(400, "invalid device token")
    except Exception as exc:  # noqa: BLE001
        d.logger.error("native device registration failed: %s", native_push.error_code(exc))
        return d._error(500, "Failed to save device.")
    return d._response(200, _notify_device_from_item(item))


def _handle_notifications(method: str, path: str, event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """Notify v2 routes (contracts/notify/v2). Approver allow-list only; fails closed."""
    if d._webpush is None:
        return d._error(503, "Web push is unavailable.")
    if (not d._is_cognito_session(claims) or not d._is_human_cognito_principal(claims)
            or not d._is_allowlisted_escalation_decider(claims)):
        return d._error(403, "Notifications require an allow-listed escalation approver.")
    email = str(claims.get("email") or "").strip().lower()
    rest = path[len(_NOTIFY_PATH_PREFIX):].strip("/") if path.startswith(_NOTIFY_PATH_PREFIX) else ""
    parts = rest.split("/") if rest else []
    if parts == ["vapid-public-key"]:
        if method != "GET":
            return d._error(405, "Method not allowed.")
        try:
            public_key = _notify_vapid()["public"]
        except Exception as exc:  # noqa: BLE001
            d.logger.error("vapid derivation failed: %s", exc)
            return d._error(503, "Web push key unavailable.")
        return d._response(200, {"public_key": public_key})
    # v1 principal-level routes are removed (x-removed).
    if parts == ["preferences"] or (parts == ["subscribe"] and method == "DELETE"):
        return d._error(410, "Removed in notify v2: use /notifications/devices and "
                           "/notifications/devices/{device_id}/preferences.", code="GONE")
    ddb = d._get_ddb()
    pk = _notify_pk(email)

    def _body() -> Any:
        try:
            return d._json_body(event)
        except Exception:  # noqa: BLE001
            return None

    if parts == ["subscribe"]:
        if method != "POST":
            return d._error(405, "Method not allowed.")
        body = _body()
        if not isinstance(body, dict):
            return d._error(400, "A JSON object body is required.")
        if body.get("platform") == native_push.PLATFORM:
            return _register_native(pk, body)
        device_id = body.get("device_id")
        if not isinstance(device_id, str) or not _NOTIFY_DEVICE_ID_RE.match(device_id):
            return d._error(400, "device_id is required (8-128 chars).")
        label, platform = body.get("label"), body.get("platform")
        if not isinstance(label, str) or not 1 <= len(label.strip()) <= 64:
            return d._error(400, "label is required (1-64 chars).")
        if platform not in _NOTIFY_PLATFORMS:
            return d._error(400, f"platform must be one of {list(_NOTIFY_PLATFORMS)}.")
        sub, why = _notify_subscription_from_body(body)
        if sub is None:
            return d._error(400, why)
        try:
            try:
                _purge_legacy_push_rows(email)
            except Exception as exc:  # noqa: BLE001 -- purge is best-effort and retried next subscribe
                d.logger.warning("legacy push purge failed: %s", exc)
            ehash = hashlib.sha256(sub["endpoint"].encode("utf-8")).hexdigest()
            keep, dupes = None, []
            try:
                keep, dupes = _canonical_same_endpoint(pk, device_id, ehash)
            except Exception as exc:  # noqa: BLE001 -- dedupe is best-effort; sender also dedupes
                d.logger.warning("same-endpoint lookup failed: %s", exc)
            existing = keep or ddb.get_item(TableName=PUSH_SUBSCRIPTIONS_TABLE,
                                            Key={"pk": {"S": pk}, "sk": {"S": device_id}}).get("Item")
            item = dict(existing) if existing else {
                "pk": {"S": pk}, "sk": {"S": device_id}, "device_id": {"S": device_id},
                "label": {"S": label.strip()}, "created_at": {"S": d._gate_fmt(d._gate_now())},
                "prefs": {"S": json.dumps(_notify_default_prefs(), separators=(",", ":"))}}
            # Re-subscribe replaces endpoint/keys (and platform); keeps prefs, label, created_at.
            # An existing same-endpoint row wins: its device_id is the canonical one returned.
            item.update({
                "platform": {"S": platform}, "endpoint": {"S": sub["endpoint"]},
                "keys": {"M": {"p256dh": {"S": sub["p256dh"]}, "auth": {"S": sub["auth"]}}},
                "endpoint_hash": {"S": ehash}})
            item = _inherit_prefs(item, dupes)
            ddb.put_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Item=item)
            for r in dupes:
                try:
                    ddb.delete_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": r["pk"], "sk": r["sk"]})
                except Exception as exc:  # noqa: BLE001
                    d.logger.warning("same-endpoint duplicate delete failed: %s", exc)
        except Exception as exc:  # noqa: BLE001
            d.logger.error("push device write failed: %s", exc)
            return d._error(500, "Failed to save device.")
        return d._response(200, _notify_device_from_item(item))

    if parts == ["devices"]:
        if method != "GET":
            return d._error(405, "Method not allowed.")
        try:
            items = ddb.query(TableName=PUSH_SUBSCRIPTIONS_TABLE, KeyConditionExpression="pk = :pk",
                              ExpressionAttributeValues={":pk": {"S": pk}}).get("Items", [])
        except Exception as exc:  # noqa: BLE001
            d.logger.error("push device list failed: %s", exc)
            return d._error(500, "Failed to list devices.")
        return d._response(200, {"devices": [_notify_device_from_item(i) for i in items]})

    if len(parts) >= 2 and parts[0] == "devices" and (len(parts) == 2 or parts[2:] in (["preferences"], ["test"])):
        device_id, sub_route = parts[1], (parts[2] if len(parts) == 3 else "")
        try:
            item = ddb.get_item(TableName=PUSH_SUBSCRIPTIONS_TABLE,
                                Key={"pk": {"S": pk}, "sk": {"S": device_id}}).get("Item")
        except Exception as exc:  # noqa: BLE001
            d.logger.error("push device read failed: %s", exc)
            return d._error(500, "Failed to read device.")
        if not item:
            return d._error(404, "Device not found.")
        try:
            if sub_route == "preferences":
                if method == "GET":
                    return d._response(200, _notify_prefs_from_item(item))
                if method == "PUT":
                    prefs, why = _notify_normalize_prefs(_body())
                    if prefs is None:
                        return d._error(400, why)
                    ddb.update_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": item["pk"], "sk": item["sk"]},
                                    UpdateExpression="SET prefs = :p",
                                    ExpressionAttributeValues={":p": {"S": json.dumps(prefs, separators=(",", ":"))}})
                    return d._response(200, prefs)
                return d._error(405, "Method not allowed.")
            if sub_route == "test":
                if method != "POST":
                    return d._error(405, "Method not allowed.")
                if native_push.is_native(item):
                    ok = _notify_send_native(item, {"aps": {"alert": {
                        "title": "Enceladus test notification",
                        "body": "Notifications are working on this device."}, "sound": "default"}})
                    return d._response(200, {"sent": ok, "status_code": 200 if ok else None})
                payload = {"web_push": 8030, "notification": {
                    "title": "Enceladus test notification",
                    "body": "Notifications are working on this device.",
                    "navigate": APP_BASE_URL}}
                try:
                    status = _notify_send_raw(item, payload, "test")
                except Exception as exc:  # noqa: BLE001
                    d.logger.warning("test push failed device-hash=%s: %s",
                                   hashlib.sha256(device_id.encode()).hexdigest()[:8], exc)
                    return d._response(200, {"sent": False, "status_code": None})
                if status in (404, 410):
                    ddb.delete_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": item["pk"], "sk": item["sk"]})
                ok = 200 <= status < 300
                if ok:
                    _notify_mark_sent(item)
                return d._response(200, {"sent": ok, "status_code": status})
            if method == "PATCH":
                body = _body()
                label = body.get("label") if isinstance(body, dict) else None
                if (not isinstance(body, dict) or set(body) != {"label"} or not isinstance(label, str)
                        or not 1 <= len(label.strip()) <= 64):
                    return d._error(400, "label is required (1-64 chars).")
                item["label"] = {"S": label.strip()}
                ddb.update_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": item["pk"], "sk": item["sk"]},
                                UpdateExpression="SET #l = :l", ExpressionAttributeNames={"#l": "label"},
                                ExpressionAttributeValues={":l": item["label"]})
                return d._response(200, _notify_device_from_item(item))
            if method == "DELETE":
                if native_push.is_native(item):
                    _notify_delete_native(item)
                else:
                    ddb.delete_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": item["pk"], "sk": item["sk"]})
                resp = d._response(204, None)
                resp["body"] = ""
                return resp
        except Exception as exc:  # noqa: BLE001
            d.logger.error("push device operation failed: %s", exc)
            return d._error(500, "Device operation failed.")
        return d._error(405, "Method not allowed.")
    return d._error(404, "Not found.")


def _notify_pending_count(project_id: str) -> Optional[int]:
    """Pending (requested) escalation count for the badge; None when not cheap."""
    try:
        out = d._get_ddb().query(
            TableName=d.TRACKER_TABLE,
            KeyConditionExpression="project_id = :pid AND begins_with(record_id, :prefix)",
            FilterExpression="#st = :st",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={":pid": d._serialize(project_id), ":prefix": d._serialize("escalation#"),
                                       ":st": d._serialize("requested")},
            Select="COUNT")
        return int(out.get("Count", 0))
    except Exception as exc:  # noqa: BLE001
        d.logger.warning("push badge count unavailable: %s", exc)
        return None


def _notify_render(escalation: Dict[str, Any], escalation_id: str, level: int,
                   badge: Optional[int]) -> Dict[str, Any]:
    risk = str(escalation.get("risk") or "medium")
    kind = str(escalation.get("kind") or "escalation")
    if level == 0:
        body = _NOTIFY_GENERIC_BODY
    else:
        payload = escalation.get("payload") if isinstance(escalation.get("payload"), dict) else {}
        summary = str(escalation.get("justification") or escalation.get("title")
                      or payload.get("justification") or payload.get("title")
                      or escalation.get("mutation_type") or "").strip()
        summary = " ".join(summary.split())
        if len(summary) > 120:
            summary = summary[:119].rstrip() + "…"
        body = f"{escalation.get('project_id') or ''}: {kind} — {summary}".strip()
    notification: Dict[str, Any] = {
        "title": f"Escalation · {risk}" if level else "Escalation", "body": body,
        "navigate": f"{APP_BASE_URL.rstrip('/')}/escalations/{escalation_id}",
    }  # no "tag": DeclarativePushPayload (notify v2) forbids extra keys
    if badge is not None:
        notification["app_badge"] = badge
    return {"web_push": 8030, "notification": notification}


def _notify_send_native(item: Dict[str, Any], apns: Dict[str, Any]) -> bool:
    """ENC-TSK-U10-0B: publish to one native row; a dead endpoint takes its row with it."""
    device_hash = hashlib.sha256(item["sk"]["S"].encode()).hexdigest()[:8]
    try:
        native_push.publish(d._get_sns(), item, apns, PUSH_TTL_SECONDS)
    except Exception as exc:  # noqa: BLE001
        code = native_push.error_code(exc)
        if native_push.is_dead_endpoint(exc):
            d.logger.info("native endpoint pruned code=%s device-hash=%s", code, device_hash)
            _notify_delete_native(item)
        else:
            d.logger.warning("native push failed code=%s device-hash=%s", code, device_hash)
        return False
    try:
        _notify_mark_sent(item)
    except Exception as exc:  # noqa: BLE001
        d.logger.warning("push last_sent_at update failed: %s", exc)
    return True


def _endpoint_shared(item: Dict[str, Any]) -> bool:
    """True when another device row uses this row's SNS endpoint (two approvers, one phone).

    A lookup that fails counts as shared: an orphan endpoint is harmless, a deleted one is not."""
    own, arn = (item["pk"]["S"], item["sk"]["S"]), item["endpoint"]["S"]
    try:
        partitions = {_notify_pk(email) for email in d._load_escalation_approver_allowlist()} | {own[0]}
        for pk in sorted(partitions):
            rows = d._get_ddb().query(TableName=PUSH_SUBSCRIPTIONS_TABLE, KeyConditionExpression="pk = :pk",
                                      ExpressionAttributeValues={":pk": {"S": pk}}).get("Items", [])
            if any((r["pk"]["S"], r["sk"]["S"]) != own and (r.get("endpoint") or {}).get("S") == arn
                   for r in rows):
                return True
    except Exception as exc:  # noqa: BLE001
        d.logger.warning("native endpoint share lookup failed: %s", native_push.error_code(exc))
        return True
    return False


def _notify_delete_native(item: Dict[str, Any]) -> None:
    """Delete the row, and its SNS endpoint (best effort) when no other row uses it."""
    if not _endpoint_shared(item):
        try:
            d._get_sns().delete_endpoint(EndpointArn=item["endpoint"]["S"])
        except Exception as exc:  # noqa: BLE001 -- the row goes either way
            d.logger.warning("native endpoint delete failed: %s", native_push.error_code(exc))
    d._get_ddb().delete_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": item["pk"], "sk": item["sk"]})


def _native_subject_version(escalation: Dict[str, Any], project_id: str) -> str:
    """The target's version as the decide path reads it, or "-" when the card has none."""
    target_id = str(escalation.get("target_record_id") or "")
    target = d._read_escalation_target(project_id, target_id) if target_id else None
    version = (target or {}).get("sync_version", (target or {}).get("version"))
    text = "" if version is None else str(version)
    return text if native_push.SUBJECT_VERSION_RE.match(text) else "-"


def _native_alert(escalation: Dict[str, Any], escalation_id: str, project_id: str,
                  risk: str) -> Tuple[str, str]:
    """ENC-TSK-U10-0B: (title, body) of a detailed native push: project, kind and server risk; then
    the action in the server's words, then the requester's excerpt."""
    subject_type = d._escalation_subject_type(escalation)
    line = native_push.action_line(
        escalation, escalation_id, subject_type, d._escalation_payload_dict(escalation),
        d._escalation_json_attr(escalation, "subject"), d._escalation_json_attr(escalation, "proposedCalls"))
    payload = d._escalation_payload_dict(escalation)
    said = native_push.excerpt(str(escalation.get("justification") or escalation.get("title")
                                   or payload.get("justification") or payload.get("title") or ""))
    kind = str(escalation.get("kind") or "escalation")[:40]
    return f"{project_id} · {kind} · {risk} risk", f"{line}\nRequester: {said}" if said else line


def _native_escalation_payload(escalation: Dict[str, Any], escalation_id: str, project_id: str,
                               etag: str, level: int, risk: str) -> Optional[Dict[str, Any]]:
    space = native_push.space_id()
    try:
        subject_version = _native_subject_version(escalation, project_id)
    except Exception as exc:  # noqa: BLE001 -- never send a button that would skip the version check
        d.logger.warning("native push skipped: target read failed: %s", native_push.error_code(exc))
        return None
    notification_id = native_push.escalation_notification_id(project_id, escalation_id, etag, subject_version)
    if not space or not notification_id:
        d.logger.warning("native push skipped: no space id or notification id too long")
        return None
    if level:
        title, body = _native_alert(escalation, escalation_id, project_id, risk)
    else:
        title, body = "Escalation", _NOTIFY_GENERIC_BODY
    return native_push.escalation_payload(space, project_id, escalation_id, notification_id,
                                          title, body, buttons=bool(level))


def _notify_push_one(escalation_id: str, project_id: str) -> int:
    """Send the push for one new escalation, per approver device. Returns the number accepted.

    Attribute mapping (notify v2): the notification "type" is the escalation
    record's ``kind`` and its "risk" is the record's ``risk`` (default medium),
    both read from the escalation item the SNS message points at. A device
    receives the push only if ``prefs.types[kind].enabled`` and
    ``risk >= prefs.types[kind].min_risk``; a missing type is disabled (ES-R1).
    ``prefs.detail`` selects detailed vs generic text. Legacy PUSHSUB#/PUSHPREF#
    rows are never read.
    """
    escalation = d._read_escalation_item(project_id, escalation_id)
    if not escalation or str(escalation.get("status") or "requested") != "requested":
        return 0
    # ENC-TSK-U10-0B: the etag the decide path compares, taken from the record as read.
    card_etag = d._gate_etag_norm(d._escalation_etag(escalation))
    d._escalation_gate_view(escalation)
    escalation.setdefault("project_id", project_id)
    kind, risk = str(escalation.get("kind") or "escalation"), str(escalation.get("risk") or "medium")
    risk_rank = _NOTIFY_RISKS.index(risk) if risk in _NOTIFY_RISKS else 1
    # ENC-TSK-U10-0B: native devices filter and title by the server's risk; web keeps the stored one.
    native_risk = native_push.server_risk(escalation, d._escalation_subject_type(escalation),
                                          d._GATE_KIND_DEFAULTS)
    ddb = d._get_ddb()
    badge = _notify_pending_count(project_id)
    sent = 0
    for email in sorted(d._load_escalation_approver_allowlist()):
        try:
            devices = ddb.query(
                TableName=PUSH_SUBSCRIPTIONS_TABLE, KeyConditionExpression="pk = :pk",
                ExpressionAttributeValues={":pk": {"S": _notify_pk(email)}}).get("Items", [])
        except Exception as exc:  # noqa: BLE001 -- one approver never stops the rest
            d.logger.warning("push prepare failed approver-hash=%s: %s",
                           hashlib.sha256(email.encode()).hexdigest()[:8], exc)
            continue
        sent_endpoints: set = set()
        for item in devices:
            try:
                ehash = (item.get("endpoint_hash") or {}).get("S")
                if ehash and ehash in sent_endpoints:
                    continue  # ENC-TSK-Q94: one push per physical endpoint
                prefs = _notify_prefs_from_item(item)
                cfg = prefs["types"].get(kind)
                if not cfg or not cfg.get("enabled"):
                    continue
                rank = _NOTIFY_RISKS.index(native_risk) if native_push.is_native(item) else risk_rank
                if rank < _NOTIFY_RISKS.index(cfg.get("min_risk", "low")):
                    continue
                if native_push.is_native(item):
                    apns = _native_escalation_payload(
                        escalation, escalation_id, project_id, card_etag,
                        1 if (cfg.get("detail") or prefs["detail"]) == "detailed" else 0, native_risk)
                    if apns and _notify_send_native(item, apns):
                        sent += 1
                        if ehash:
                            sent_endpoints.add(ehash)
                    continue
                payload = _notify_render(escalation, escalation_id, 1 if (cfg.get("detail") or prefs["detail"]) == "detailed" else 0, badge)
                status = _notify_send_raw(item, payload, escalation_id)
                if status in (404, 410):
                    ddb.delete_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": item["pk"], "sk": item["sk"]})
                elif 200 <= status < 300:
                    sent += 1
                    if ehash:
                        sent_endpoints.add(ehash)
                    try:
                        _notify_mark_sent(item)
                    except Exception as exc:  # noqa: BLE001
                        d.logger.warning("push last_sent_at update failed: %s", exc)
                else:
                    d.logger.warning("push rejected status=%s device-hash=%s", status,
                                   hashlib.sha256(item["sk"]["S"].encode()).hexdigest()[:8])
            except Exception as exc:  # noqa: BLE001 -- one device never stops the rest
                d.logger.warning("push send failed device-hash=%s: %s",
                               hashlib.sha256(str(item.get("sk", {}).get("S", "")).encode()).hexdigest()[:8], exc)
    return sent


def _handle_escalation_push_sns(event: Dict[str, Any]) -> Dict[str, Any]:
    """SNS entry (devops-feed-alerts, filter category=escalation): only 'requested' sends."""
    sent = 0
    try:
        for record in event.get("Records") or []:
            try:
                attrs = (record.get("Sns") or {}).get("MessageAttributes") or {}

                def _attr(name: str) -> str:
                    return str((attrs.get(name) or {}).get("Value") or "").strip()

                if _attr("escalation_event") != "requested":
                    continue
                escalation_id, project_id = _attr("escalation_id"), _attr("project_id")
                if not escalation_id or not project_id:
                    d.logger.warning("escalation push skipped: missing id/project attributes")
                    continue
                sent += _notify_push_one(escalation_id, project_id)
            except Exception as exc:  # noqa: BLE001
                d.logger.error("escalation push record failed: %s", exc)
    except Exception as exc:  # noqa: BLE001 -- the handler never raises (J72 s5.8)
        d.logger.error("escalation push handler failed: %s", exc)
    return {"success": True, "sent": sent}


_ANOMALY_ISSUE_RE = re.compile(r"^[A-Z][A-Z0-9]{1,7}-ISS-[0-9A-Z]{1,12}$")
_ANOMALY_PROJECT_RE = re.compile(r"^[a-z][a-z0-9_\-]{0,63}$")


def _anomaly_render(issue_id: str, project_id: str, service: str, impact: Any, severity: str,
                    level: int) -> Dict[str, Any]:
    """Notify v2 `anomaly` payload. Generic detail carries the issue id ONLY; detailed adds the
    service and total impact. `navigate` is the PWA cockpit deep link to the issue."""
    if level == 0:
        body = issue_id
    else:
        amount = f"${float(impact):,.2f}" if isinstance(impact, (int, float)) else "impact n/a"
        body = " ".join(f"{issue_id} {service or 'unknown'} {amount}".split())
    return {"web_push": 8030, "notification": {
        "title": f"Anomaly · {severity}" if level else "Anomaly", "body": body[:200],
        "navigate": f"{APP_BASE_URL.rstrip('/')}/{project_id}/issue/{issue_id}",
    }}


def _notify_push_anomaly(issue_id: str, project_id: str, service: str, impact: Any, severity: str) -> int:
    """Fan one new-anomaly push out per approver device (type `anomaly`, same per-device prefs
    gate as escalations: prefs.types.anomaly.enabled and severity >= min_risk). Returns accepted."""
    kind = "anomaly"
    risk_rank = _NOTIFY_RISKS.index(severity) if severity in _NOTIFY_RISKS else 1
    ddb, sent = d._get_ddb(), 0
    for email in sorted(d._load_escalation_approver_allowlist()):
        try:
            devices = ddb.query(
                TableName=PUSH_SUBSCRIPTIONS_TABLE, KeyConditionExpression="pk = :pk",
                ExpressionAttributeValues={":pk": {"S": _notify_pk(email)}}).get("Items", [])
        except Exception as exc:  # noqa: BLE001
            d.logger.warning("anomaly push prepare failed approver-hash=%s: %s",
                           hashlib.sha256(email.encode()).hexdigest()[:8], exc)
            continue
        sent_endpoints: set = set()
        for item in devices:
            try:
                if native_push.is_native(item):
                    continue  # ENC-TSK-U10: native devices get escalations only
                ehash = (item.get("endpoint_hash") or {}).get("S")
                if ehash and ehash in sent_endpoints:
                    continue
                prefs = _notify_prefs_from_item(item)
                cfg = prefs["types"].get(kind)
                if not cfg or not cfg.get("enabled"):
                    continue
                if risk_rank < _NOTIFY_RISKS.index(cfg.get("min_risk", "low")):
                    continue
                level = 1 if (cfg.get("detail") or prefs["detail"]) == "detailed" else 0
                status = _notify_send_raw(item, _anomaly_render(issue_id, project_id, service, impact, severity, level), issue_id)
                if status in (404, 410):
                    ddb.delete_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": item["pk"], "sk": item["sk"]})
                elif 200 <= status < 300:
                    sent += 1
                    if ehash:
                        sent_endpoints.add(ehash)
                    try:
                        _notify_mark_sent(item)
                    except Exception as exc:  # noqa: BLE001
                        d.logger.warning("anomaly push last_sent_at update failed: %s", exc)
                else:
                    d.logger.warning("anomaly push rejected status=%s", status)
            except Exception as exc:  # noqa: BLE001 -- one device never stops the rest
                d.logger.warning("anomaly push send failed: %s", exc)
    return sent


def _component_proposal_render(proposal_ref: str, project_id: str, suggested: str, level: int) -> Dict[str, Any]:
    """Notify v2 `component_proposal` payload (ENC-TSK-S82). Generic carries the ref only."""
    body = proposal_ref if level == 0 else " ".join(
        f"{project_id}: {suggested or 'no suggested id'} ({proposal_ref})".split())[:200]
    return {"web_push": 8030, "notification": {
        "title": "Component proposal" if level == 0 else "Component proposed",
        "body": body,
        "navigate": f"{APP_BASE_URL.rstrip('/')}/component-registry/proposals/{proposal_ref}",
    }}


def _notify_push_component_proposal(proposal_ref: str, project_id: str, suggested: str) -> int:
    """One push per approver device for a NEW component proposal (type `component_proposal`).

    Same per-device prefs gate as escalations/anomalies (prefs.types.component_proposal.enabled,
    absent == disabled). Uses only the existing approver allowlist and push-subscription rows: no
    new infrastructure. Returns accepted count."""
    kind = "component_proposal"
    ddb, sent = d._get_ddb(), 0
    for email in sorted(d._load_escalation_approver_allowlist()):
        try:
            devices = ddb.query(
                TableName=PUSH_SUBSCRIPTIONS_TABLE, KeyConditionExpression="pk = :pk",
                ExpressionAttributeValues={":pk": {"S": _notify_pk(email)}}).get("Items", [])
        except Exception as exc:  # noqa: BLE001
            d.logger.warning("component proposal push prepare failed approver-hash=%s: %s",
                           hashlib.sha256(email.encode()).hexdigest()[:8], exc)
            continue
        sent_endpoints: set = set()
        for item in devices:
            try:
                if native_push.is_native(item):
                    continue  # ENC-TSK-U10: native devices get escalations only
                ehash = (item.get("endpoint_hash") or {}).get("S")
                if ehash and ehash in sent_endpoints:
                    continue
                prefs = _notify_prefs_from_item(item)
                cfg = prefs["types"].get(kind)
                if not cfg or not cfg.get("enabled"):
                    continue
                level = 1 if (cfg.get("detail") or prefs["detail"]) == "detailed" else 0
                status = _notify_send_raw(item, _component_proposal_render(proposal_ref, project_id, suggested, level), proposal_ref)
                if status in (404, 410):
                    ddb.delete_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": item["pk"], "sk": item["sk"]})
                elif 200 <= status < 300:
                    sent += 1
                    if ehash:
                        sent_endpoints.add(ehash)
                    try:
                        _notify_mark_sent(item)
                    except Exception as exc:  # noqa: BLE001
                        d.logger.warning("component proposal push last_sent_at update failed: %s", exc)
                else:
                    d.logger.warning("component proposal push rejected status=%s", status)
            except Exception as exc:  # noqa: BLE001 -- one device never stops the rest
                d.logger.warning("component proposal push send failed: %s", exc)
    return sent


def _approver_devices() -> List[Tuple[str, List[Dict[str, Any]]]]:
    """(approver email, device rows) for every allow-listed approver; a failed query skips that approver."""
    out: List[Tuple[str, List[Dict[str, Any]]]] = []
    ddb = d._get_ddb()
    for email in sorted(d._load_escalation_approver_allowlist()):
        try:
            out.append((email, ddb.query(
                TableName=PUSH_SUBSCRIPTIONS_TABLE, KeyConditionExpression="pk = :pk",
                ExpressionAttributeValues={":pk": {"S": _notify_pk(email)}}).get("Items", [])))
        except Exception as exc:  # noqa: BLE001 -- one approver never stops the rest
            d.logger.warning("push prepare failed approver-hash=%s: %s",
                             hashlib.sha256(email.encode()).hexdigest()[:8], exc)
    return out


def notify_fanout(host: Any, kind: str, render: Any, topic: str) -> int:
    """ENC-FTR-154: one push per approver device with ``prefs.types[kind].enabled`` (absent == off).

    ``render(level)`` returns the DeclarativePushPayload for level 1 (detailed) or 0 (generic).
    Same per-endpoint dedupe and dead-endpoint pruning as the escalation, anomaly and component
    proposal loops, which are left as they are. min_risk is stored by the contract and ignored here,
    as component_proposal does. Returns the number of devices that accepted the push."""
    global d
    d = host
    if d._webpush is None:
        return 0
    ddb, sent = d._get_ddb(), 0
    for _email, devices in _approver_devices():
        sent_endpoints: set = set()
        for item in devices:
            try:
                if native_push.is_native(item):
                    continue  # ENC-TSK-U10: native devices get escalations only
                ehash = (item.get("endpoint_hash") or {}).get("S")
                if ehash and ehash in sent_endpoints:
                    continue
                prefs = _notify_prefs_from_item(item)
                cfg = prefs["types"].get(kind)
                if not cfg or not cfg.get("enabled"):
                    continue
                level = 1 if (cfg.get("detail") or prefs["detail"]) == "detailed" else 0
                status = _notify_send_raw(item, render(level), topic)
                if status in (404, 410):
                    ddb.delete_item(TableName=PUSH_SUBSCRIPTIONS_TABLE, Key={"pk": item["pk"], "sk": item["sk"]})
                elif 200 <= status < 300:
                    sent += 1
                    if ehash:
                        sent_endpoints.add(ehash)
                    try:
                        _notify_mark_sent(item)
                    except Exception as exc:  # noqa: BLE001
                        d.logger.warning("%s push last_sent_at update failed: %s", kind, exc)
                else:
                    d.logger.warning("%s push rejected status=%s", kind, status)
            except Exception as exc:  # noqa: BLE001 -- one device never stops the rest
                d.logger.warning("%s push send failed: %s", kind, exc)
    return sent


def count_enabled_devices(host: Any, kind: str) -> int:
    """ENC-FTR-154: approver devices (distinct endpoints) that would receive ``kind`` right now."""
    global d
    d = host
    seen: set = set()
    count = 0
    for _email, devices in _approver_devices():
        for item in devices:
            if native_push.is_native(item):
                continue
            cfg = _notify_prefs_from_item(item)["types"].get(kind)
            if not cfg or not cfg.get("enabled"):
                continue
            ehash = (item.get("endpoint_hash") or {}).get("S") or item["sk"]["S"]
            if ehash not in seen:
                seen.add(ehash)
                count += 1
    return count


def handle_component_proposal_push(host: Any, proposal_ref: str, project_id: str, suggested: str) -> int:
    """In-process entry from POST /components/propose. Never raises; 0 when web push is unavailable."""
    global d
    d = host
    try:
        if d._webpush is None:
            return 0
        return _notify_push_component_proposal(proposal_ref, project_id, suggested)
    except Exception as exc:  # noqa: BLE001
        d.logger.error("component proposal push failed: %s", exc)
        return 0


def handle_anomaly_push(host: Any, event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/notifications/anomaly -- service-to-service (internal key) only.

    Sent by the sns-anomaly-responder on the FIRST create of an anomaly issue (ENC-FTR-150 AC-4).
    Independent of enrichment. Body: {issue_id, project_id, service, total_impact_usd, severity}."""
    global d
    d = host
    if str((claims or {}).get("auth_mode") or "") not in ("internal-key", "managed-token"):
        return d._error(403, "Anomaly push requires a service credential.")
    if d._webpush is None:
        return d._error(503, "Web push is unavailable.")
    body = d._json_body(event) or {}
    issue_id = str(body.get("issue_id") or "").strip()
    project_id = str(body.get("project_id") or "").strip()
    if not _ANOMALY_ISSUE_RE.match(issue_id) or not _ANOMALY_PROJECT_RE.match(project_id):
        return d._error(400, "issue_id and project_id are required and must be valid ids.", retryable=False)
    severity = str(body.get("severity") or "medium").strip().lower()
    service = " ".join(str(body.get("service") or "").split())[:80]
    try:
        sent = _notify_push_anomaly(issue_id, project_id, service, body.get("total_impact_usd"), severity)
    except Exception as exc:  # noqa: BLE001 -- never raises
        d.logger.error("anomaly push failed: %s", exc)
        sent = 0
    return d._response(200, {"success": True, "sent": sent})


def handle_escalation_push_sns(host: Any, event: Dict[str, Any]) -> Dict[str, Any]:
    global d
    d = host
    return _handle_escalation_push_sns(event)
