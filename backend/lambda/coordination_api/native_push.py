"""ENC-TSK-U10 (ENC-PLN-115, contract DOC-E7C59DE2B722 section 2): native iPhone push over SNS.

Settings and SNS calls only; routes, rows and fan-out stay in notify_v2. Every
plane value (platform application ARNs, space id) is an environment setting and
is empty until io creates the platform application, which keeps native push off.
Device tokens and endpoint ARNs are never logged.
"""
import hashlib
import json
import os
import re
import unicodedata
from typing import Any, Dict, List, Optional

PLATFORM = "ios_native"
TOKEN_RE = re.compile(r"\A[0-9a-fA-F]{64,200}\Z")
# device environment -> (platform application ARN setting, SNS message key)
ENVIRONMENTS = {
    "development": ("NOTIFY_APNS_PLATFORM_APP_ARN_SANDBOX", "APNS_SANDBOX"),
    "production": ("NOTIFY_APNS_PLATFORM_APP_ARN_PRODUCTION", "APNS"),
}
_DEAD_ENDPOINT_CODES = frozenset({"EndpointDisabled", "EndpointDisabledException",
                                  "NotFound", "NotFoundException"})
_NOTIFICATION_ID_MAX = 512
SUBJECT_VERSION_RE = re.compile(r"\A[0-9A-Za-z._\-]{1,40}\Z")
_EXISTING_ARN_RE = re.compile(r"Endpoint (arn:[^\s]+) already exists")


class NotConfigured(Exception):
    """The plane's platform application does not exist (or SNS will not take the request for it)."""


class InvalidToken(Exception):
    """SNS refused the device token itself."""


def platform_app_arn(environment: str) -> str:
    return os.environ.get(ENVIRONMENTS[environment][0], "").strip()


def space_id() -> str:
    return os.environ.get("NOTIFY_SPACE_ID", "").strip()


def is_native(item: Dict[str, Any]) -> bool:
    return (item.get("platform") or {}).get("S") == PLATFORM


def device_id_for(environment: str, token: str) -> str:
    """Stable per (environment, token), so registering twice updates one row."""
    return "ios-" + hashlib.sha256(f"{environment}:{token}".encode("utf-8")).hexdigest()[:32]


def error_code(exc: Exception) -> str:
    """A loggable name for an SNS failure; the message itself can carry the device token."""
    response = getattr(exc, "response", None)
    code = (response.get("Error") or {}).get("Code") if isinstance(response, dict) else None
    return str(code or type(exc).__name__)


def create_endpoint(sns: Any, app_arn: str, token: str) -> str:
    """Create or revive the platform endpoint for ``token`` and return its ARN.

    Raises NotConfigured when the platform application does not exist and InvalidToken when SNS
    refuses the token.
    CreatePlatformEndpoint is idempotent for equal attributes and raises
    InvalidParameter naming the ARN when they differ. A disabled endpoint is
    returned as is, so the attributes are written in both cases."""
    try:
        arn = sns.create_platform_endpoint(PlatformApplicationArn=app_arn, Token=token)["EndpointArn"]
    except Exception as exc:  # noqa: BLE001
        match = _EXISTING_ARN_RE.search(str(exc))
        code = error_code(exc)
        if code == "InvalidParameter" and match:
            arn = match.group(1)
        elif code in ("NotFound", "NotFoundException") or (
                code == "InvalidParameter" and "PlatformApplication" in str(exc)):
            raise NotConfigured(code) from None
        elif code == "InvalidParameter" and "Token" in str(exc):
            raise InvalidToken(code) from None
        else:
            raise
    sns.set_endpoint_attributes(EndpointArn=arn, Attributes={"Enabled": "true", "Token": token})
    return arn


def is_dead_endpoint(exc: Exception) -> bool:
    """True when the endpoint will never accept a publish again (disabled, deleted, bad token)."""
    code = error_code(exc)
    return code in _DEAD_ENDPOINT_CODES or (
        code == "InvalidParameter" and "No endpoint found" in str(exc))


def escalation_notification_id(project_id: str, escalation_id: str, etag: str,
                               subject_version: str) -> str:
    """Contract section 2.2 plus the target's version ("-" for none); "" past 512 characters."""
    value = f"escalation:{project_id}:{escalation_id}:{etag}:{subject_version}"
    return value if len(value) <= _NOTIFICATION_ID_MAX else ""


def escalation_payload(space: str, project_id: str, escalation_id: str, notification_id: str,
                       title: str, body: str, buttons: bool) -> Dict[str, Any]:
    """Contract section 2.1. Without ``buttons`` there is no aps.category, so no actions."""
    aps: Dict[str, Any] = {"alert": {"title": title, "body": body}, "thread-id": project_id,
                           "sound": "default"}
    if buttons:
        aps["category"] = f"{space}.escalation"
    return {"aps": aps,
            "spaces": {"space": space, "category": "escalation", "notification_id": notification_id,
                       "open": f"/escalations/{escalation_id}"}}


# ---------------------------------------------------------------------------
# What the button approves, in the server's words (stored card fields only)
# ---------------------------------------------------------------------------

_ID_RE = re.compile(r"\A[A-Za-z0-9_.:\-]{1,64}\Z")
_WORD_RE = re.compile(r"\A[A-Za-z0-9_.:\-]{1,40}\Z")
_REPO_RE = re.compile(r"\A[A-Za-z0-9_.\-]{1,100}/[A-Za-z0-9_.\-]{1,100}\Z")
_PATH_RE = re.compile(r"\A/[A-Za-z0-9_./{}:\-]{0,100}\Z")
_EXCERPT_MAX = 120
_NAMED_FIELDS_MAX = 4


def _safe(value: Any, pattern: "re.Pattern" = _WORD_RE) -> str:
    """``value`` when it is a plain token, else "" (never free text on the first line)."""
    return value if isinstance(value, str) and pattern.match(value) else ""


def server_risk(escalation: Dict[str, Any], subject_type: str, kind_defaults: Dict[str, tuple]) -> str:
    """The higher of the stored risk and the server's default for the card.

    The default is the kind's, and never below the escalation default for a card the hub itself
    applies (a mutation), so a requester cannot label a state override "low"."""
    order = ("low", "medium", "high", "critical")
    fallback = kind_defaults["escalation"][2]
    candidates = [kind_defaults.get(str(escalation.get("kind") or "escalation"),
                                    kind_defaults["escalation"])[2]]
    if escalation.get("mutation_type") or (subject_type and subject_type != "producer_delegated"):
        candidates.append(fallback)
    if escalation.get("risk") in order:
        candidates.append(escalation["risk"])
    return max(candidates, key=order.index)


def _call_line(calls: Any) -> str:
    """"capability (METHOD /path)" for the first proposed call, plus how many follow."""
    if not isinstance(calls, list) or not calls or not isinstance(calls[0], dict):
        return ""
    name = _safe(calls[0].get("capability"))
    if not name:
        return ""
    route = " ".join(x for x in (_safe(calls[0].get("method")), _safe(calls[0].get("path"), _PATH_RE)) if x)
    more = f" and {len(calls) - 1} more" if len(calls) > 1 else ""
    return f"{name} ({route}){more}" if route else f"{name}{more}"


def action_line(escalation: Dict[str, Any], escalation_id: str, subject_type: str,
                payload: Dict[str, Any], subject: Any, calls: Any) -> str:
    """Line one of the push: the action and its target. ``subject_type`` is the one that picks the
    applier. Anything that is not a plain token falls back to kind and target."""
    target = _safe(escalation.get("target_record_id"), _ID_RE)
    subject = subject if isinstance(subject, dict) else {}
    record = _safe(subject.get("record_id"), _ID_RE)
    if subject_type == "direct_state_override":
        status = _safe(payload.get("target_status"))
        if target and status:
            line = f"Override {target} to status {status}"
            fields = payload.get("field_values")
            if isinstance(fields, dict) and fields:
                names: List[str] = [_safe(k) or "(unnamed)" for k in sorted(fields, key=str)]
                extra = len(names) - _NAMED_FIELDS_MAX
                line += ", also writing " + ", ".join(names[:_NAMED_FIELDS_MAX])
                line += f" and {extra} more" if extra > 0 else ""
            return line
    elif subject_type == "deploy_arc_change":
        arc = _safe(payload.get("new_deploy_arc_type"))
        if target and arc:
            return f"Change the deploy arc of {target} to {arc}"
    elif subject_type == "delivery_lease":
        repo, holder = _safe(payload.get("repo"), _REPO_RE), _safe(payload.get("session_id"))
        if repo and holder:
            line = f"Grant a delivery lease on {repo} to {holder}"
            ttl = payload.get("ttl_days")
            if isinstance(ttl, int) and not isinstance(ttl, bool):
                line += f" for {ttl} days"
            if payload.get("merge_when_green") is True:
                line += ", merging when green"
            return line
    elif subject_type == "recipe_version":
        version = _safe(subject.get("version"))
        if record:
            return f"Apply recipe change {record}" + (f" version {version}" if version else "")
    elif subject_type == "recipe_run_step":
        if record:
            return f"Continue recipe run {record} past its gate"
    elif subject_type == "producer_delegated":
        source = _safe(escalation.get("source_principal") or escalation.get("sourcePrincipal"))
        call = _call_line(calls)
        if source and call:
            return f"Let {source} run {call}"
    kind = _safe(escalation.get("kind")) or "escalation"
    return f"{kind} on {target or record or escalation_id}"


def excerpt(text: str) -> str:
    """The requester's words, one line, control and formatting characters removed, shortened."""
    text = " ".join("".join(c if not unicodedata.category(c).startswith("C") else " " for c in text).split())
    return text if len(text) <= _EXCERPT_MAX else text[:_EXCERPT_MAX - 1].rstrip() + "…"


def publish(sns: Any, item: Dict[str, Any], apns: Dict[str, Any], ttl_seconds: int) -> None:
    """One alert push to the row's endpoint; raises what SNS raises."""
    key = ENVIRONMENTS[(item.get("environment") or {}).get("S")][1]
    message = {"default": apns["aps"]["alert"]["body"],
               key: json.dumps(apns, separators=(",", ":"), ensure_ascii=False)}
    attributes = {
        "AWS.SNS.MOBILE.APNS.PUSH_TYPE": {"DataType": "String", "StringValue": "alert"},
        "AWS.SNS.MOBILE.APNS.PRIORITY": {"DataType": "String", "StringValue": "10"},
        f"AWS.SNS.MOBILE.{key}.TTL": {"DataType": "Number", "StringValue": str(ttl_seconds)},
    }
    sns.publish(TargetArn=item["endpoint"]["S"], MessageStructure="json",
                Message=json.dumps(message, ensure_ascii=False), MessageAttributes=attributes)
