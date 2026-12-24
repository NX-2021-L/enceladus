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
from typing import Any, Dict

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
                       title: str, body: str) -> Dict[str, Any]:
    """Contract section 2.1."""
    return {
        "aps": {"alert": {"title": title, "body": body}, "category": f"{space}.escalation",
                "thread-id": project_id, "sound": "default"},
        "spaces": {"space": space, "category": "escalation", "notification_id": notification_id,
                   "open": f"/escalations/{escalation_id}"},
    }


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
