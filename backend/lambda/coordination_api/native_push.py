"""ENC-TSK-U10 (ENC-PLN-115, contract DOC-E7C59DE2B722 section 2): native iPhone push over SNS.

Settings and SNS calls only; routes, rows and fan-out stay in notify_v2. Every
plane value (platform application ARNs, space id) is an environment setting and
is empty until io creates the platform application, which keeps native push off.
Device tokens and endpoint ARNs are never logged.
"""
import hashlib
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
_EXISTING_ARN_RE = re.compile(r"Endpoint (arn:[^\s]+) already exists")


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

    CreatePlatformEndpoint is idempotent for equal attributes and raises
    InvalidParameter naming the ARN when they differ. A disabled endpoint is
    returned as is, so the attributes are written in both cases."""
    try:
        arn = sns.create_platform_endpoint(PlatformApplicationArn=app_arn, Token=token)["EndpointArn"]
    except Exception as exc:  # noqa: BLE001
        match = _EXISTING_ARN_RE.search(str(exc))
        if error_code(exc) != "InvalidParameter" or not match:
            raise
        arn = match.group(1)
    sns.set_endpoint_attributes(EndpointArn=arn, Attributes={"Enabled": "true", "Token": token})
    return arn
