"""deploy_intake/lambda_function.py

Lambda API handler for the UI Deployment Manager.
Handles API Gateway requests for deployment submission, state management,
status checks, and deployment history.

Routes (via API Gateway proxy):
    POST   /api/v1/deploy/submit              — Submit deployment request
    GET    /api/v1/deploy/state/{projectId}    — Read deployment state
    PATCH  /api/v1/deploy/state/{projectId}    — Set PAUSED/ACTIVE
    GET    /api/v1/deploy/status/{specId}      — Check spec status
    GET    /api/v1/deploy/history/{projectId}  — List recent deployments
    GET    /api/v1/deploy/pending/{projectId}  — List pending deployment requests
    POST   /api/v1/deploy/trigger/{projectId}  — Trigger deploy orchestration pipeline
    OPTIONS /api/v1/deploy/*                   — CORS preflight

Auth:
    Reads the `enceladus_id_token` cookie from the Cookie header.
    Validates the JWT using Cognito JWKS (RS256, cached module-level).
    Optional service-to-service auth via X-Coordination-Internal-Key when
    COORDINATION_INTERNAL_API_KEY is set.

Environment variables:
    COGNITO_USER_POOL_ID   us-east-1_b2D0V3E1k
    COGNITO_CLIENT_ID      6q607dk3liirhtecgps7hifmlk
    DEPLOY_TABLE           default: devops-deployment-manager
    DEPLOY_REGION          default: us-west-2
    CONFIG_BUCKET          default: jreese-net
    CONFIG_PREFIX          default: deploy-config
    SQS_QUEUE_URL          SQS FIFO queue URL for deploy triggers
    PROJECTS_TABLE         default: projects

Related: DVP-FTR-028
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import sys
import time
from decimal import Decimal
from typing import Any, Dict, List, Optional, Tuple
import urllib.request
from urllib.parse import unquote

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from boto3.dynamodb.types import TypeDeserializer

try:  # ENC-TSK-U15: vendored to the function root by .build_extras
    import cookie_write_guard
except ImportError:  # repo checkout: the one source lives beside coordination_api
    sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "coordination_api"))
    import cookie_write_guard

try:
    import jwt
    from jwt.algorithms import RSAAlgorithm

    _JWT_AVAILABLE = True
except Exception:  # noqa: BLE001 — also catches RuntimeError/OSError from cffi backend ABI mismatch
    # ENC-ISS-198 / ENC-TSK-D22: log the import failure so operators can
    # diagnose PyJWT/cryptography ABI mismatches in CloudWatch instead of
    # chasing the downstream HTTP 401 "JWT library not available in Lambda
    # package" message. Historical incidents in this failure class:
    # ENC-ISS-041, ENC-ISS-044, ENC-ISS-198. logger is not yet defined at
    # module-load time, so use logging.getLogger(__name__) directly.
    import logging as _enc_iss_198_logging
    _enc_iss_198_logging.getLogger(__name__).exception(
        "PyJWT import failed at module load — Cognito auth will be disabled "
        "(ENC-ISS-198: usually a shared-layer .so ABI mismatch with the function runtime)"
    )
    _JWT_AVAILABLE = False


def _normalize_api_keys(*raw_values: str) -> tuple[str, ...]:
    """Return deduplicated, non-empty key values from scalar/csv env sources."""
    keys: list[str] = []
    seen: set[str] = set()
    for raw in raw_values:
        if not raw:
            continue
        for part in str(raw).split(","):
            key = part.strip()
            if not key or key in seen:
                continue
            seen.add(key)
            keys.append(key)
    return tuple(keys)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DEPLOY_TABLE = os.environ.get("DEPLOY_TABLE", "devops-deployment-manager")
DEPLOY_REGION = os.environ.get("DEPLOY_REGION", "us-west-2")
PROJECTS_TABLE = os.environ.get("PROJECTS_TABLE", "projects")
COGNITO_USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "us-east-1_b2D0V3E1k")
COGNITO_CLIENT_ID = os.environ.get("COGNITO_CLIENT_ID", "6q607dk3liirhtecgps7hifmlk")
COORDINATION_INTERNAL_API_KEY = (
    os.environ.get("COORDINATION_INTERNAL_API_KEY", "")
    or os.environ.get("ENCELADUS_COORDINATION_API_INTERNAL_API_KEY", "")
    or os.environ.get("ENCELADUS_COORDINATION_INTERNAL_API_KEY", "")
)
COORDINATION_INTERNAL_API_KEY_PREVIOUS = (
    os.environ.get("COORDINATION_INTERNAL_API_KEY_PREVIOUS", "")
    or os.environ.get("ENCELADUS_COORDINATION_INTERNAL_API_KEY_PREVIOUS", "")
)
COORDINATION_INTERNAL_API_KEYS = _normalize_api_keys(
    os.environ.get("ENCELADUS_COORDINATION_API_INTERNAL_API_KEYS", ""),
    os.environ.get("ENCELADUS_COORDINATION_INTERNAL_API_KEYS", ""),
    os.environ.get("COORDINATION_INTERNAL_API_KEYS", ""),
    COORDINATION_INTERNAL_API_KEY,
    COORDINATION_INTERNAL_API_KEY_PREVIOUS,
)
_INTERNAL_SCOPE_MAP_RAW = (
    os.environ.get("COORDINATION_INTERNAL_API_KEY_SCOPES", "")
    or os.environ.get("ENCELADUS_INTERNAL_API_KEY_SCOPES", "")
).strip()
CONFIG_BUCKET = os.environ.get("CONFIG_BUCKET", "jreese-net")
CONFIG_PREFIX = os.environ.get("CONFIG_PREFIX", "deploy-config")
SQS_QUEUE_URL = os.environ.get("SQS_QUEUE_URL", "")
DOC_PREP_LAMBDA_NAME = os.environ.get("DOC_PREP_LAMBDA_NAME", "doc_prep")
CORS_ORIGIN = "https://enceladus.jreese.net"
# ENC-FTR-037: GitHub PAT for PR merge validation (optional — public repos work without it)
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_API_BASE = "https://api.github.com"

VALID_CHANGE_TYPES = {"patch", "minor", "major"}

# ENC-ISS-916 / ENC-TSK-T10: a record_only submission is RETROSPECTIVE telemetry --
# it describes a deploy that already happened and must never cause another one.
# Such a row is stored with this terminal status instead of "pending", because
# _handle_state_set re-triggers on every request# row whose status is "pending"
# when the project is flipped to ACTIVE; suppressing the immediate SQS send alone
# would leave the row as a deferred trigger.
RECORD_ONLY_STATUS = "recorded"


def _coerce_record_only(value: Any) -> bool:
    """True only for a real boolean True or the exact strings "true"/"1".

    Deliberately strict: anything unrecognised is False, so a malformed flag
    fails CLOSED into the ordinary (triggering) path that callers already get
    today rather than silently suppressing a deployment someone wanted.
    """
    if value is True:
        return True
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1"}
    return False

VALID_DEPLOYMENT_TYPES = {
    "github_public_static",
    "github_private_sst",
    "github_public_workers",
    "github_private_workers",
    "lambda_update",
    "lambda_layer",
    "container_template",
    "glue_crawler_update",
    "glue_job_update",
    "eventbridge_rule",
    "s3_asset_sync",
    "cloudfront_config",
    "step_function_update",
}
NON_UI_SERVICE_GROUP_BY_TYPE = {
    "lambda_update": "lambda",
    "lambda_layer": "lambda",
    "container_template": "container",
    "glue_crawler_update": "glue",
    "glue_job_update": "glue",
    "eventbridge_rule": "eventbridge",
    "s3_asset_sync": "s3",
    "cloudfront_config": "cloudfront",
    "step_function_update": "step_function",
}
MAX_SUMMARY_LENGTH = 500
MAX_CHANGE_LENGTH = 200
MAX_CHANGES_COUNT = 50
SUPPORTED_PRE_DEPLOY_HOOKS = {"doc_prep"}
SERVICE_GROUP_TARGET_ARN_PREFIXES = {
    "lambda": ("arn:aws:lambda:",),
    "container": ("arn:aws:ecs:", "arn:aws:ecr:", "arn:aws:codebuild:"),
    "glue": ("arn:aws:glue:",),
    "eventbridge": ("arn:aws:events:",),
    "s3": ("arn:aws:s3:::",),
    "cloudfront": ("arn:aws:cloudfront::",),
    "step_function": ("arn:aws:states:",),
}
SERVICE_GROUP_REQUIRED_CHECKS = {
    "lambda": {"cold_start_regression_check", "runtime_compatibility_check"},
    "container": {"image_architecture_check", "resource_limits_check"},
    "glue": {"timeout_config_check", "worker_type_check"},
    "eventbridge": {"schedule_safety_check"},
    "s3": {"bucket_policy_check"},
    "cloudfront": {"cache_behavior_check"},
    "step_function": {"state_machine_validation_check"},
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger()
logger.setLevel(logging.INFO)

_deser = TypeDeserializer()

# ---------------------------------------------------------------------------
# Module-level caches
# ---------------------------------------------------------------------------

_ddb = None
_s3 = None
_sqs = None
_lambda_client = None

_jwks_cache: Dict[str, Any] = {}
_jwks_fetched_at: float = 0.0
_JWKS_TTL = 3600.0

_project_cache: Dict[str, bool] = {}
_project_cache_at: float = 0.0
_PROJECT_CACHE_TTL = 300.0


def _parse_internal_scope_map(raw: str) -> Dict[str, set[str]]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("Invalid COORDINATION_INTERNAL_API_KEY_SCOPES JSON; ignoring scoped auth map")
        return {}
    if not isinstance(parsed, dict):
        return {}
    out: Dict[str, set[str]] = {}
    for key, value in parsed.items():
        token = str(key or "").strip()
        if not token:
            continue
        scopes: set[str] = set()
        if isinstance(value, list):
            items = value
        else:
            items = str(value).split(",")
        for item in items:
            scope = str(item or "").strip().lower()
            if scope:
                scopes.add(scope)
        if scopes:
            out[token] = scopes
    return out


INTERNAL_API_KEY_SCOPES = _parse_internal_scope_map(_INTERNAL_SCOPE_MAP_RAW)


def _scope_match(granted: str, required: str) -> bool:
    if granted in {"*", "all"}:
        return True
    if granted == required:
        return True
    if granted.endswith("*"):
        return required.startswith(granted[:-1])
    return False


def _internal_key_has_scopes(internal_key: str, required_scopes: Optional[List[str]]) -> bool:
    if not required_scopes:
        return True
    if not INTERNAL_API_KEY_SCOPES:
        return True
    granted = INTERNAL_API_KEY_SCOPES.get(internal_key) or INTERNAL_API_KEY_SCOPES.get("*") or set()
    if not granted:
        return False
    for required in required_scopes:
        req = str(required or "").strip().lower()
        if req and not any(_scope_match(g, req) for g in granted):
            return False
    return True


def _get_ddb():
    global _ddb
    if _ddb is None:
        _ddb = boto3.client(
            "dynamodb", region_name=DEPLOY_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _ddb


def _get_s3():
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3", region_name=DEPLOY_REGION)
    return _s3


_CONTENT_STORE = None


def _content_store(s3: Any = None):
    """DVP-TSK-B51 (isolation W4l): every deploy-config/ access goes through content_store.

    CONTENT_STORE_MODE=dual writes the content bucket AND CONFIG_BUCKET (legacy); CONTENT_STORE_READ=legacy keeps every
    read on CONFIG_BUCKET until all writers are dual. legacy (default) is byte-identical to a raw s3 call. Bound to the
    given client (default _get_s3()); rebuilt if the client changes.
    """
    global _CONTENT_STORE
    client = s3 if s3 is not None else _get_s3()
    if _CONTENT_STORE is None or _CONTENT_STORE.s3 is not client:
        try:
            from content_store import ContentStore  # shipped to the function root by .build_extras
        except ImportError:  # local tests: the canonical shared-layer copy
            from enceladus_shared.content_store import ContentStore
        env = dict(os.environ)
        env["LEGACY_BUCKET"] = CONFIG_BUCKET
        _CONTENT_STORE = ContentStore.from_env(client, env)
    return _CONTENT_STORE


def _get_sqs():
    global _sqs
    if _sqs is None:
        _sqs = boto3.client("sqs", region_name=DEPLOY_REGION)
    return _sqs


def _get_lambda_client():
    global _lambda_client
    if _lambda_client is None:
        _lambda_client = boto3.client(
            "lambda",
            region_name=DEPLOY_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _lambda_client


# ---------------------------------------------------------------------------
# CORS + Response helpers
# ---------------------------------------------------------------------------


def _write_origins() -> set:
    """Origins that may write on a cookie session (ENC-TSK-U15)."""
    return cookie_write_guard.allowed_origins(
        CORS_ORIGIN, os.environ.get("CORS_ORIGIN"), os.environ.get("APP_BASE_URL"),
        os.environ.get("HUB_SHELL_ORIGINS"))


def _cors_headers() -> Dict[str, str]:
    return {
        "Access-Control-Allow-Origin": CORS_ORIGIN,
        "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Cookie, X-Coordination-Internal-Key",
        "Access-Control-Allow-Credentials": "true",
    }


def _response(status_code: int, body: Any) -> Dict:
    return {
        "statusCode": status_code,
        "headers": {**_cors_headers(), "Content-Type": "application/json"},
        "body": json.dumps(body, default=_json_default),
    }


def _error(status_code: int, message: str, **extra: Any) -> Dict:
    code = str(extra.pop("code", "") or "").strip().upper()
    if not code:
        if status_code == 400:
            code = "INVALID_INPUT"
        elif status_code == 401:
            code = "PERMISSION_DENIED"
        elif status_code == 404:
            code = "NOT_FOUND"
        elif status_code == 409:
            code = "CONFLICT"
        elif status_code == 429:
            code = "RATE_LIMITED"
        elif status_code >= 500:
            code = "INTERNAL_ERROR"
        else:
            code = "INTERNAL_ERROR"
    retryable = bool(extra.pop("retryable", status_code >= 500))
    details = dict(extra)
    payload: Dict[str, Any] = {
        "success": False,
        "error": message,
        "error_envelope": {
            "code": code,
            "message": message,
            "retryable": retryable,
            "details": details,
        },
    }
    payload.update(details)
    return _response(status_code, payload)


def _ok(body: Any) -> Dict:
    if isinstance(body, dict) and "success" not in body:
        body["success"] = True
    return _response(200, body)


def _json_default(value: Any) -> Any:
    if isinstance(value, Decimal):
        if value == value.to_integral_value():
            return int(value)
        return float(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


# ---------------------------------------------------------------------------
# JWT Auth (same pattern as tracker_mutation)
# ---------------------------------------------------------------------------


def _get_jwks() -> Dict[str, Any]:
    global _jwks_cache, _jwks_fetched_at
    now = time.time()
    if _jwks_cache and (now - _jwks_fetched_at) < _JWKS_TTL:
        return _jwks_cache

    if not COGNITO_USER_POOL_ID:
        raise ValueError("COGNITO_USER_POOL_ID not set")

    region = COGNITO_USER_POOL_ID.split("_")[0]
    url = (
        f"https://cognito-idp.{region}.amazonaws.com/"
        f"{COGNITO_USER_POOL_ID}/.well-known/jwks.json"
    )
    with urllib.request.urlopen(url, timeout=5) as resp:
        data = json.loads(resp.read())

    new_cache: Dict[str, Any] = {}
    for key_data in data.get("keys", []):
        kid = key_data["kid"]
        if _JWT_AVAILABLE:
            new_cache[kid] = RSAAlgorithm.from_jwk(json.dumps(key_data))
        else:
            new_cache[kid] = key_data

    _jwks_cache = new_cache
    _jwks_fetched_at = now
    return _jwks_cache


def _verify_token(token: str) -> Dict[str, Any]:
    if not _JWT_AVAILABLE:
        raise ValueError("JWT library not available in Lambda package")

    header = jwt.get_unverified_header(token)
    kid = header.get("kid")
    alg = header.get("alg", "RS256")
    if alg != "RS256":
        raise ValueError(f"Unexpected token algorithm: {alg}")

    keys = _get_jwks()
    pub_key = keys.get(kid)
    if pub_key is None:
        raise ValueError("Token key ID not found in JWKS")

    try:
        return jwt.decode(
            token, pub_key, algorithms=["RS256"],
            audience=COGNITO_CLIENT_ID, options={"verify_exp": True},
        )
    except jwt.ExpiredSignatureError:
        raise ValueError("Token has expired. Please sign in again.")
    except jwt.InvalidAudienceError:
        raise ValueError("Token audience mismatch.")
    except jwt.PyJWTError as exc:
        raise ValueError(f"Token validation failed: {exc}") from exc


def _extract_token(event: Dict) -> Optional[str]:
    headers = event.get("headers") or {}
    cookie_parts = []

    cookie_header = headers.get("cookie") or headers.get("Cookie") or ""
    if cookie_header:
        cookie_parts.extend(p.strip() for p in cookie_header.split(";") if p.strip())

    event_cookies = event.get("cookies") or []
    if isinstance(event_cookies, list):
        cookie_parts.extend(p.strip() for p in event_cookies if isinstance(p, str) and p.strip())

    for part in cookie_parts:
        if part.startswith("enceladus_id_token="):
            return unquote(part[len("enceladus_id_token="):])
    return None


def _authenticate(event: Dict, required_scopes: Optional[List[str]] = None) -> Tuple[Optional[Dict[str, Any]], Optional[Dict]]:
    """Authenticate request. Returns (claims, None) or (None, error_response)."""
    headers = event.get("headers") or {}
    if COORDINATION_INTERNAL_API_KEYS:
        internal_key = (
            headers.get("x-coordination-internal-key")
            or headers.get("X-Coordination-Internal-Key")
            or ""
        )
        if internal_key and internal_key in COORDINATION_INTERNAL_API_KEYS:
            if not _internal_key_has_scopes(internal_key, required_scopes):
                return None, _error(403, "Forbidden: internal key scope is insufficient for this operation.")
            return {"auth_mode": "internal-key", "sub": "internal-key"}, None

    token = _extract_token(event)
    if not token:
        logger.warning("No enceladus_id_token cookie found")
        return None, _error(401, "Authentication required")

    try:
        claims = _verify_token(token)
        return claims, None
    except ValueError as exc:
        logger.warning("Auth failed: %s", exc)
        return None, _error(401, str(exc))


# ---------------------------------------------------------------------------
# Project validation
# ---------------------------------------------------------------------------


def _validate_project(project_id: str) -> Optional[str]:
    global _project_cache, _project_cache_at
    now = time.time()
    if (now - _project_cache_at) >= _PROJECT_CACHE_TTL:
        _project_cache = {}
        _project_cache_at = now

    if project_id in _project_cache:
        return None if _project_cache[project_id] else f"Project '{project_id}' not found"

    try:
        ddb = _get_ddb()
        resp = boto3.client("dynamodb", region_name=DEPLOY_REGION).get_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": {"S": project_id}},
            ProjectionExpression="project_id",
        )
        exists = "Item" in resp
        _project_cache[project_id] = exists
        return None if exists else f"Project '{project_id}' not registered"
    except Exception:
        logger.warning("Project validation failed (fail-open)", exc_info=True)
        return None


# ---------------------------------------------------------------------------
# DDB helper
# ---------------------------------------------------------------------------


def _ddb_deser(item: Dict) -> Dict[str, Any]:
    return {k: _deser.deserialize(v) for k, v in item.items()}


def _utc_now() -> str:
    import datetime as dt
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_now_compact() -> str:
    import datetime as dt
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _resolve_deploy_state(project_id: str) -> Tuple[Optional[str], Optional[Dict]]:
    try:
        key = f"{CONFIG_PREFIX}/{project_id}/state.json"
        resp = _content_store().get_object(key)
        state_data = json.loads(resp["Body"].read().decode("utf-8"))
        state = str(state_data.get("state", "ACTIVE")).strip().upper() or "ACTIVE"
        return state, None
    except ClientError as exc:
        err_code = (exc.response or {}).get("Error", {}).get("Code", "")
        if err_code in {"NoSuchKey", "404", "NotFound"}:
            return "ACTIVE", None
        return None, _error(500, "Failed to read deployment state")


def _parse_limit(raw_value: Any, *, default: int, min_value: int = 1, max_value: int = 50) -> int:
    try:
        parsed = int(raw_value)
    except (TypeError, ValueError):
        parsed = default
    return max(min_value, min(parsed, max_value))


def _validate_service_group_rules(
    *,
    service_group: str,
    target_arn: str,
    validation_checks: List[str],
) -> Optional[str]:
    expected_prefixes = SERVICE_GROUP_TARGET_ARN_PREFIXES.get(service_group, ())
    if expected_prefixes and not any(target_arn.startswith(prefix) for prefix in expected_prefixes):
        return (
            f"non_ui_config.target_arn must match service_group '{service_group}' "
            f"prefixes: {', '.join(expected_prefixes)}"
        )

    required_checks = SERVICE_GROUP_REQUIRED_CHECKS.get(service_group, set())
    provided_checks = {str(check).strip() for check in validation_checks if str(check).strip()}
    missing = sorted(required_checks - provided_checks)
    if missing:
        return (
            f"non_ui_config.validation_checks missing required checks for '{service_group}': "
            f"{', '.join(missing)}"
        )
    return None


def _invoke_doc_prep_hook(project_id: str) -> Dict[str, Any]:
    event = {
        "requestContext": {"http": {"method": "POST"}},
        "rawPath": f"/api/v1/doc-prep/{project_id}",
        "pathParameters": {"projectName": project_id},
        "body": json.dumps({"dry_run": True}),
    }
    response = _get_lambda_client().invoke(
        FunctionName=DOC_PREP_LAMBDA_NAME,
        InvocationType="RequestResponse",
        Payload=json.dumps(event).encode("utf-8"),
    )
    payload_raw = response.get("Payload").read()
    decoded = payload_raw.decode("utf-8") if isinstance(payload_raw, (bytes, bytearray)) else str(payload_raw)
    payload = json.loads(decoded or "{}")
    status_code = int(payload.get("statusCode") or 500)
    body_raw = payload.get("body") or "{}"
    body = json.loads(body_raw) if isinstance(body_raw, str) else (body_raw or {})
    success = status_code < 400 and bool(body.get("success"))
    return {
        "hook": "doc_prep",
        "success": success,
        "status_code": status_code,
        "result": body,
    }


def _run_pre_deploy_hooks(project_id: str, hooks: List[str]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for hook in hooks:
        if hook != "doc_prep":
            continue
        try:
            results.append(_invoke_doc_prep_hook(project_id))
        except Exception as exc:
            results.append(
                {
                    "hook": "doc_prep",
                    "success": False,
                    "status_code": 500,
                    "result": {"success": False, "error": str(exc)},
                }
            )
    return results


# ---------------------------------------------------------------------------
# Route: POST /api/v1/deploy/submit
# ---------------------------------------------------------------------------


def _validate_pr_merged(
    owner: str, repo: str, pr_id: int, merged_at: str
) -> Tuple[bool, str]:
    """Verify PR is merged and merged_at matches GitHub API. ENC-FTR-037.

    Returns (True, "") on success or (False, reason) on failure.
    """
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/pulls/{pr_id}"
    headers = {"User-Agent": "enceladus-deploy-intake/1.0", "Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            pr_data = json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False, f"PR #{pr_id} not found in {owner}/{repo}"
        return False, f"GitHub API returned HTTP {exc.code} for PR #{pr_id}"
    except Exception as exc:
        return False, f"GitHub API unavailable: {exc}"

    api_merged_at = pr_data.get("merged_at")
    if not api_merged_at:
        return False, f"PR #{pr_id} is not merged (merged_at is null)"

    try:
        from datetime import datetime as _dt, timezone as _tz
        api_dt = _dt.fromisoformat(api_merged_at.replace("Z", "+00:00"))
        given_dt = _dt.fromisoformat(merged_at.replace("Z", "+00:00"))
        diff_seconds = abs((api_dt - given_dt).total_seconds())
        if diff_seconds > 60:
            return False, (
                f"merged_at mismatch: provided={merged_at}, "
                f"github={api_merged_at} (diff={diff_seconds:.0f}s)"
            )
    except ValueError as exc:
        return False, f"Invalid merged_at timestamp format: {exc}"

    return True, ""


# ENC-TSK-E29: S3 artifact key validation (E20 AC-6)
# Arch tags correspond to the split-artifact build pipeline output structure:
#   lambda-artifacts/{git_sha}/arm64-py312/{function_name}.zip  (prod and gamma)
# ENC-TSK-Q20: prod's legacy x86 tag retired -- both planes deploy from the
# same arm64-py312 artifact family (see envs/architecture.yaml).
ARTIFACT_ARCH_TAGS = {"prod": "arm64-py312", "gamma": "arm64-py312"}
VALID_ARTIFACT_ARCH_TAGS = frozenset(ARTIFACT_ARCH_TAGS.values())
_ARTIFACT_S3_KEY_RE = re.compile(
    r"^lambda-artifacts/[0-9a-f]{7,40}/([a-zA-Z0-9_-]+)/[a-zA-Z0-9_.-]+\.zip$"
)


def _validate_artifact_s3_key(key: str, project_id: str) -> Optional[str]:
    """Validate source_artifact_s3_key format and arch tag vs target environment.

    Returns an error string if invalid, None if valid.
    """
    m = _ARTIFACT_S3_KEY_RE.match(key)
    if not m:
        return (
            f"source_artifact_s3_key format invalid: {key!r}. "
            f"Expected: lambda-artifacts/{{git_sha}}/{{arch_tag}}/{{function_name}}.zip "
            f"where arch_tag is one of: {', '.join(sorted(VALID_ARTIFACT_ARCH_TAGS))}"
        )
    arch_tag = m.group(1)
    if arch_tag not in VALID_ARTIFACT_ARCH_TAGS:
        return (
            f"source_artifact_s3_key arch tag '{arch_tag}' is not recognized. "
            f"Must be one of: {', '.join(sorted(VALID_ARTIFACT_ARCH_TAGS))}"
        )
    is_gamma = project_id.rstrip("/").endswith("-gamma")
    expected_tag = ARTIFACT_ARCH_TAGS["gamma"] if is_gamma else ARTIFACT_ARCH_TAGS["prod"]
    if arch_tag != expected_tag:
        env_label = "gamma" if is_gamma else "prod"
        return (
            f"source_artifact_s3_key arch tag mismatch: key contains '{arch_tag}' "
            f"but project '{project_id}' targets {env_label} (expected '{expected_tag}')"
        )
    return None


def _project_next_version(current: str, change_type: str) -> Optional[str]:
    """Return projected next semver given current version and change_type."""
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", current.strip())
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if change_type == "major":
        return f"{major + 1}.0.0"
    if change_type == "minor":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def _handle_submit(event: Dict, body: Dict) -> Dict:
    project_id = body.get("project_id", "").strip()
    change_type = body.get("change_type", "").strip().lower()
    deployment_type = body.get("deployment_type", "github_public_static").strip()
    summary = body.get("summary", "").strip()
    changes = body.get("changes", [])
    related_record_ids = body.get("related_record_ids", [])
    files_changed = body.get("files_changed", [])
    submitted_by = body.get("submitted_by", "api-user")
    non_ui_config = body.get("non_ui_config", {})
    pre_deploy_hooks = body.get("pre_deploy_hooks", [])
    # ENC-FTR-037: PR merge gate — all deployments require a merged PR
    pr_id = body.get("pr_id")
    merged_at = (body.get("merged_at") or "").strip()
    pr_owner = body.get("pr_owner", "NX-2021-L")
    pr_repo = body.get("pr_repo", "enceladus")
    # ENC-TSK-E29: Optional S3 artifact key for pre-built Lambda packages
    source_artifact_s3_key = (body.get("source_artifact_s3_key") or "").strip()
    # ENC-ISS-916: retrospective telemetry, never a request to deploy.
    record_only = _coerce_record_only(body.get("record_only"))

    # Validation
    if not project_id:
        return _error(400, "project_id is required")
    if change_type not in VALID_CHANGE_TYPES:
        return _error(400, f"change_type must be one of: {', '.join(sorted(VALID_CHANGE_TYPES))}")
    if deployment_type not in VALID_DEPLOYMENT_TYPES:
        return _error(400, f"deployment_type must be one of: {', '.join(sorted(VALID_DEPLOYMENT_TYPES))}")
    if not summary:
        return _error(400, "summary is required")
    if len(summary) > MAX_SUMMARY_LENGTH:
        return _error(400, f"summary exceeds {MAX_SUMMARY_LENGTH} characters")
    # ENC-FTR-037: All deployments require a merged PR validated via GitHub API.
    # pr_id: GitHub PR number (int). merged_at: ISO 8601 timestamp from merged PR.
    if pr_id is None or not merged_at:
        return _error(400, (
            "pr_id and merged_at are required for all deployments (ENC-FTR-037). "
            "Advance the task to merged-main status via the checkout service to obtain these values."
        ))
    try:
        pr_id_int = int(pr_id)
    except (TypeError, ValueError):
        return _error(400, f"pr_id must be an integer, got: {pr_id!r}")
    pr_valid, pr_reason = _validate_pr_merged(pr_owner, pr_repo, pr_id_int, merged_at)
    if not pr_valid:
        return _error(400, f"PR merge validation failed: {pr_reason}")
    # ENC-TSK-E29: Validate artifact S3 key arch tag when present (E20 AC-6)
    if source_artifact_s3_key:
        artifact_err = _validate_artifact_s3_key(source_artifact_s3_key, project_id)
        if artifact_err:
            return _error(400, artifact_err)
    if not isinstance(changes, list):
        return _error(400, "changes must be an array of strings")
    if len(changes) > MAX_CHANGES_COUNT:
        return _error(400, f"changes exceeds {MAX_CHANGES_COUNT} items")
    if pre_deploy_hooks is None:
        pre_deploy_hooks = []
    if not isinstance(pre_deploy_hooks, list):
        return _error(400, "pre_deploy_hooks must be an array of strings")
    pre_deploy_hooks = [str(h).strip() for h in pre_deploy_hooks if str(h).strip()]
    unknown_hooks = sorted(set(pre_deploy_hooks) - SUPPORTED_PRE_DEPLOY_HOOKS)
    if unknown_hooks:
        return _error(400, f"Unsupported pre_deploy_hooks: {', '.join(unknown_hooks)}")

    if deployment_type in NON_UI_SERVICE_GROUP_BY_TYPE:
        if not isinstance(non_ui_config, dict):
            return _error(400, "non_ui_config must be an object for non-UI deployment types")

        expected_group = NON_UI_SERVICE_GROUP_BY_TYPE[deployment_type]
        service_group = str(non_ui_config.get("service_group", "")).strip()
        if not service_group:
            return _error(400, "non_ui_config.service_group is required for non-UI deployment types")
        if service_group != expected_group:
            return _error(
                400,
                f"non_ui_config.service_group must be '{expected_group}' for deployment_type '{deployment_type}'",
            )

        target_arn = str(non_ui_config.get("target_arn", "")).strip()
        if not target_arn:
            return _error(400, "non_ui_config.target_arn is required for non-UI deployment types")
        validation_checks = non_ui_config.get("validation_checks")
        if validation_checks is None:
            validation_checks = sorted(SERVICE_GROUP_REQUIRED_CHECKS.get(expected_group, set()))
            non_ui_config["validation_checks"] = validation_checks
        if not isinstance(validation_checks, list):
            return _error(400, "non_ui_config.validation_checks must be an array of strings")
        validation_checks_norm = [str(check).strip() for check in validation_checks if str(check).strip()]
        non_ui_config["validation_checks"] = validation_checks_norm
        rules_error = _validate_service_group_rules(
            service_group=expected_group,
            target_arn=target_arn,
            validation_checks=validation_checks_norm,
        )
        if rules_error:
            return _error(400, rules_error)

    # Validate project exists
    proj_err = _validate_project(project_id)
    if proj_err:
        return _error(404, proj_err)

    pre_deploy_results: List[Dict[str, Any]] = []
    if pre_deploy_hooks:
        pre_deploy_results = _run_pre_deploy_hooks(project_id, pre_deploy_hooks)
        failed_hooks = [result for result in pre_deploy_results if not result.get("success")]
        if failed_hooks:
            return _error(
                409,
                "Pre-deploy hook execution failed",
                pre_deploy_results=pre_deploy_results,
            )

    # Read deploy state
    deploy_state, state_error = _resolve_deploy_state(project_id)
    if state_error:
        return state_error

    # Generate request ID
    request_id = f"REQ-{_utc_now_compact()}-{secrets.token_hex(3)}"
    now = _utc_now()

    # Write to DynamoDB
    item = {
        "project_id": {"S": project_id},
        "record_id": {"S": f"request#{request_id}"},
        "request_id": {"S": request_id},
        "record_type": {"S": "request"},
        "status": {"S": RECORD_ONLY_STATUS if record_only else "pending"},
        "submitted_at": {"S": now},
        "submitted_by": {"S": submitted_by},
        "change_type": {"S": change_type},
        "deployment_type": {"S": deployment_type},
        "summary": {"S": summary[:MAX_SUMMARY_LENGTH]},
        "changes": {"L": [{"S": c[:MAX_CHANGE_LENGTH]} for c in changes[:MAX_CHANGES_COUNT]]},
        "related_record_ids": {"L": [{"S": r} for r in related_record_ids]},
    }
    if files_changed:
        item["files_changed"] = {"L": [{"S": f} for f in files_changed]}
    if deployment_type in NON_UI_SERVICE_GROUP_BY_TYPE:
        item["non_ui_config"] = {"S": json.dumps(non_ui_config)}
    if pre_deploy_hooks:
        item["pre_deploy_hooks"] = {"L": [{"S": hook} for hook in pre_deploy_hooks]}
    if pre_deploy_results:
        item["pre_deploy_results"] = {"S": json.dumps(pre_deploy_results)}
    if source_artifact_s3_key:
        item["source_artifact_s3_key"] = {"S": source_artifact_s3_key}

    ddb = _get_ddb()
    ddb.put_item(TableName=DEPLOY_TABLE, Item=item)
    if record_only:
        item["record_only"] = {"BOOL": True}

    logger.info(f"Wrote deployment request {request_id} for project {project_id}")

    # Version projection (ENC-FTR-033): read current version and compute next.
    # Graceful — never fails the request if S3 is unavailable.
    projected_next_version: Optional[str] = None
    release_notes_required: Optional[bool] = None
    release_notes_guidance: Optional[str] = None
    try:
        ver_key = f"{CONFIG_PREFIX}/{project_id}/current-version.json"
        ver_resp = _content_store().get_object(ver_key)
        ver_data = json.loads(ver_resp["Body"].read().decode("utf-8"))
        current_ver = ver_data.get("version", "")
        if current_ver:
            projected_next_version = _project_next_version(current_ver, change_type)
            if change_type in {"major", "minor"} and projected_next_version:
                release_notes_required = True
                release_notes_guidance = (
                    f"This is a {change_type} version increment. Governance requires a release notes "
                    f"document via documents_put before the deploy completes. "
                    f"Title: 'Release Notes {projected_next_version} — {project_id}'. "
                    f"Add the document ID to related_record_ids on any future deploy request for this version."
                )
    except Exception:
        logger.info("Version projection skipped (current-version.json unavailable)", exc_info=True)

    # Send SQS trigger if ACTIVE
    message = "Deployment request queued."
    queued_paused = False
    if record_only:
        # ENC-ISS-916: no SQS send on ANY path, whatever the project state. The
        # row is telemetry for a deploy that already completed.
        message = (
            "Deploy recorded (record_only). No deployment was queued and no "
            "trigger was sent."
        )
    elif deploy_state == "PAUSED":
        message = "Deployment request stored. Deployments are currently PAUSED."
        queued_paused = True
    elif SQS_QUEUE_URL:
        try:
            sqs = _get_sqs()
            sqs.send_message(
                QueueUrl=SQS_QUEUE_URL,
                MessageBody=json.dumps({"project_id": project_id, "trigger": "deploy_request"}),
                MessageGroupId=project_id,
            )
            message = "Deployment request queued. 60-second debounce window started."
        except Exception:
            logger.warning("SQS trigger failed", exc_info=True)
            message = "Deployment request stored. SQS trigger failed — will be picked up on next trigger."

    response_body: Dict[str, Any] = {
        "request_id": request_id,
        "deployment_type": deployment_type,
        "project_state": deploy_state,
        "queued_paused": queued_paused,
        "record_only": record_only,
        "status": RECORD_ONLY_STATUS if record_only else "pending",
        "message": message,
        "pre_deploy_results": pre_deploy_results,
    }
    if projected_next_version is not None:
        response_body["projected_next_version"] = projected_next_version
    if release_notes_required is not None:
        response_body["release_notes_required"] = release_notes_required
        response_body["release_notes_guidance"] = release_notes_guidance
    return _ok(response_body)


# ---------------------------------------------------------------------------
# Route: GET /api/v1/deploy/state/{projectId}
# ---------------------------------------------------------------------------


def _handle_get_state(project_id: str) -> Dict:
    try:
        key = f"{CONFIG_PREFIX}/{project_id}/state.json"
        resp = _content_store().get_object(key)
        data = json.loads(resp["Body"].read().decode("utf-8"))
        return _ok({"project_id": project_id, **data})
    except ClientError as e:
        err_code = (e.response or {}).get("Error", {}).get("Code", "")
        if err_code in {"NoSuchKey", "404", "NotFound"}:
            return _ok({
                "project_id": project_id,
                "state": "ACTIVE",
                "updated_at": None,
                "updated_by": "default",
                "reason": None,
            })
        return _error(500, "Failed to read deployment state")


# ---------------------------------------------------------------------------
# Route: PATCH /api/v1/deploy/state/{projectId}
# ---------------------------------------------------------------------------


def _handle_set_state(project_id: str, body: Dict) -> Dict:
    new_state = body.get("state", "").strip().upper()
    reason = body.get("reason")

    if new_state not in ("ACTIVE", "PAUSED"):
        return _error(400, "state must be ACTIVE or PAUSED")

    now = _utc_now()
    data = {
        "state": new_state,
        "updated_at": now,
        "updated_by": "api-user",
        "reason": reason,
        "paused_since": now if new_state == "PAUSED" else None,
    }

    key = f"{CONFIG_PREFIX}/{project_id}/state.json"
    _content_store().put_object(
        key,
        json.dumps(data, indent=2).encode("utf-8"),
        ContentType="application/json",
    )

    result = {"project_id": project_id, **data, "message": f"State set to {new_state}"}

    # If setting to ACTIVE, check for pending requests and trigger
    if new_state == "ACTIVE" and SQS_QUEUE_URL:
        ddb = _get_ddb()
        resp = ddb.query(
            TableName=DEPLOY_TABLE,
            KeyConditionExpression="project_id = :pid AND begins_with(record_id, :prefix)",
            FilterExpression="#st = :pending",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":pid": {"S": project_id},
                ":prefix": {"S": "request#"},
                ":pending": {"S": "pending"},
            },
            Select="COUNT",
        )
        pending_count = resp.get("Count", 0)
        if pending_count > 0:
            try:
                sqs = _get_sqs()
                sqs.send_message(
                    QueueUrl=SQS_QUEUE_URL,
                    MessageBody=json.dumps({"project_id": project_id, "trigger": "state_activated"}),
                    MessageGroupId=project_id,
                )
                result["pending_requests_triggered"] = pending_count
            except Exception:
                logger.warning("SQS trigger on ACTIVE failed", exc_info=True)

    return _ok(result)


# ---------------------------------------------------------------------------
# Route: GET /api/v1/deploy/status/{specId}
# ---------------------------------------------------------------------------


def _handle_get_status(spec_id: str, project_id: str) -> Dict:
    ddb = _get_ddb()
    resp = ddb.get_item(
        TableName=DEPLOY_TABLE,
        Key={"project_id": {"S": project_id}, "record_id": {"S": f"spec#{spec_id}"}},
    )
    item = resp.get("Item")
    if not item:
        return _error(404, f"Spec {spec_id} not found")

    data = _ddb_deser(item)
    # Parse integration_analysis if it's a JSON string
    if isinstance(data.get("integration_analysis"), str):
        try:
            data["integration_analysis"] = json.loads(data["integration_analysis"])
        except (json.JSONDecodeError, TypeError):
            pass

    return _ok(data)


# ---------------------------------------------------------------------------
# Route: GET /api/v1/deploy/history/{projectId}
# ---------------------------------------------------------------------------


def _handle_get_history(project_id: str, limit: int = 10) -> Dict:
    ddb = _get_ddb()
    results = []
    limit = _parse_limit(limit, default=10, min_value=1, max_value=50)
    kwargs = {
        "TableName": DEPLOY_TABLE,
        "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :prefix)",
        "ExpressionAttributeValues": {
            ":pid": {"S": project_id},
            ":prefix": {"S": "deploy#"},
        },
        "ScanIndexForward": False,
    }
    while True:
        resp = ddb.query(**kwargs)
        results.extend([_ddb_deser(item) for item in resp.get("Items", [])])
        if len(results) >= limit or "LastEvaluatedKey" not in resp:
            break
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]

    recorded, page_cap_hit = _recorded_only_deploys(ddb, project_id, limit)
    results.extend(recorded)
    results.sort(key=lambda r: r.get("deployed_at", ""), reverse=True)
    body: Dict[str, Any] = {"project_id": project_id, "deployments": results[:limit]}
    if page_cap_hit:
        body["recorded_only_page_cap_hit"] = True
    return _ok(body)


RECORDED_ONLY_MAX_PAGES = 5
# Only the attributes the history shape reads. All are aliased: several are DynamoDB reserved words.
_RECORDED_ONLY_FIELDS = ("record_id", "request_id", "status", "deployment_type", "change_type", "summary", "changes",
                         "related_record_ids", "submitted_at")


def _recorded_only_deploys(ddb, project_id: str, limit: int) -> Tuple[List[Dict[str, Any]], bool]:
    """ENC-TSK-T84-0B (ENC-ISS-814): a record_only submission (a Gen2 Lambda deploy that already happened) is stored as a
    request# row with a terminal status and never gets a deploy# row. List those rows too, newest first, in the history
    shape. Nothing is written: no version is assigned and the changelog's deploy# rows are untouched.

    ENC-TSK-T84-1H: the status filter runs after the read, so a project with few such rows would page through every
    request# row. The query stops after RECORDED_ONLY_MAX_PAGES pages; the second value says that older rows were left."""
    found: List[Dict[str, Any]] = []
    names = {f"#f{i}": field for i, field in enumerate(_RECORDED_ONLY_FIELDS)}
    kwargs: Dict[str, Any] = {
        "TableName": DEPLOY_TABLE,
        "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :prefix)",
        "FilterExpression": "#st = :recorded",
        "ProjectionExpression": ", ".join(names),
        "ExpressionAttributeNames": {"#st": "status", **names},
        "ExpressionAttributeValues": {
            ":pid": {"S": project_id},
            ":prefix": {"S": "request#"},
            ":recorded": {"S": RECORD_ONLY_STATUS},
        },
        "ScanIndexForward": False,  # request ids start with their UTC time
    }
    for _ in range(RECORDED_ONLY_MAX_PAGES):
        resp = ddb.query(**kwargs)
        for item in resp.get("Items", []):
            data = _ddb_deser(item)
            found.append({
                "deploy_id": data.get("request_id"),
                "record_id": data.get("record_id"),
                "record_type": "request",
                "project_id": project_id,
                "status": data.get("status"),
                "deployment_type": data.get("deployment_type"),
                "change_type": data.get("change_type"),
                "release_summary": data.get("summary"),
                "changes": data.get("changes", []),
                "related_record_ids": data.get("related_record_ids", []),
                "deployed_at": data.get("submitted_at", ""),
            })
        if len(found) >= limit or "LastEvaluatedKey" not in resp:
            return found[:limit], False
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
    return found[:limit], True


# ---------------------------------------------------------------------------
# Route: GET /api/v1/deploy/pending/{projectId}
# ---------------------------------------------------------------------------


def _handle_get_pending(project_id: str, limit: int = 50) -> Dict:
    ddb = _get_ddb()
    results: List[Dict[str, Any]] = []
    limit = _parse_limit(limit, default=50, min_value=1, max_value=200)
    kwargs: Dict[str, Any] = {
        "TableName": DEPLOY_TABLE,
        "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :prefix)",
        "FilterExpression": "#st = :pending",
        "ExpressionAttributeNames": {"#st": "status"},
        "ExpressionAttributeValues": {
            ":pid": {"S": project_id},
            ":prefix": {"S": "request#"},
            ":pending": {"S": "pending"},
        },
        "ScanIndexForward": True,
    }
    while True:
        resp = ddb.query(**kwargs)
        for item in resp.get("Items", []):
            data = _ddb_deser(item)
            results.append(
                {
                    "request_id": data.get("request_id"),
                    "status": data.get("status"),
                    "change_type": data.get("change_type"),
                    "deployment_type": data.get("deployment_type"),
                    "summary": data.get("summary"),
                    "submitted_at": data.get("submitted_at"),
                    "submitted_by": data.get("submitted_by"),
                }
            )
            if len(results) >= limit:
                break
        if len(results) >= limit or "LastEvaluatedKey" not in resp:
            break
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]

    results.sort(key=lambda r: r.get("submitted_at") or "")
    return _ok({"project_id": project_id, "count": len(results), "requests": results})


# ---------------------------------------------------------------------------
# Route: GET /api/v1/deploy/queue
# Returns deployment_decision records in pending_approval status.
# Part of the Generational Metabolism Framework (DOC-63420302EF65 §6).
# ---------------------------------------------------------------------------


def _handle_get_queue(project_id: str, limit: int = 50) -> Dict:
    """Return deployment_decision records awaiting approval, ordered by created_at."""
    ddb = _get_ddb()
    results: List[Dict[str, Any]] = []
    limit = _parse_limit(limit, default=50, min_value=1, max_value=200)
    kwargs: Dict[str, Any] = {
        "TableName": DEPLOY_TABLE,
        "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :prefix)",
        "FilterExpression": "#st IN (:pending, :awaiting)",
        "ExpressionAttributeNames": {"#st": "status"},
        "ExpressionAttributeValues": {
            ":pid": {"S": project_id},
            ":prefix": {"S": "decision#"},
            ":pending": {"S": "pending_approval"},
            ":awaiting": {"S": "awaiting_prod_approval"},
        },
        "ScanIndexForward": True,
    }
    while True:
        resp = ddb.query(**kwargs)
        for item in resp.get("Items", []):
            data = _ddb_deser(item)
            results.append({
                "record_id": data.get("record_id", ""),
                "status": data.get("status", ""),
                "github_pr_number": data.get("github_pr_number"),
                "github_pr_url": data.get("github_pr_url", ""),
                "pr_title": data.get("pr_title", ""),
                "pr_author": data.get("pr_author", ""),
                "head_branch": data.get("head_branch", ""),
                "head_sha": data.get("head_sha", ""),
                "original_target": data.get("original_target", ""),
                "generation_id": data.get("generation_id", ""),
                "related_enceladus_task_ids": data.get("related_enceladus_task_ids", []),
                "related_enceladus_feature_ids": data.get("related_enceladus_feature_ids", []),
                "created_at": data.get("created_at", ""),
            })
            if len(results) >= limit:
                break
        if len(results) >= limit or "LastEvaluatedKey" not in resp:
            break
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]

    results.sort(key=lambda r: r.get("created_at") or "")
    return _ok({
        "project_id": project_id,
        "count": len(results),
        "decisions": results,
    })


# ---------------------------------------------------------------------------
# Route: POST /api/v1/deploy/trigger/{projectId}
# ---------------------------------------------------------------------------


def _handle_trigger(project_id: str) -> Dict:
    if not SQS_QUEUE_URL:
        return _error(500, "Deploy trigger queue is not configured", code="CONFIGURATION_ERROR", retryable=False)

    deploy_state, state_error = _resolve_deploy_state(project_id)
    if state_error:
        return state_error

    if deploy_state == "PAUSED":
        return _ok(
            {
                "project_id": project_id,
                "project_state": deploy_state,
                "triggered": False,
                "queued_paused": True,
                "message": "Deployments are currently PAUSED. Trigger was not sent.",
            }
        )

    try:
        sqs = _get_sqs()
        message = {
            "project_id": project_id,
            "trigger": "manual_api",
            "ts": _utc_now_compact(),
        }
        resp = sqs.send_message(
            QueueUrl=SQS_QUEUE_URL,
            MessageBody=json.dumps(message),
            MessageGroupId=project_id,
        )
        return _ok(
            {
                "project_id": project_id,
                "project_state": deploy_state,
                "triggered": True,
                "queued_paused": False,
                "message_id": resp.get("MessageId", ""),
                "triggered_at": _utc_now(),
            }
        )
    except Exception:
        logger.warning("Manual deploy trigger failed", exc_info=True)
        return _error(500, "Failed to send deploy trigger", code="UPSTREAM_ERROR", retryable=True)


# ---------------------------------------------------------------------------
# Path routing
# ---------------------------------------------------------------------------

# Patterns for path parsing (supports both direct and CloudFront-forwarded paths)
_SUBMIT_PATTERN = re.compile(r"(?:/api/v1/deploy)?/submit$")
_STATE_PATTERN = re.compile(r"(?:/api/v1/deploy)?/state/(?P<projectId>[a-z0-9_-]+)$")
_STATUS_PATTERN = re.compile(r"(?:/api/v1/deploy)?/status/(?P<specId>[A-Z0-9_-]+)$")
_HISTORY_PATTERN = re.compile(r"(?:/api/v1/deploy)?/history/(?P<projectId>[a-z0-9_-]+)$")
_PENDING_PATTERN = re.compile(r"(?:/api/v1/deploy)?/pending/(?P<projectId>[a-z0-9_-]+)$")
_QUEUE_PATTERN = re.compile(r"(?:/api/v1/deploy)?/queue$")
_TRIGGER_PATTERN = re.compile(r"(?:/api/v1/deploy)?/trigger/(?P<projectId>[a-z0-9_-]+)$")
_OPTIONS_PATTERN = re.compile(r"(?:/api/v1/deploy)?/")


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict:
    """Main Lambda entry point."""
    method = (event.get("requestContext", {}).get("http", {}).get("method")
              or event.get("httpMethod", "")).upper()
    path = event.get("rawPath") or event.get("path") or ""

    logger.info(f"deploy_intake: {method} {path}")

    # CORS preflight
    if method == "OPTIONS":
        return _response(204, "")

    # Auth (Cognito cookie or internal service key)
    required_scopes = ["deploy:read"] if method == "GET" else ["deploy:write"]
    _claims, auth_error = _authenticate(event, required_scopes)
    if auth_error:
        return auth_error

    # ENC-TSK-U15 / ENC-ISS-963: a write on the session cookie must show it was not forged by
    # another site. Anything that is not the internal key was authenticated from the cookie.
    cookie = (_claims or {}).get("auth_mode") != "internal-key"
    refused = cookie_write_guard.check(method, event.get("headers"), _write_origins(), cookie)
    if refused is not None:
        logger.warning("cookie write refused method=%s path=%s reason=%s", method, path, refused[1])
        return _error(refused[0], refused[2], reason=refused[1],
                      code="INVALID_INPUT" if refused[0] == 415 else "PERMISSION_DENIED")

    # Parse body
    body = {}
    raw_body = event.get("body")
    if raw_body:
        try:
            body = json.loads(raw_body) if isinstance(raw_body, str) else raw_body
        except (json.JSONDecodeError, TypeError):
            return _error(400, "Invalid JSON body")

    # Route dispatch
    try:
        # POST /submit
        if method == "POST":
            m = _SUBMIT_PATTERN.search(path)
            if m:
                return _handle_submit(event, body)

        # GET or PATCH /state/{projectId}
        m = _STATE_PATTERN.search(path)
        if m:
            project_id = m.group("projectId")
            if method == "GET":
                return _handle_get_state(project_id)
            elif method == "PATCH":
                return _handle_set_state(project_id, body)

        # GET /status/{specId}
        if method == "GET":
            m = _STATUS_PATTERN.search(path)
            if m:
                spec_id = m.group("specId")
                # Need project_id from query string
                qs = event.get("queryStringParameters") or {}
                project_id = qs.get("project") or body.get("project_id", "")
                if not project_id:
                    return _error(400, "project query parameter required for status lookup")
                return _handle_get_status(spec_id, project_id)

        # GET /history/{projectId}
        if method == "GET":
            m = _HISTORY_PATTERN.search(path)
            if m:
                project_id = m.group("projectId")
                qs = event.get("queryStringParameters") or {}
                limit = _parse_limit(qs.get("limit"), default=10, min_value=1, max_value=50)
                return _handle_get_history(project_id, limit)

        # GET /pending/{projectId}
        if method == "GET":
            m = _PENDING_PATTERN.search(path)
            if m:
                project_id = m.group("projectId")
                qs = event.get("queryStringParameters") or {}
                limit = _parse_limit(qs.get("limit"), default=50, min_value=1, max_value=200)
                return _handle_get_pending(project_id, limit)

        # GET /queue — deployment_decision records pending approval
        if method == "GET":
            m = _QUEUE_PATTERN.search(path)
            if m:
                qs = event.get("queryStringParameters") or {}
                project_id = qs.get("project_id", "enceladus")
                limit = _parse_limit(qs.get("limit"), default=50, min_value=1, max_value=200)
                return _handle_get_queue(project_id, limit)

        # POST /trigger/{projectId}
        if method == "POST":
            m = _TRIGGER_PATTERN.search(path)
            if m:
                project_id = m.group("projectId")
                return _handle_trigger(project_id)

        return _error(404, f"Route not found: {method} {path}")

    except (ClientError, BotoCoreError) as e:
        logger.error(f"AWS error: {e}", exc_info=True)
        return _error(500, "Internal service error")
    except Exception as e:
        logger.error(f"Unexpected error: {e}", exc_info=True)
        return _error(500, "Internal service error")
