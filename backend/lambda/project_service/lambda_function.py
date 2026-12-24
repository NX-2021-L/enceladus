"""project_service/lambda_function.py

Lambda service for centralized project lifecycle management via the Enceladus API.
Handles creation, listing, and retrieval of projects from the `projects` DynamoDB
table.  All project initialization flows through this service — agents and users
cannot create projects by writing directly to DynamoDB.

Routes (via API Gateway proxy):
    POST   /api/v1/projects                        Create a new project
    GET    /api/v1/projects                        List all projects
    GET    /api/v1/projects/{projectName}           Get a single project
    OPTIONS /api/v1/projects[/{projectName}]        CORS preflight

Auth:
    Reads the `enceladus_id_token` cookie from the Cookie header.
    Validates the JWT using Cognito JWKS (RS256, cached module-level).

Environment variables:
    COGNITO_USER_POOL_ID   us-east-1_b2D0V3E1k
    COGNITO_CLIENT_ID      6q607dk3liirhtecgps7hifmlk
    PROJECTS_TABLE         default: projects
    TRACKER_TABLE          default: devops-project-tracker
    DYNAMODB_REGION        default: us-west-2
    S3_BUCKET              default: jreese-net
    S3_REFERENCE_PREFIX    default: mobile/v1/reference
    TEMPLATE_URL           default: agentharmony GitHub raw URL
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
import os
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote

import boto3
from boto3.dynamodb.types import TypeDeserializer
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

try:  # ENC-TSK-U19: vendored to the function root by .build_extras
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


def _first_nonempty_env(*names: str) -> str:
    for name in names:
        value = str(os.environ.get(name, "")).strip()
        if value:
            return value
    return ""


def _normalize_api_keys(*raw_values: str) -> tuple[str, ...]:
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

PROJECTS_TABLE = os.environ.get("PROJECTS_TABLE", "projects")
TRACKER_TABLE = os.environ.get("TRACKER_TABLE", "devops-project-tracker")
DYNAMODB_REGION = os.environ.get("DYNAMODB_REGION", "us-west-2")
S3_BUCKET = os.environ.get("S3_BUCKET", "jreese-net")
S3_REFERENCE_PREFIX = os.environ.get("S3_REFERENCE_PREFIX", "mobile/v1/reference")
COGNITO_USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "")
COGNITO_CLIENT_ID = os.environ.get("COGNITO_CLIENT_ID", "")
COORDINATION_INTERNAL_API_KEY = _first_nonempty_env(
    "ENCELADUS_COORDINATION_API_INTERNAL_API_KEY",
    "ENCELADUS_COORDINATION_INTERNAL_API_KEY",
    "COORDINATION_INTERNAL_API_KEY",
)
COORDINATION_INTERNAL_API_KEY_PREVIOUS = _first_nonempty_env(
    "ENCELADUS_COORDINATION_API_INTERNAL_API_KEY_PREVIOUS",
    "ENCELADUS_COORDINATION_INTERNAL_API_KEY_PREVIOUS",
    "COORDINATION_INTERNAL_API_KEY_PREVIOUS",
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
CORS_ORIGIN = "https://enceladus.jreese.net"
PREFIX_GSI = "prefix-index"
TRACKER_GSI = "project-type-index"
TEMPLATE_URL = os.environ.get(
    "TEMPLATE_URL",
    "https://raw.githubusercontent.com/me-jreese/agentharmony/main/"
    "src/agent-reference-template/%24PROJECT-reference-template.md",
)

# Validation patterns
_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{0,49}$")
_PREFIX_PATTERN = re.compile(r"^[A-Z]{3}$")
_REPO_URL_PATTERN = re.compile(r"^https?://[^\s]+$")
_VALID_CREATE_STATUSES = {"planning", "development", "active_production"}
_ALL_STATUSES = _VALID_CREATE_STATUSES | {"closed", "archived"}

# ENC-TSK-H84 / ENC-FTR-111: per-project deploy_policy. ci_triggered means deploys are kicked
# off by CI on merge (the Universal Arc-Walker may mechanically auto-walk deploy-init, ruling
# O-2); manual means a human/external actor triggers the deploy (the walker must not auto-walk).
# Default ci_triggered. Existing/absent values read as the default (the seeded baseline) — see
# _enrich_project and the lifecycle_service deploy-init gate.
DEPLOY_POLICY_CI_TRIGGERED = "ci_triggered"
DEPLOY_POLICY_MANUAL = "manual"
_VALID_DEPLOY_POLICIES = {DEPLOY_POLICY_CI_TRIGGERED, DEPLOY_POLICY_MANUAL}
_DEFAULT_DEPLOY_POLICY = DEPLOY_POLICY_CI_TRIGGERED

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ---------------------------------------------------------------------------
# Module-level caches (reused across warm Lambda invocations)
# ---------------------------------------------------------------------------

_jwks_cache: Dict[str, Any] = {}
_jwks_fetched_at: float = 0.0
_JWKS_TTL = 3600.0

_deserializer = TypeDeserializer()


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "") or default)
    except ValueError:
        return default


# DVP-TSK-A01: days_since_active is derived from the newest updated_at across a project's
# tracker records, which costs a full paginated GSI Query per project. Only that one derived
# value is cached (project rows themselves are always read fresh). The cache holds the max
# updated_at timestamp, NOT the day count, so the count is recomputed against "now" on every
# read; the only staleness is a write landing inside the TTL window, and the value is a
# whole-day integer. Set PROJECT_ACTIVITY_CACHE_TTL_SECONDS=0 to disable.
#
# DVP-TSK-A83: the primary source is now a stored value. The feed_publisher stream consumer keeps
# projects.last_activity_at as a monotonic max of the tracker records' updated_at, so a project
# row that carries it needs no tracker Query at all (cold or warm). The Query + cache above is
# only the fallback for rows that do not carry the attribute yet (never touched since the
# consumer shipped, and not yet backfilled by tools/backfill_project_last_activity.py).
_ACTIVITY_ATTR = "last_activity_at"
_ACTIVITY_TTL = _env_float("PROJECT_ACTIVITY_CACHE_TTL_SECONDS", 300.0)
_ACTIVITY_MAX_WORKERS = 8
# project_id -> (monotonic expiry, newest updated_at ISO string or None)
_activity_cache: Dict[str, Tuple[float, Optional[str]]] = {}


def _parse_internal_scope_map(raw: str) -> Dict[str, Set[str]]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("Invalid COORDINATION_INTERNAL_API_KEY_SCOPES JSON; ignoring scoped auth map")
        return {}
    if not isinstance(parsed, dict):
        return {}
    out: Dict[str, Set[str]] = {}
    for key, value in parsed.items():
        token = str(key or "").strip()
        if not token:
            continue
        scopes: Set[str] = set()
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

# ---------------------------------------------------------------------------
# JWT Auth (identical pattern to tracker_mutation)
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
    try:
        header = jwt.get_unverified_header(token)
    except Exception as exc:
        raise ValueError(f"Invalid token header: {exc}") from exc
    kid = header.get("kid")
    alg = header.get("alg", "RS256")
    if alg != "RS256":
        raise ValueError(f"Unexpected token algorithm: {alg}")
    keys = _get_jwks()
    pub_key = keys.get(kid)
    if pub_key is None:
        raise ValueError("Token key ID not found in JWKS")
    try:
        claims = jwt.decode(
            token, pub_key, algorithms=["RS256"],
            audience=COGNITO_CLIENT_ID, options={"verify_exp": True},
        )
    except jwt.ExpiredSignatureError:
        raise ValueError("Token has expired. Please sign in again.")
    except jwt.InvalidAudienceError:
        raise ValueError("Token audience mismatch.")
    except jwt.PyJWTError as exc:
        raise ValueError(f"Token validation failed: {exc}") from exc
    return claims


def _extract_token(event: Dict) -> Optional[str]:
    """Extract enceladus_id_token from Cookie header or API Gateway v2 cookies."""
    headers = event.get("headers") or {}
    cookie_parts: List[str] = []

    cookie_header = headers.get("cookie") or headers.get("Cookie") or ""
    if cookie_header:
        cookie_parts.extend(part.strip() for part in cookie_header.split(";") if part.strip())

    event_cookies = event.get("cookies") or []
    if isinstance(event_cookies, list):
        cookie_parts.extend(part.strip() for part in event_cookies if isinstance(part, str) and part.strip())
    elif isinstance(event_cookies, str) and event_cookies.strip():
        cookie_parts.append(event_cookies.strip())

    for part in cookie_parts:
        if not part.startswith("enceladus_id_token="):
            continue
        return unquote(part[len("enceladus_id_token="):])
    return None


def _cookie_names(event: Dict[str, Any]) -> List[str]:
    """Collect cookie names only (never values) for auth diagnostics."""
    headers = event.get("headers") or {}
    names: List[str] = []

    cookie_header = headers.get("cookie") or headers.get("Cookie") or ""
    if cookie_header:
        for part in cookie_header.split(";"):
            token = part.strip()
            if "=" in token:
                names.append(token.split("=", 1)[0].strip())

    event_cookies = event.get("cookies") or []
    if isinstance(event_cookies, list):
        for part in event_cookies:
            if isinstance(part, str) and "=" in part:
                names.append(part.split("=", 1)[0].strip())
    elif isinstance(event_cookies, str) and "=" in event_cookies:
        names.append(event_cookies.split("=", 1)[0].strip())

    return sorted(set(name for name in names if name))


def _event_path(event: Dict[str, Any]) -> str:
    return event.get("rawPath") or event.get("path", "")


def _event_method(event: Dict[str, Any]) -> str:
    return (
        (event.get("requestContext") or {}).get("http", {}).get("method")
        or event.get("httpMethod", "")
    )


# ---------------------------------------------------------------------------
# AWS Clients (module-level for container reuse)
# ---------------------------------------------------------------------------

_ddb = None
_s3 = None


def _get_ddb():
    global _ddb
    if _ddb is None:
        _ddb = boto3.client(
            "dynamodb", region_name=DYNAMODB_REGION,
            config=Config(
                retries={"max_attempts": 3, "mode": "standard"},
                # DVP-TSK-A01: list requests fan out one GSI Query per project in threads.
                max_pool_connections=16,
            ),
        )
    return _ddb


_CONTENT_STORE = None


def _content_store():
    """DVP-TSK-B09 (isolation W4): reference-template writes go through content_store.

    CONTENT_STORE_MODE=dual writes the content bucket and S3_BUCKET; legacy (default) is unchanged.
    """
    global _CONTENT_STORE
    if _CONTENT_STORE is None:
        try:
            from content_store import ContentStore  # shipped to the function root by .build_extras
        except ImportError:  # local tests: the canonical shared-layer copy
            from enceladus_shared.content_store import ContentStore
        _CONTENT_STORE = ContentStore.from_env(_get_s3())
    return _CONTENT_STORE


def _get_s3():
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3", region_name=DYNAMODB_REGION)
    return _s3


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now_z() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _deserialize_item(raw: Dict) -> Dict[str, Any]:
    return {k: _deserializer.deserialize(v) for k, v in raw.items()}


def _cors_headers() -> Dict[str, str]:
    return {
        "Access-Control-Allow-Origin": CORS_ORIGIN,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Cookie, X-Coordination-Internal-Key",
        "Access-Control-Allow-Credentials": "true",
    }


def _response(status_code: int, body: Any) -> Dict:
    return {
        "statusCode": status_code,
        "headers": {**_cors_headers(), "Content-Type": "application/json"},
        "body": json.dumps(body),
    }


def _error(status_code: int, message: str, **extra) -> Dict:
    body: Dict[str, Any] = {"success": False, "error": message}
    body.update(extra)
    return _response(status_code, body)


# ---------------------------------------------------------------------------
# days_since_active computation
# ---------------------------------------------------------------------------


def _days_since(max_ts: Optional[str]) -> Optional[int]:
    if not max_ts:
        return None
    try:
        last_dt = _dt.datetime.fromisoformat(max_ts.replace("Z", "+00:00"))
        now_dt = _dt.datetime.now(_dt.timezone.utc)
        return (now_dt - last_dt).days
    except (ValueError, TypeError):
        return None


def _query_latest_activity(project_id: str) -> Tuple[Optional[str], bool]:
    """Page through the project's tracker records (project-type-index) for the newest updated_at.

    Returns (max_ts, complete). complete is False when a page failed, in which case max_ts is
    whatever was read before the failure (None when the first page failed)."""
    ddb = _get_ddb()
    kwargs: Dict[str, Any] = {
        "TableName": TRACKER_TABLE,
        "IndexName": TRACKER_GSI,
        "KeyConditionExpression": "project_id = :pid",
        "ExpressionAttributeValues": {":pid": {"S": project_id}},
        "ProjectionExpression": "updated_at",
        "ScanIndexForward": False,
    }
    max_ts: Optional[str] = None
    while True:
        try:
            resp = ddb.query(**kwargs)
        except (BotoCoreError, ClientError):
            return max_ts, False
        for item in resp.get("Items", []):
            ts = item.get("updated_at", {}).get("S")
            if ts and (max_ts is None or ts > max_ts):
                max_ts = ts
        last_key = resp.get("LastEvaluatedKey")
        if not last_key:
            return max_ts, True
        kwargs["ExclusiveStartKey"] = last_key


def _compute_days_since_active(project_id: str) -> Optional[int]:
    """Whole days since the newest updated_at across the project's tracker records.

    DVP-TSK-A01: the newest-timestamp lookup is cached per container for _ACTIVITY_TTL seconds;
    a failed lookup is never cached and falls back to a stale entry when one exists."""
    if not project_id:
        return None  # DynamoDB rejects an empty-string key; the old per-project Query returned None.
    now = time.monotonic()
    cached = _activity_cache.get(project_id)
    if cached is not None and cached[0] > now:
        return _days_since(cached[1])
    max_ts, complete = _query_latest_activity(project_id)
    if complete:
        _activity_cache[project_id] = (now + _ACTIVITY_TTL, max_ts)
    elif cached is not None:
        max_ts = max((t for t in (max_ts, cached[1]) if t), default=None)
    return _days_since(max_ts)


def _days_since_active_many(project_ids: List[str]) -> Dict[str, Optional[int]]:
    """days_since_active for many projects; cache misses are looked up concurrently."""
    unique = list(dict.fromkeys(project_ids))
    now = time.monotonic()
    out: Dict[str, Optional[int]] = {}
    missing: List[str] = []
    for pid in unique:
        cached = _activity_cache.get(pid)
        if cached is not None and cached[0] > now:
            out[pid] = _days_since(cached[1])
        else:
            missing.append(pid)
    if len(missing) > 1:
        with ThreadPoolExecutor(max_workers=min(_ACTIVITY_MAX_WORKERS, len(missing))) as pool:
            out.update(zip(missing, pool.map(_compute_days_since_active, missing)))
    else:
        for pid in missing:
            out[pid] = _compute_days_since_active(pid)
    return out


_UNSET: Any = object()


def _stored_days_since_active(item: Dict[str, Any]) -> Any:
    """days_since_active from the project row's stored last_activity_at (DVP-TSK-A83), or _UNSET
    when the row does not carry a usable value, in which case the caller falls back to the
    tracker-Query path. Does not mutate item."""
    stored = item.get(_ACTIVITY_ATTR)
    if not isinstance(stored, str):
        return _UNSET
    days = _days_since(stored)
    return _UNSET if days is None else days


def _enrich_project(item: Dict[str, Any], days: Any = _UNSET) -> Dict[str, Any]:
    """Add days_since_active to a project dict and normalize deploy_policy.

    ENC-TSK-H84 / ENC-FTR-111: read-time defaulting seeds the effective deploy_policy for every
    existing/legacy project that predates the field (including enceladus) to ci_triggered, and
    coerces any unrecognized stored value back to the default. This keeps GET/LIST consumers and
    the lifecycle_service deploy-init gate consistent even before the physical backfill
    (tools/seed_deploy_policy.py) materializes the attribute on the DynamoDB record.

    days: a precomputed days_since_active (the list path computes all projects concurrently).

    DVP-TSK-A83: a stored last_activity_at wins over the tracker Query. It is an internal
    attribute, so it is removed from the item to keep the response shape unchanged."""
    pid = item.get("project_id", "")
    if days is _UNSET:
        days = _stored_days_since_active(item)
    item.pop(_ACTIVITY_ATTR, None)
    item["days_since_active"] = _compute_days_since_active(pid) if days is _UNSET else days
    policy = str(item.get("deploy_policy") or "").strip().lower()
    item["deploy_policy"] = policy if policy in _VALID_DEPLOY_POLICIES else _DEFAULT_DEPLOY_POLICY
    return item


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _validate_create_input(body: Dict) -> Tuple[Optional[Dict], Optional[str]]:
    errors: List[str] = []
    name = (body.get("name") or "").strip()
    if not name or not _NAME_PATTERN.match(name):
        errors.append("name: required, 1-50 chars, must match ^[a-z][a-z0-9_-]*$")
    prefix = (body.get("prefix") or "").strip().upper()
    if not prefix or not _PREFIX_PATTERN.match(prefix):
        errors.append("prefix: required, exactly 3 uppercase letters")
    summary = (body.get("summary") or "").strip()
    if not summary or len(summary) > 500:
        errors.append("summary: required, 1-500 chars")
    status = (body.get("status") or "planning").strip()
    if status not in _VALID_CREATE_STATUSES:
        errors.append(f"status: must be one of {sorted(_VALID_CREATE_STATUSES)}")
    parent = body.get("parent")
    if parent is not None:
        parent = str(parent).strip()
        if not parent:
            parent = None
    repo = body.get("repo")
    if repo is not None:
        repo = str(repo).strip()
        if not repo:
            repo = None
        elif len(repo) > 2048 or not _REPO_URL_PATTERN.match(repo):
            errors.append("repo: when provided, must be a valid http(s) URL up to 2048 characters")
    # ENC-TSK-H84: optional deploy_policy enum, defaulting to ci_triggered.
    deploy_policy = (body.get("deploy_policy") or _DEFAULT_DEPLOY_POLICY)
    deploy_policy = str(deploy_policy).strip().lower()
    if deploy_policy not in _VALID_DEPLOY_POLICIES:
        errors.append(f"deploy_policy: must be one of {sorted(_VALID_DEPLOY_POLICIES)}")
    if errors:
        return None, "; ".join(errors)
    return {
        "name": name, "prefix": prefix, "summary": summary,
        "status": status, "parent": parent, "repo": repo,
        "deploy_policy": deploy_policy,
    }, None


# ---------------------------------------------------------------------------
# Reference doc template
# ---------------------------------------------------------------------------


def _fetch_reference_template(project_name: str) -> str:
    """Fetch the latest reference doc template from agentharmony GitHub and
    substitute $PROJECT placeholders."""
    try:
        with urllib.request.urlopen(TEMPLATE_URL, timeout=10) as resp:
            template = resp.read().decode("utf-8")
    except Exception as exc:
        logger.warning("Failed to fetch template from GitHub: %s — using minimal fallback", exc)
        template = (
            "# $PROJECT Reference Document\n\n"
            "## 1. Executive Summary\n\nTBD\n\n"
            "## 2. Project Overview\n\nTBD\n\n"
            "## 3. Technical Architecture\n\nTBD\n\n"
            "## 4. Document Update Log\n\n"
            f"| Date | Author | Summary |\n|------|--------|---------|\n"
            f"| {_now_z()} | project-service | Initial document created |\n"
        )
    return template.replace("$PROJECT", project_name)


# ---------------------------------------------------------------------------
# CREATE project (POST /api/v1/projects)
# ---------------------------------------------------------------------------


def _handle_create(body: Dict, claims: Dict) -> Dict:
    data, validation_error = _validate_create_input(body)
    if validation_error:
        return _error(400, validation_error)

    ddb = _get_ddb()
    name = data["name"]
    prefix = data["prefix"]
    summary = data["summary"]
    status = data["status"]
    parent = data["parent"]
    repo = data["repo"]
    deploy_policy = data["deploy_policy"]
    now = _now_z()
    created_by = claims.get("sub", "unknown")

    # Step 2: Check name uniqueness
    try:
        resp = ddb.get_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": {"S": name}},
            ProjectionExpression="project_id, prefix, #s",
            ExpressionAttributeNames={"#s": "status"},
        )
    except (BotoCoreError, ClientError) as exc:
        logger.error("name uniqueness check failed: %s", exc)
        return _error(500, "Database read failed.")
    if resp.get("Item"):
        existing = _deserialize_item(resp["Item"])
        return _error(409, f"Project '{name}' already exists", existing_project=existing)

    # Step 3: Check prefix uniqueness
    try:
        resp = ddb.query(
            TableName=PROJECTS_TABLE,
            IndexName=PREFIX_GSI,
            KeyConditionExpression="prefix = :p",
            ExpressionAttributeValues={":p": {"S": prefix}},
            ProjectionExpression="project_id, prefix",
            Limit=1,
        )
    except (BotoCoreError, ClientError) as exc:
        logger.error("prefix uniqueness check failed: %s", exc)
        return _error(500, "Database read failed.")
    if resp.get("Items"):
        existing = _deserialize_item(resp["Items"][0])
        return _error(409, f"Prefix '{prefix}' is already assigned to project '{existing['project_id']}'")

    # Step 4: Verify parent exists (if provided)
    path = f"projects/{name}"
    if parent:
        try:
            resp = ddb.get_item(
                TableName=PROJECTS_TABLE,
                Key={"project_id": {"S": parent}},
                ProjectionExpression="project_id, #p",
                ExpressionAttributeNames={"#p": "path"},
            )
        except (BotoCoreError, ClientError) as exc:
            logger.error("parent check failed: %s", exc)
            return _error(500, "Database read failed.")
        if not resp.get("Item"):
            return _error(400, f"Parent project '{parent}' not found")
        parent_item = _deserialize_item(resp["Item"])
        parent_path = parent_item.get("path", f"projects/{parent}")
        path = f"{parent_path}/{name}"

    # Step 6: PutItem to projects table
    item: Dict[str, Dict[str, str]] = {
        "project_id": {"S": name},
        "prefix": {"S": prefix},
        # Path remains computed internally for hierarchy support and backward compatibility.
        "path": {"S": path},
        "summary": {"S": summary},
        "status": {"S": status},
        # ENC-TSK-H84 / ENC-FTR-111: persist deploy_policy at create so new projects carry it
        # explicitly; existing projects rely on the read-time default in _enrich_project.
        "deploy_policy": {"S": deploy_policy},
        "created_at": {"S": now},
        "updated_at": {"S": now},
        "created_by": {"S": created_by},
    }
    if parent:
        item["parent"] = {"S": parent}
    if repo:
        item["repo"] = {"S": repo}

    try:
        ddb.put_item(
            TableName=PROJECTS_TABLE,
            Item=item,
            ConditionExpression="attribute_not_exists(project_id)",
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        return _error(409, f"Project '{name}' already exists (race condition)")
    except (BotoCoreError, ClientError) as exc:
        logger.error("projects table write failed: %s", exc)
        return _error(500, "Failed to create project entry.")

    init_status = {"projects_table": "created"}

    # Step 7: PutItem reference metadata row to tracker table
    ref_sk = f"reference#{name}"
    s3_key = f"{S3_REFERENCE_PREFIX}/{name}.md"
    adopted_reference = False  # ENC-TSK-T64-0I: a same-name reference row left by an earlier copy is adopted
    try:
        ddb.put_item(
            TableName=TRACKER_TABLE,
            Item={
                "project_id": {"S": name},
                "record_id": {"S": ref_sk},
                "record_type": {"S": "reference"},
                "item_id": {"S": name},
                "title": {"S": f"{name} reference document"},
                "status": {"S": "active"},
                "s3_key": {"S": s3_key},
                "s3_bucket": {"S": S3_BUCKET},
                "sync_version": {"N": "1"},
                "created_at": {"S": now},
                "updated_at": {"S": now},
                "write_kind": {"S": "governed"},  # ENC-TSK-S47-0B
            },
            ConditionExpression="attribute_not_exists(project_id)",
        )
        init_status["tracker_reference_row"] = "created"
    except (BotoCoreError, ClientError) as exc:
        if _is_conditional_check_failure(exc) and _is_existing_reference_row(ddb, name, ref_sk):
            adopted_reference = True
            init_status["tracker_reference_row"] = "adopted"
            logger.info("adopted existing reference row for %s (not overwritten)", name)
        else:
            logger.error("tracker reference row failed: %s — rolling back projects entry", exc)
            _rollback_projects_entry(name)
            return _error(500, "Initialization failed at step 'tracker_reference_row'. Rolled back projects_table entry.",
                           failed_step="tracker_reference_row")

    # Step 8: Upload reference doc template to S3
    try:
        template_content = _fetch_reference_template(name)
        _content_store().put_object(
            s3_key,
            template_content.encode("utf-8"),
            ContentType="text/markdown; charset=utf-8",
            CacheControl="max-age=0, s-maxage=300, must-revalidate",
        )
        init_status["s3_reference_doc"] = "created"
    except Exception as exc:
        if adopted_reference:
            # The row was not ours to create, so it is not ours to delete.
            logger.error("S3 reference doc failed: %s — rolling back projects entry, adopted row kept", exc)
            _rollback_projects_entry(name)
            return _error(500, "Initialization failed at step 's3_reference_doc'. Rolled back projects_table entry; the adopted tracker reference row was left in place.",
                           failed_step="s3_reference_doc")
        logger.error("S3 reference doc failed: %s — rolling back both entries", exc)
        _rollback_tracker_reference(name, ref_sk)
        _rollback_projects_entry(name)
        return _error(500, "Initialization failed at step 's3_reference_doc'. Rolled back all entries.",
                       failed_step="s3_reference_doc")

    logger.info("project created: %s (prefix=%s, status=%s)", name, prefix, status)

    project_data = {
        "project_id": name,
        "prefix": prefix,
        # Deprecated client-facing field; retained to avoid breaking existing consumers.
        "path": path,
        "repo": repo,
        "summary": summary,
        "status": status,
        "parent": parent,
        "deploy_policy": deploy_policy,
        "created_at": now,
        "updated_at": now,
        "created_by": created_by,
    }
    return _response(201, {
        "success": True,
        "project": project_data,
        "initialization": init_status,
    })


def _is_conditional_check_failure(exc: Exception) -> bool:
    return (
        isinstance(exc, ClientError)
        and exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"
    )


def _is_existing_reference_row(ddb, name: str, ref_sk: str) -> bool:
    """ENC-TSK-T64-0I: True only for a record_type=reference row of this same project (item_id == name or unset)."""
    try:
        resp = ddb.get_item(
            TableName=TRACKER_TABLE,
            Key={"project_id": {"S": name}, "record_id": {"S": ref_sk}},
            ConsistentRead=True,
            ProjectionExpression="record_type, item_id",
        )
    except (BotoCoreError, ClientError) as exc:
        logger.error("existing reference row read failed: %s", exc)
        return False
    item = resp.get("Item") or {}
    if item.get("record_type", {}).get("S") != "reference":
        return False
    return item.get("item_id", {}).get("S", name) == name


def _rollback_projects_entry(name: str) -> None:
    try:
        _get_ddb().delete_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": {"S": name}},
        )
        logger.info("rollback: deleted projects entry for %s", name)
    except Exception as exc:
        logger.error("rollback failed for projects entry %s: %s", name, exc)


def _rollback_tracker_reference(name: str, ref_sk: str) -> None:
    try:
        _get_ddb().delete_item(
            TableName=TRACKER_TABLE,
            Key={"project_id": {"S": name}, "record_id": {"S": ref_sk}},
        )
        logger.info("rollback: deleted tracker reference for %s", name)
    except Exception as exc:
        logger.error("rollback failed for tracker reference %s: %s", name, exc)


# ---------------------------------------------------------------------------
# LIST projects (GET /api/v1/projects)
# ---------------------------------------------------------------------------


def _handle_list(query_params: Dict) -> Dict:
    ddb = _get_ddb()

    try:
        resp = ddb.scan(TableName=PROJECTS_TABLE)
        items = resp.get("Items", [])
        while resp.get("LastEvaluatedKey"):
            resp = ddb.scan(
                TableName=PROJECTS_TABLE,
                ExclusiveStartKey=resp["LastEvaluatedKey"],
            )
            items.extend(resp.get("Items", []))
    except (BotoCoreError, ClientError) as exc:
        logger.error("scan failed: %s", exc)
        return _error(500, "Database read failed.")

    projects = [_deserialize_item(raw) for raw in items]

    # Filter
    status_filter = query_params.get("status")
    active_filter = query_params.get("active")
    if status_filter:
        projects = [p for p in projects if p.get("status") == status_filter]
    elif active_filter and active_filter.lower() == "true":
        projects = [p for p in projects if p.get("status") not in ("closed", "archived")]

    # Enrich with days_since_active. A stored last_activity_at needs no tracker query (A83);
    # only rows without it fall back to the cached lookup, whose misses run concurrently.
    days_by_project: Dict[str, Optional[int]] = {}
    fallback_ids: List[str] = []
    for p in projects:
        pid = p.get("project_id", "")
        stored = _stored_days_since_active(p)
        if stored is _UNSET:
            fallback_ids.append(pid)
        else:
            days_by_project[pid] = stored
    if fallback_ids:
        days_by_project.update(_days_since_active_many(fallback_ids))
    for p in projects:
        _enrich_project(p, days=days_by_project.get(p.get("project_id", "")))

    projects.sort(key=lambda p: p.get("project_id", ""))

    return _response(200, {
        "success": True,
        "projects": projects,
        "count": len(projects),
    })


# ---------------------------------------------------------------------------
# GET single project (GET /api/v1/projects/{name})
# ---------------------------------------------------------------------------


def _handle_get(project_name: str) -> Dict:
    ddb = _get_ddb()

    try:
        resp = ddb.get_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": {"S": project_name}},
        )
    except (BotoCoreError, ClientError) as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")

    raw_item = resp.get("Item")
    if not raw_item:
        return _error(404, f"Project '{project_name}' not found")

    project = _enrich_project(_deserialize_item(raw_item))
    return _response(200, {"success": True, "project": project})


# ---------------------------------------------------------------------------
# Path parsing
# ---------------------------------------------------------------------------

_PROJECTS_PATH = re.compile(
    r"^(?:/api/v1)?/projects(?:/(?P<projectName>[a-z0-9_-]+))?$"
)


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------


def _write_origins() -> set:
    """Origins that may write on a cookie session (ENC-TSK-U19)."""
    return cookie_write_guard.allowed_origins(
        CORS_ORIGIN, os.environ.get("CORS_ORIGIN"), os.environ.get("APP_BASE_URL"),
        os.environ.get("HUB_SHELL_ORIGINS"))


def _cookie_write_refusal(event: Dict) -> Optional[Dict]:
    """ENC-TSK-U19 / ENC-ISS-963: refuse a cross-site forged write on the session cookie, or None."""
    method = _event_method(event)
    refused = cookie_write_guard.check(method, event.get("headers"), _write_origins(), True)
    if refused is None:
        return None
    status, reason, message = refused
    logger.warning("cookie write refused method=%s reason=%s", method, reason)
    return _error(status, message, reason=reason)


def lambda_handler(event: Dict, context: Any) -> Dict:
    method = _event_method(event)
    path = _event_path(event)

    # CORS preflight
    if method == "OPTIONS":
        return {"statusCode": 204, "headers": _cors_headers(), "body": ""}

    # Auth
    required_scopes = ["projects:write"] if method == "POST" else ["projects:read"]
    headers = event.get("headers") or {}
    internal_key = (
        headers.get("x-coordination-internal-key")
        or headers.get("X-Coordination-Internal-Key")
        or ""
    )
    if internal_key and COORDINATION_INTERNAL_API_KEYS and internal_key in COORDINATION_INTERNAL_API_KEYS:
        if not _internal_key_has_scopes(internal_key, required_scopes):
            return _error(403, "Forbidden: internal key scope is insufficient for this operation.")
        claims = {"auth_mode": "internal-key", "sub": "internal-key"}
    else:
        token = _extract_token(event)
        if not token:
            logger.warning(
                "auth failed: no enceladus_id_token found. method=%s path=%s cookie_names=%s has_event_cookies=%s",
                method,
                path,
                _cookie_names(event),
                bool(event.get("cookies")),
            )
            return _error(401, "Authentication required. Please sign in.")
        try:
            claims = _verify_token(token)
        except ValueError as exc:
            logger.warning(
                "auth failed: token validation failed. method=%s path=%s error=%s",
                method,
                path,
                str(exc),
            )
            return _error(401, str(exc))
        # ENC-TSK-U19: this branch is the session cookie.
        refused = _cookie_write_refusal(event)
        if refused:
            return refused

    # Parse path
    path_params = event.get("pathParameters") or {}
    project_name = path_params.get("projectName")
    if project_name is None:
        m = _PROJECTS_PATH.match(path)
        if m:
            project_name = m.group("projectName")

    # Route
    if method == "POST" and project_name is None:
        try:
            body = json.loads(event.get("body") or "{}")
        except (ValueError, TypeError):
            return _error(400, "Invalid JSON body.")
        return _handle_create(body, claims)

    elif method == "GET" and project_name is None:
        qs = event.get("queryStringParameters") or {}
        return _handle_list(qs)

    elif method == "GET" and project_name:
        return _handle_get(project_name)

    else:
        return _error(405, "Method not allowed.")


# ---------------------------------------------------------------------------
# Init-phase warm-up (DVP-TSK-A01)
# ---------------------------------------------------------------------------


def _warm_container() -> None:
    """Pay client construction and the first JWKS fetch during Lambda INIT instead of inside the
    first request. Best-effort: any failure is logged and the request path retries lazily."""
    try:
        _get_ddb()
    except Exception:  # noqa: BLE001
        logger.warning("init warm-up: dynamodb client creation failed", exc_info=True)
    try:
        _get_jwks()
    except Exception:  # noqa: BLE001
        logger.warning("init warm-up: JWKS prefetch failed", exc_info=True)


if os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
    _warm_container()
