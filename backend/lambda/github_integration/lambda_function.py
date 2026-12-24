"""github_integration/lambda_function.py — GitHub Integration API for Enceladus

Lambda API that proxies GitHub issue operations through a registered GitHub App.
Authenticates to GitHub using RS256 JWT → installation access token flow.

Routes (via API Gateway proxy):
    POST   /api/v1/github/issues        — create a GitHub issue
    POST   /api/v1/github/webhook       — receive GitHub webhook events
    GET    /api/v1/github/projects       — list org projects (Projects v2)
    POST   /api/v1/github/projects/sync  — sync issue to project board
    OPTIONS /api/v1/github/*             — CORS preflight

Auth:
    /issues: Cognito JWT cookie or X-Coordination-Internal-Key header.
    /webhook: GitHub HMAC-SHA256 signature (X-Hub-Signature-256).

Environment variables:
    COGNITO_USER_POOL_ID        us-east-1_b2D0V3E1k
    COGNITO_CLIENT_ID           6q607dk3liirhtecgps7hifmlk
    GITHUB_APP_ID               GitHub App numeric ID
    GITHUB_INSTALLATION_ID      Installation ID for NX-2021-L org
    GITHUB_PRIVATE_KEY_SECRET   Secrets Manager secret name (default: devops/github-app/private-key)
    GITHUB_WEBHOOK_SECRET       Secrets Manager secret name for webhook HMAC key
    TRACKER_API_BASE            Tracker mutation API base URL
    DYNAMODB_REGION             default: us-west-2
    COORDINATION_INTERNAL_API_KEY  (service auth key)

ENC-FTR-021 Phase 2 (ENC-TSK-575) + Phase 3 (ENC-TSK-569) + Phase 4 (ENC-TSK-570).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

import boto3
from botocore.config import Config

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

COGNITO_USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "")
COGNITO_CLIENT_ID = os.environ.get("COGNITO_CLIENT_ID", "")
COORDINATION_INTERNAL_API_KEY = os.environ.get("COORDINATION_INTERNAL_API_KEY", "")
COORDINATION_INTERNAL_API_KEY_PREVIOUS = os.environ.get("COORDINATION_INTERNAL_API_KEY_PREVIOUS", "")
COORDINATION_INTERNAL_API_KEYS = _normalize_api_keys(
    os.environ.get("COORDINATION_INTERNAL_API_KEYS", ""),
    COORDINATION_INTERNAL_API_KEY,
    COORDINATION_INTERNAL_API_KEY_PREVIOUS,
)
GITHUB_APP_ID = os.environ.get("GITHUB_APP_ID", "")
GITHUB_INSTALLATION_ID = os.environ.get("GITHUB_INSTALLATION_ID", "")
GITHUB_PRIVATE_KEY_SECRET = os.environ.get(
    "GITHUB_PRIVATE_KEY_SECRET", "devops/github-app/private-key"
)
DYNAMODB_REGION = os.environ.get("DYNAMODB_REGION", "us-west-2")
CORS_ORIGIN = "https://enceladus.jreese.net"
GITHUB_API_BASE = "https://api.github.com"

# ENC-TSK-T64-0B (BRD DOC-DAA271DB76AF 5.2, D-17): the accepted repos are computed from the
# repo registry on project records, through its one resolver (code_repos.py). The ALLOWED_REPOS
# environment value is retired and nothing here reads it.
#
# code_repos.py reaches this function by the build vendoring it to the function root from its one
# source in the shared layer (.build_extras), as github_app_auth.py does; this function has no layer.
try:
    import code_repos as _code_repos
except ImportError:  # source tree, tests, or a build whose layer carries the module
    from enceladus_shared import code_repos as _code_repos

#: The one repo this function served before the registry. It is always accepted, so a registry
#: outage or a plane whose registry is not seeded yet never stops the deploy gate. The deploy gate
#: handlers (pull_request, workflow_run) run for this repo only, until W4 names a mark for others.
GATE_REPO = "NX-2021-L/enceladus"

# Webhook configuration (Phase 3)
GITHUB_WEBHOOK_SECRET_NAME = os.environ.get(
    "GITHUB_WEBHOOK_SECRET", "devops/github-app/webhook-secret"
)
TRACKER_API_BASE = os.environ.get(
    "TRACKER_API_BASE",
    "https://8nkzqkmxqc.execute-api.us-west-2.amazonaws.com/api/v1/tracker",
)

# GMF (Generational Metabolism Framework) feature flag — DOC-63420302EF65
ENABLE_GMF_GATE = os.environ.get("ENABLE_GMF_GATE", "false").lower() == "true"
DEPLOY_TABLE = os.environ.get("DEPLOY_TABLE", "devops-deployment-manager")
# The projects table that holds the registry (code_repos on each project record). The plane is
# read from the deploy table's suffix when PROJECTS_TABLE is not set.
PROJECTS_TABLE = os.environ.get("PROJECTS_TABLE") or (
    "projects-gamma" if DEPLOY_TABLE.endswith("-gamma") else "projects"
)
_REGISTRY_TTL_S = 60.0
_registry_cache: Dict[str, Any] = {"at": 0.0, "value": None, "failed_at": None}
GAMMA_INTEGRATION_BRANCH = os.environ.get("GAMMA_INTEGRATION_BRANCH", "v4/main")

# Record ID parsing: prefix → project, type suffix → record type
_PREFIX_TO_PROJECT = {"ENC": "enceladus", "DVP": "devops"}
_TYPE_SUFFIX_TO_RECORD_TYPE = {"TSK": "task", "ISS": "issue", "FTR": "feature", "LSN": "lesson"}

# Regex to extract Enceladus record ID from GitHub issue body footer.
# Handles both Lambda-created (**Enceladus Record**: `X`) and
# frontend-created (Enceladus Record: `X`) formats.
_RE_RECORD_ID = re.compile(
    r"(?:\*\*)?Enceladus Record(?:\*\*)?:\s*`([A-Z]+-(?:TSK|ISS|FTR|LSN)-[A-Z0-9]{3}(?:-[0-9][A-Z])?)`"
)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ---------------------------------------------------------------------------
# AWS client singletons
# ---------------------------------------------------------------------------

_secretsmanager = None


def _get_secretsmanager():
    global _secretsmanager
    if _secretsmanager is None:
        _secretsmanager = boto3.client(
            "secretsmanager",
            region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _secretsmanager


# ---------------------------------------------------------------------------
# Webhook secret cache
# ---------------------------------------------------------------------------

_webhook_secret_cache: Optional[str] = None
_webhook_secret_fetched_at: float = 0.0
_WEBHOOK_SECRET_TTL: float = 3600.0


def _get_webhook_secret() -> str:
    """Fetch GitHub webhook HMAC secret from Secrets Manager (cached)."""
    global _webhook_secret_cache, _webhook_secret_fetched_at
    now = time.time()
    if _webhook_secret_cache and (now - _webhook_secret_fetched_at) < _WEBHOOK_SECRET_TTL:
        return _webhook_secret_cache

    sm = _get_secretsmanager()
    resp = sm.get_secret_value(SecretId=GITHUB_WEBHOOK_SECRET_NAME)
    _webhook_secret_cache = resp["SecretString"]
    _webhook_secret_fetched_at = now
    return _webhook_secret_cache


# ---------------------------------------------------------------------------
# GitHub App installation token: the one shared mint, always scoped
# ---------------------------------------------------------------------------
#
# ENC-TSK-T63-0C (BRD DOC-DAA271DB76AF 5.1, finding 3, D-09): this function no
# longer carries its own App JWT and installation-token mint. It calls the shared
# mint, which sends a scope (repository names and a permission map) so the token
# carries only what the call needs. Packaging: the function has no layer on either
# plane, so the build vendors the three files of enceladus_shared the mint needs
# (.build_extras in this directory); the import below is therefore the same as a
# layer function's.

from enceladus_shared.github_app_auth import LIST_INSTALLATION_SCOPE, GitHubAppConfig, get_installation_token
import code_snapshot  # ENC-TSK-T64-0C: the snapshot fill (its own module)
import desk_reads  # ENC-TSK-T65-0A: the four pull request desk reads (its own module)
import installation_repos  # ENC-TSK-T98: the installation repo list (its own module)

_GITHUB_APP_CONFIG = GitHubAppConfig(
    app_id=GITHUB_APP_ID,
    installation_id=GITHUB_INSTALLATION_ID,
    private_key_secret=GITHUB_PRIVATE_KEY_SECRET,
    region=DYNAMODB_REGION,
    api_base=GITHUB_API_BASE,
)


def _get_installation_token(repositories: List[str], permissions: Dict[str, str]) -> str:
    """Installation token narrowed to ``repositories`` (bare names) and ``permissions``."""
    return get_installation_token(
        _GITHUB_APP_CONFIG,
        scope={"repositories": list(repositories), "permissions": dict(permissions)},
    )


def _default_repo_names() -> List[str]:
    """Bare repository names for calls that name no repository (the org project reads and the
    issue node lookup): the gate repo, as before the registry."""
    return [GATE_REPO.split("/", 1)[-1]]


def _load_registry() -> Optional[Dict[str, Dict[str, Any]]]:
    """The repo registry, cached for a minute. A failed read is remembered for the same minute, so a
    role without the table grant makes one denied call and one warning per window, not one per
    delivery. During the window and after a failure the last good copy is used; with none, None is
    returned and only GATE_REPO is accepted. Logs the table and the error class, never a value."""
    now = time.monotonic()
    cache = _registry_cache
    if cache["value"] is not None and (now - cache["at"]) < _REGISTRY_TTL_S:
        return cache["value"]
    failed_at = cache.get("failed_at")
    if failed_at is not None and (now - failed_at) < _REGISTRY_TTL_S:
        return cache["value"]
    try:
        registry = _code_repos.load_registry(
            boto3.client("dynamodb", region_name=DYNAMODB_REGION), PROJECTS_TABLE
        )
    except Exception as exc:  # noqa: BLE001 - any read failure degrades to the last copy or the floor
        cache["failed_at"] = now
        logger.warning(
            "repo_registry_unavailable table=%s error=%s using_last_copy=%s retry_after_s=%d",
            PROJECTS_TABLE, type(exc).__name__, cache["value"] is not None, int(_REGISTRY_TTL_S),
        )
        return cache["value"]
    cache["value"] = registry
    cache["at"] = now
    cache["failed_at"] = None
    return registry


def _repo_accepted(repo_full: str, purpose: str) -> bool:
    """Is ``owner/name`` accepted for ``purpose``: "event" (a webhook delivery), "read" or "write"?

    Computed from the registry: events need a readable repo (an excluded repo's payloads are
    content), reads need a readable or writable repo, writes need the write flag. An unclassified
    repo is refused. GATE_REPO is always accepted (see its comment)."""
    if _code_repos.normalize_repo(repo_full) is None:
        return False
    if repo_full.lower() == GATE_REPO.lower():
        return True
    registry = _load_registry()
    if not registry:
        return False
    if purpose == "event":
        return _code_repos.may_read(registry, repo_full)
    if purpose == "write":
        return _code_repos.may_write(registry, repo_full)
    return _code_repos.may_read(registry, repo_full) or _code_repos.may_write(registry, repo_full)


# ---------------------------------------------------------------------------
# GitHub API helpers
# ---------------------------------------------------------------------------


def _github_create_issue(
    owner: str,
    repo: str,
    title: str,
    body: str,
    labels: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Create a GitHub issue via REST API using installation token."""
    token = _get_installation_token([repo], {"issues": "write"})
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/issues"

    payload: Dict[str, Any] = {"title": title, "body": body}
    if labels:
        payload["labels"] = labels

    req = urllib.request.Request(
        url,
        method="POST",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode("utf-8", errors="replace")
        logger.error("GitHub issue creation failed: %s %s", exc.code, body_text)
        raise ValueError(
            f"GitHub issue creation failed ({exc.code}): {body_text}"
        ) from exc


# ---------------------------------------------------------------------------
# GitHub GraphQL API (Phase 4 — Projects v2)
# ---------------------------------------------------------------------------

GITHUB_GRAPHQL_URL = "https://api.github.com/graphql"


#: Projects v2 live on the organization. Reading and writing a board needs the
#: organization projects permission; resolving an issue's node id needs issues read.
_GQL_READ_PERMISSIONS = {"organization_projects": "read"}
_GQL_WRITE_PERMISSIONS = {"organization_projects": "write", "issues": "read"}


def _graphql_request(
    query: str,
    variables: Optional[Dict] = None,
    *,
    permissions: Optional[Dict[str, str]] = None,
    repositories: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Execute a GitHub GraphQL query/mutation using a scoped installation token.

    ``permissions`` defaults to the read set; the issue lookup and the project
    mutations pass the write set. ``repositories`` defaults to the allowed repos."""
    token = _get_installation_token(
        repositories or _default_repo_names(), permissions or _GQL_READ_PERMISSIONS
    )
    payload: Dict[str, Any] = {"query": query}
    if variables:
        payload["variables"] = variables

    req = urllib.request.Request(
        GITHUB_GRAPHQL_URL,
        method="POST",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode("utf-8", errors="replace")
        logger.error("GraphQL request failed: %s %s", exc.code, body_text)
        raise ValueError(f"GraphQL request failed ({exc.code}): {body_text}") from exc

    if data.get("errors"):
        err_msgs = "; ".join(e.get("message", "") for e in data["errors"])
        raise ValueError(f"GraphQL errors: {err_msgs}")
    return data.get("data", {})


# ---------------------------------------------------------------------------
# Project field cache (5-min TTL)
# ---------------------------------------------------------------------------

_project_fields_cache: Dict[str, Dict] = {}  # project_node_id -> field data
_project_fields_fetched_at: Dict[str, float] = {}
_PROJECT_FIELDS_TTL: float = 300.0  # 5 minutes

_GQL_PROJECT_FIELDS = """
query($projectId: ID!) {
  node(id: $projectId) {
    ... on ProjectV2 {
      fields(first: 30) {
        nodes {
          ... on ProjectV2SingleSelectField {
            id
            name
            options { id name }
          }
          ... on ProjectV2Field {
            id
            name
          }
        }
      }
    }
  }
}
"""


def _get_project_fields(project_node_id: str) -> Dict[str, Any]:
    """Get project field definitions (cached). Returns {field_name: {id, options}}."""
    now = time.time()
    cached_at = _project_fields_fetched_at.get(project_node_id, 0.0)
    if project_node_id in _project_fields_cache and (now - cached_at) < _PROJECT_FIELDS_TTL:
        return _project_fields_cache[project_node_id]

    data = _graphql_request(_GQL_PROJECT_FIELDS, {"projectId": project_node_id})
    node = data.get("node") or {}
    fields_nodes = (node.get("fields") or {}).get("nodes") or []

    result: Dict[str, Any] = {}
    for f in fields_nodes:
        name = f.get("name", "")
        if not name:
            continue
        entry: Dict[str, Any] = {"id": f["id"], "name": name}
        if "options" in f:
            entry["options"] = {
                opt["name"].lower(): opt["id"] for opt in f["options"]
            }
        result[name.lower()] = entry

    _project_fields_cache[project_node_id] = result
    _project_fields_fetched_at[project_node_id] = now
    return result


# ---------------------------------------------------------------------------
# Cognito JWT auth (same pattern as tracker_mutation / document_api)
# ---------------------------------------------------------------------------

_jwks_cache: Dict[str, Any] = {}
_jwks_fetched_at: float = 0.0
_JWKS_TTL: float = 3600.0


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
    pub_key = _get_jwks().get(kid)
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
    cookie_header = headers.get("cookie") or headers.get("Cookie") or ""
    cookie_parts: List[str] = []
    if cookie_header:
        cookie_parts.extend(
            part.strip() for part in cookie_header.split(";") if part.strip()
        )
    event_cookies = event.get("cookies") or []
    if isinstance(event_cookies, list):
        cookie_parts.extend(
            part.strip() for part in event_cookies
            if isinstance(part, str) and part.strip()
        )
    elif isinstance(event_cookies, str) and event_cookies.strip():
        cookie_parts.append(event_cookies.strip())
    for part in cookie_parts:
        if part.startswith("enceladus_id_token="):
            return unquote(part[len("enceladus_id_token="):])
    return None


def _authenticate(event: Dict) -> Tuple[Optional[Dict], Optional[Dict]]:
    """Authenticate request. Returns (claims, None) or (None, error_response)."""
    headers = event.get("headers") or {}
    if COORDINATION_INTERNAL_API_KEYS:
        internal_key = (
            headers.get("x-coordination-internal-key")
            or headers.get("X-Coordination-Internal-Key")
            or ""
        )
        if internal_key and internal_key in COORDINATION_INTERNAL_API_KEYS:
            return {"auth_mode": "internal-key", "sub": "internal-key"}, None

    token = _extract_token(event)
    if not token:
        return None, _error(401, "Authentication required. Please sign in.")
    try:
        claims = _verify_token(token)
        return claims, None
    except ValueError as exc:
        return None, _error(401, str(exc))


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------


def _cors_headers() -> Dict[str, str]:
    return {
        "Access-Control-Allow-Origin": CORS_ORIGIN,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Cookie, X-Coordination-Internal-Key",
        "Access-Control-Allow-Credentials": "true",
    }


def _response(status_code: int, body: Any) -> Dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {**_cors_headers(), "Content-Type": "application/json"},
        "body": json.dumps(body, default=str),
    }


_ERROR_CODE_MAP = {
    400: "INVALID_INPUT",
    401: "PERMISSION_DENIED",
    403: "PERMISSION_DENIED",
    404: "NOT_FOUND",
    409: "CONFLICT",
}


def _error(
    status_code: int,
    message: str,
    *,
    code: Optional[str] = None,
    retryable: Optional[bool] = None,
    details: Optional[Dict[str, Any]] = None,
    **extra: Any,
) -> Dict[str, Any]:
    """Return an error response with canonical error_envelope structure.

    Backward compatible: success/error at root level preserved.
    Details keys bubbled to root for legacy consumers.
    """
    resolved_code = code or _ERROR_CODE_MAP.get(status_code, "INTERNAL_ERROR")
    resolved_retryable = retryable if retryable is not None else (status_code >= 500)
    resolved_details = dict(details or {})
    if extra:
        resolved_details.update(extra)
    payload: Dict[str, Any] = {
        "success": False,
        "error": message,
        "error_envelope": {
            "code": resolved_code,
            "message": message,
            "retryable": resolved_retryable,
            "details": resolved_details,
        },
    }
    # Bubble details to root for backward compat
    payload.update(resolved_details)
    return _response(status_code, payload)


# ---------------------------------------------------------------------------
# Request parsing
# ---------------------------------------------------------------------------


def _parse_body(event: Dict) -> Optional[Dict]:
    raw = event.get("body") or "{}"
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode("utf-8")
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None


def _path_method(event: Dict) -> Tuple[str, str]:
    rc = event.get("requestContext") or {}
    http = rc.get("http") or {}
    method = (http.get("method") or event.get("httpMethod") or "GET").upper()
    path = http.get("path") or event.get("rawPath") or event.get("path") or "/"
    return method, path


# ---------------------------------------------------------------------------
# POST /api/v1/github/issues — Create Issue
# ---------------------------------------------------------------------------


def _handle_create_issue(event: Dict, claims: Dict) -> Dict:
    """Create a GitHub issue from Enceladus record data."""
    body = _parse_body(event)
    if not body:
        return _error(400, "Invalid JSON body.")

    # Required fields
    owner = str(body.get("owner", "")).strip()
    repo = str(body.get("repo", "")).strip()
    title = str(body.get("title", "")).strip()

    if not owner or not repo:
        return _error(
            400,
            "Fields 'owner' and 'repo' are required.",
            details={
                "required_fields": ["owner", "repo"],
                "example_fix": {
                    "tool": "github.create_issue",
                    "arguments": {
                        "owner": "<github-org-or-user>",
                        "repo": "<repository-name>",
                        "title": "<issue-title>",
                    },
                },
            },
        )
    if not title:
        return _error(
            400,
            "Field 'title' is required.",
            details={
                "required_fields": ["title"],
                "example_fix": {
                    "tool": "github.create_issue",
                    "arguments": {
                        "owner": owner,
                        "repo": repo,
                        "title": "<issue-title>",
                    },
                },
            },
        )

    # Safety: only allow configured repos
    full_repo = f"{owner}/{repo}"
    if not _repo_accepted(full_repo, "write"):
        return _error(
            403,
            f"Repository '{full_repo}' is not registered for writes in the repo registry.",
        )

    # Optional fields
    issue_body = str(body.get("body", "")).strip()
    labels = body.get("labels", [])
    if not isinstance(labels, list):
        return _error(400, "'labels' must be an array of strings.")
    labels = [str(l).strip() for l in labels if str(l).strip()]

    # Enceladus metadata for traceability
    record_id = str(body.get("record_id", "")).strip()
    project_id = str(body.get("project_id", "")).strip()

    # Append Enceladus footer to issue body
    footer_parts = []
    if record_id:
        footer_parts.append(f"**Enceladus Record**: `{record_id}`")
    if project_id:
        footer_parts.append(f"**Project**: `{project_id}`")

    if footer_parts:
        footer = "\n\n---\n_Created from Enceladus_\n" + "\n".join(footer_parts)
        issue_body = (issue_body + footer) if issue_body else footer.lstrip("\n")

    # Create the issue
    try:
        result = _github_create_issue(owner, repo, title, issue_body, labels or None)
    except ValueError as exc:
        return _error(502, f"GitHub API error: {exc}")
    except Exception as exc:
        logger.error("Unexpected error creating GitHub issue: %s", exc)
        return _error(500, "Internal error creating GitHub issue.")

    issue_url = result.get("html_url", "")
    issue_number = result.get("number", 0)

    logger.info(
        "GitHub issue created: %s#%d record_id=%s user=%s",
        full_repo, issue_number, record_id,
        claims.get("email") or claims.get("sub", "unknown"),
    )

    return _response(201, {
        "success": True,
        "issue_url": issue_url,
        "issue_number": issue_number,
        "repo": full_repo,
        "title": result.get("title", title),
        "record_id": record_id,
    })


# ---------------------------------------------------------------------------
# Webhook signature verification
# ---------------------------------------------------------------------------


def _verify_webhook_signature(event: Dict) -> bool:
    """Verify GitHub webhook HMAC-SHA256 signature."""
    headers = event.get("headers") or {}
    signature_header = (
        headers.get("x-hub-signature-256")
        or headers.get("X-Hub-Signature-256")
        or ""
    )
    if not signature_header.startswith("sha256="):
        return False

    raw_body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        raw_body = base64.b64decode(raw_body).decode("utf-8")

    secret = _get_webhook_secret()
    expected = hmac.new(
        secret.encode("utf-8"),
        raw_body.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    received = signature_header[len("sha256="):]
    return hmac.compare_digest(expected, received)


# ---------------------------------------------------------------------------
# Record ID parsing helpers
# ---------------------------------------------------------------------------


def _extract_record_id(issue_body: str) -> Optional[str]:
    """Extract Enceladus record ID from GitHub issue body footer."""
    if not issue_body:
        return None
    m = _RE_RECORD_ID.search(issue_body)
    return m.group(1) if m else None


def _parse_record_id(record_id: str) -> Optional[Dict[str, str]]:
    """Parse record ID into project_id, record_type, record_id.

    E.g. 'ENC-TSK-564' -> {project_id: 'enceladus', record_type: 'task', ...}
    """
    parts = record_id.split("-")
    if len(parts) != 3:
        return None
    prefix, type_suffix, _number = parts
    record_type = _TYPE_SUFFIX_TO_RECORD_TYPE.get(type_suffix)
    project_id = _PREFIX_TO_PROJECT.get(prefix)
    if not record_type or not project_id:
        return None
    return {
        "project_id": project_id,
        "record_type": record_type,
        "record_id": record_id,
    }


# ---------------------------------------------------------------------------
# Tracker API client (HTTPS with internal key auth)
# ---------------------------------------------------------------------------


def _tracker_api_call(
    method: str, path: str, body: Optional[Dict] = None
) -> Tuple[int, Dict]:
    """Call the tracker mutation API. Returns (status_code, response_dict)."""
    url = f"{TRACKER_API_BASE}/{path}"
    data = json.dumps(body).encode("utf-8") if body else None

    req = urllib.request.Request(
        url,
        method=method,
        data=data,
        headers={
            "Content-Type": "application/json",
            "X-Coordination-Internal-Key": COORDINATION_INTERNAL_API_KEY,
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        resp_text = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(resp_text)
        except (json.JSONDecodeError, TypeError):
            return exc.code, {"error": resp_text}
    except Exception as exc:
        logger.error("Tracker API call failed: %s %s — %s", method, url, exc)
        return 0, {"error": str(exc)}


# ---------------------------------------------------------------------------
# POST /api/v1/github/webhook — GitHub webhook receiver
# ---------------------------------------------------------------------------


def _handle_webhook(event: Dict) -> Dict:
    """Process incoming GitHub webhook events.

    Uses HMAC signature verification — NOT Cognito/internal-key auth.
    """
    if not _verify_webhook_signature(event):
        logger.warning("Webhook signature verification failed")
        return _error(401, "Invalid webhook signature.")

    body = _parse_body(event)
    if not body:
        return _error(400, "Invalid JSON payload.")

    headers = event.get("headers") or {}
    gh_event = (
        headers.get("x-github-event")
        or headers.get("X-GitHub-Event")
        or ""
    )
    action = body.get("action", "")
    delivery_id = (
        headers.get("x-github-delivery")
        or headers.get("X-GitHub-Delivery")
        or "unknown"
    )

    logger.info(
        "Webhook received: event=%s action=%s delivery=%s",
        gh_event, action, delivery_id,
    )

    # -----------------------------------------------------------------------
    # GMF: pull_request / workflow_run handlers (DOC-63420302EF65 §7)
    # These fire before the issue-based handlers since PR events don't carry
    # issue data or linked Enceladus records.
    # -----------------------------------------------------------------------
    repo_full = body.get("repository", {}).get("full_name", "")

    # ENC-ISS-222 / ENC-TSK-T64-0B: accept only events from a repo the registry lists as readable
    # (plus GATE_REPO), before any record is created.
    if repo_full and not _repo_accepted(repo_full, "event"):
        logger.info(
            "Webhook %s/%s from a repo the registry does not accept: %s",
            gh_event, action, repo_full,
        )
        return _response(200, {
            "processed": False,
            "reason": "repo_not_allowed",
            "repo": repo_full,
        })

    # The deploy gate handlers are live in both planes and served one repo. Accepting an event from
    # another registered repo must not run them for it (ENC-TSK-T64-0B); W4 names a mark for more.
    if gh_event in ("pull_request", "workflow_run") and repo_full.lower() != GATE_REPO.lower():
        logger.info(
            "Webhook %s/%s on %s: deploy gate runs for %s only",
            gh_event, action, repo_full, GATE_REPO,
        )
        return _response(200, {
            "processed": False,
            "reason": "gate_repo_only",
            "event": gh_event,
            "repo": repo_full,
        })

    if gh_event == "pull_request":
        return _webhook_pull_request(body, action, repo_full, delivery_id)

    if gh_event == "workflow_run":
        return _webhook_workflow_run(body, action, repo_full, delivery_id)

    # Extract issue data and linked record
    issue = body.get("issue") or {}
    issue_body_text = issue.get("body") or ""
    issue_number = issue.get("number", 0)
    issue_url = issue.get("html_url", "")

    record_id = _extract_record_id(issue_body_text)
    if not record_id:
        logger.info(
            "Webhook %s/%s on %s#%d: no linked Enceladus record",
            gh_event, action, repo_full, issue_number,
        )
        return _response(200, {
            "processed": False,
            "reason": "no_linked_record",
            "event": gh_event,
            "action": action,
        })

    parsed = _parse_record_id(record_id)
    if not parsed:
        logger.warning("Webhook: unparseable record_id '%s'", record_id)
        return _response(200, {
            "processed": False,
            "reason": "unparseable_record_id",
            "record_id": record_id,
        })

    project_id = parsed["project_id"]
    record_type = parsed["record_type"]

    # Dispatch by event type + action
    if gh_event == "issues" and action == "closed":
        return _webhook_issue_closed(
            project_id, record_type, record_id,
            issue_number, repo_full, body,
        )
    elif gh_event == "issues" and action == "reopened":
        return _webhook_issue_reopened(
            project_id, record_type, record_id,
            issue_number, repo_full,
        )
    elif gh_event == "issue_comment" and action == "created":
        return _webhook_comment_created(
            project_id, record_type, record_id,
            issue_number, repo_full, body,
        )
    else:
        logger.info(
            "Webhook %s/%s on %s#%d (record %s): ignored",
            gh_event, action, repo_full, issue_number, record_id,
        )
        return _response(200, {
            "processed": False,
            "reason": "action_not_handled",
            "event": gh_event,
            "action": action,
            "record_id": record_id,
        })


# ---------------------------------------------------------------------------
# GMF Webhook handlers — Generational Metabolism Framework (DOC-63420302EF65 §7)
# ---------------------------------------------------------------------------


def _webhook_pull_request(
    payload: Dict, action: str, repo_full: str, delivery_id: str,
) -> Dict:
    """Handle pull_request webhook events for the GMF deploy gate.

    When ENABLE_GMF_GATE is true and a PR targets main:
    - opened/reopened: Create ENC-DPL record in pending_approval
    - labeled (target:gamma): Update ENC-DPL to diverted
    - closed+merged: Update ENC-DPL to deploying
    - closed+not merged: Update ENC-DPL to reverted (external close)

    When ENABLE_GMF_GATE is false: log and return (dormant).
    """
    pr = payload.get("pull_request", {})
    pr_number = pr.get("number", 0)
    base_ref = pr.get("base", {}).get("ref", "")

    if not ENABLE_GMF_GATE:
        logger.info(
            "GMF dormant: pull_request/%s on %s#%d (base=%s) delivery=%s",
            action, repo_full, pr_number, base_ref, delivery_id,
        )
        return _response(200, {
            "processed": False,
            "reason": "gmf_gate_disabled",
            "event": "pull_request",
            "action": action,
            "pr_number": pr_number,
        })

    # Only intercept PRs targeting main
    if base_ref != "main":
        logger.info(
            "GMF: pull_request/%s on %s#%d targets '%s' (not main), skipping",
            action, repo_full, pr_number, base_ref,
        )
        return _response(200, {
            "processed": False,
            "reason": "not_targeting_main",
            "base_ref": base_ref,
        })

    # Check labels for gamma routing
    labels = [lbl.get("name", "") for lbl in pr.get("labels", [])]

    if action in ("opened", "reopened"):
        # Skip if already labeled target:gamma
        if "target:gamma" in labels:
            logger.info("GMF: PR #%d has target:gamma label, skipping DPL creation", pr_number)
            return _response(200, {"processed": False, "reason": "gamma_labeled"})

        return _gmf_create_decision(pr, repo_full, delivery_id)

    elif action == "labeled":
        label_name = payload.get("label", {}).get("name", "")
        if label_name == "target:gamma":
            return _gmf_divert_on_label(pr, repo_full, delivery_id)
        if label_name == "target:prod":
            return _gmf_redeclare_on_label(
                pr, repo_full, delivery_id, target="prod"
            )
        return _response(200, {"processed": False, "reason": "irrelevant_label"})

    elif action == "closed":
        merged = pr.get("merged", False)
        if merged:
            return _gmf_mark_deploying(pr, repo_full, delivery_id)
        else:
            return _gmf_mark_reverted(pr, repo_full, delivery_id)

    logger.info("GMF: pull_request/%s not handled", action)
    return _response(200, {"processed": False, "reason": "action_not_handled"})


def _webhook_workflow_run(
    payload: Dict, action: str, repo_full: str, delivery_id: str,
) -> Dict:
    """Handle workflow_run webhook events for deploy outcome tracking.

    On completed: look up ENC-DPL by head_sha, update deployment_outcome.
    """
    if not ENABLE_GMF_GATE:
        logger.info("GMF dormant: workflow_run/%s delivery=%s", action, delivery_id)
        return _response(200, {
            "processed": False,
            "reason": "gmf_gate_disabled",
            "event": "workflow_run",
            "action": action,
        })

    if action != "completed":
        return _response(200, {"processed": False, "reason": "not_completed"})

    run = payload.get("workflow_run", {})
    head_sha = run.get("head_sha", "")
    conclusion = run.get("conclusion", "")

    if not head_sha:
        return _response(200, {"processed": False, "reason": "no_head_sha"})

    # Look up ENC-DPL by head_sha (scan is acceptable — low volume)
    outcome = "success" if conclusion == "success" else "failure"
    try:
        ddb = boto3.client("dynamodb", region_name=DYNAMODB_REGION)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Query for decisions in deploying status with matching head_sha
        # Using a scan since we expect very few records in deploying state
        # ENC-LSN-044 / Patch 4 (2026-04-20 terminal-agent session):
        # Step 1 patch removed the premature merge-time transition to 'deploying',
        # which left the DPL row at pending_approval → approved (via PWA) with no
        # intermediate 'deploying' write. The prior scan filter here only matched
        # status=deploying and silently no-op'd for rows in approved / awaiting_prod_approval
        # / pending_approval. The downstream ConditionExpression on the update_item
        # already permits these as valid prior states, so widening the scan filter
        # is the complete fix.
        resp = ddb.scan(
            TableName=DEPLOY_TABLE,
            FilterExpression="#s IN (:deploying, :approved, :awaiting, :pending) AND head_sha = :sha",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":deploying": {"S": "deploying"},
                ":approved": {"S": "approved"},
                ":awaiting": {"S": "awaiting_prod_approval"},
                ":pending": {"S": "pending_approval"},
                ":sha": {"S": head_sha},
            },
            Limit=10,
        )
        items = resp.get("Items", [])
        if not items:
            logger.info("GMF: No deploying DPL record for SHA %s", head_sha[:12])
            return _response(200, {"processed": False, "reason": "no_matching_dpl"})

        # Update the first matching record
        item = items[0]
        pk = item["project_id"]["S"]
        sk = item["record_id"]["S"]
        prior_outcome = item.get("deployment_outcome", {}).get("S", "")

        # ENC-ISS-248: Pre-deploy failures (approval gate, etc.) left DPLs stuck
        # at deploying/failed with no DAT, invisible in the PWA pending-approval
        # view and un-approvable without IAM escalation. When the only observed
        # outcome is a failure and nothing ever succeeded, reset to
        # pending_approval so the PWA can re-surface the record for decision.
        if outcome == "success":
            final_status = "deployed"
            new_deployment_outcome = "success"
        elif prior_outcome != "success":
            final_status = "pending_approval"
            new_deployment_outcome = ""
            logger.info(
                "GMF: DPL %s pre-deploy failure — resetting to pending_approval (ENC-ISS-248)",
                sk,
            )
        else:
            final_status = "failed"
            new_deployment_outcome = "failure"

        try:
            ddb.update_item(
                TableName=DEPLOY_TABLE,
                Key={"project_id": {"S": pk}, "record_id": {"S": sk}},
                UpdateExpression="SET #s = :st, deployment_outcome = :out, deployed_at = :da, updated_at = :ua",
                # ENC-LSN-044: only advance to a terminal state from an in-flight
                # state. Prevents a late workflow_run webhook from clobbering a
                # reverted/deployed row. Prior states that legitimately advance to
                # deployed/failed: deploying, awaiting_prod_approval, approved,
                # pending_approval (in order of normal flow maturity).
                ConditionExpression="#s IN (:s_deploying, :s_await, :s_approved, :s_pending)",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":st": {"S": final_status},
                    ":out": {"S": new_deployment_outcome},
                    ":da": {"S": now},
                    ":ua": {"S": now},
                    ":s_deploying": {"S": "deploying"},
                    ":s_await": {"S": "awaiting_prod_approval"},
                    ":s_approved": {"S": "approved"},
                    ":s_pending": {"S": "pending_approval"},
                },
            )
            logger.info("GMF: DPL %s updated to %s (SHA=%s)", sk, final_status, head_sha[:12])
        except ddb.exceptions.ConditionalCheckFailedException:
            logger.warning(
                "GMF: DPL %s refused workflow_run transition to %s — prior status not in in-flight set. "
                "Likely a late webhook after revert or duplicate delivery. SHA=%s",
                sk, final_status, head_sha[:12],
            )
            return _response(200, {"processed": False, "reason": "prior_status_not_in_flight"})
        return _response(200, {
            "processed": True,
            "record_id": sk,
            "deployment_outcome": new_deployment_outcome,
            "final_status": final_status,
        })
    except Exception as e:
        logger.error("GMF workflow_run handler error: %s", e, exc_info=True)
        return _response(200, {"processed": False, "reason": "internal_error"})


def _gmf_create_decision(pr: Dict, repo_full: str, delivery_id: str) -> Dict:
    """Create a deployment_decision record for a PR targeting main."""
    pr_number = pr.get("number", 0)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    labels = [lbl.get("name", "") for lbl in pr.get("labels", [])]

    # ENC-ISS-285: DPL records must never carry original_target='undeclared'.
    # The governance dict enum {prod, gamma, undeclared} is only valid for
    # TASK records (awaiting labeling). For DEPLOYMENT DECISIONS the target
    # must be definitive at intake — any main-targeting PR defaults to 'prod';
    # authors can explicitly opt in to gamma via the 'target:gamma' label.
    # The previous behavior stored 'undeclared', which caused the PWA
    # Deployment Manager to render an 'undeclared' badge and a downstream
    # pattern-validator to reject approve→prod with "The string did not
    # match the expected pattern."
    original_target = "gamma" if "target:gamma" in labels else "prod"
    deploy_target = original_target

    record_id = f"decision#ENC-DPL-{pr_number}"
    item = {
        "project_id": {"S": "enceladus"},
        "record_id": {"S": record_id},
        "record_type": {"S": "deployment_decision"},
        "status": {"S": "pending_approval"},
        "github_pr_number": {"N": str(pr_number)},
        "github_pr_id": {"N": str(pr.get("id", 0))},
        "github_pr_url": {"S": pr.get("html_url", "")},
        "github_repo": {"S": repo_full},
        "pr_title": {"S": pr.get("title", "")},
        "pr_author": {"S": pr.get("user", {}).get("login", "")},
        "head_branch": {"S": pr.get("head", {}).get("ref", "")},
        "head_sha": {"S": pr.get("head", {}).get("sha", "")},
        "original_target": {"S": original_target},
        "deploy_target": {"S": deploy_target},
        "decided_by": {"S": ""},
        "decided_at": {"S": ""},
        "decision_reason": {"S": ""},
        "deployment_outcome": {"S": ""},
        "deployed_at": {"S": ""},
        "created_at": {"S": now},
        "updated_at": {"S": now},
        "write_source": {"S": "github_webhook"},
        "delivery_id": {"S": delivery_id},
    }

    try:
        ddb = boto3.client("dynamodb", region_name=DYNAMODB_REGION)
        ddb.put_item(
            TableName=DEPLOY_TABLE,
            Item=item,
            ConditionExpression="attribute_not_exists(project_id)",
        )
        logger.info(
            "GMF: Created DPL record %s for PR #%d (%s → main)",
            record_id, pr_number, pr.get("head", {}).get("ref", "?"),
        )
        return _response(200, {
            "processed": True,
            "action": "dpl_created",
            "record_id": record_id,
            "pr_number": pr_number,
            "original_target": original_target,
        })
    except ddb.exceptions.ConditionalCheckFailedException:
        logger.info("GMF: DPL record %s already exists (idempotent)", record_id)
        return _response(200, {"processed": True, "action": "dpl_already_exists"})
    except Exception as e:
        logger.error("GMF: Failed to create DPL record: %s", e, exc_info=True)
        return _response(200, {
            "processed": False,
            "reason": "dpl_create_failed",
            "error_envelope": {
                "code": "DPL_CREATE_FAILED",
                "message": f"Failed to create deployment decision record: {e}",
                "retryable": True,
                "details": {
                    "dpl_record_id_format": "ENC-DPL-{3-char base-36 sequence}",
                    "dpl_ddb_key_schema": "PK=enceladus, SK=dpl#ENC-DPL-{seq}",
                    "dpl_label_conventions": [
                        "target:prod — marks PR as production deployment candidate",
                        "target:staging — marks PR for staging deployment",
                    ],
                },
            },
        })


def _gmf_divert_on_label(pr: Dict, repo_full: str, delivery_id: str) -> Dict:
    """When target:gamma label is added, update existing DPL to diverted."""
    pr_number = pr.get("number", 0)
    record_id = f"decision#ENC-DPL-{pr_number}"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        ddb = boto3.client("dynamodb", region_name=DYNAMODB_REGION)
        ddb.update_item(
            TableName=DEPLOY_TABLE,
            Key={"project_id": {"S": "enceladus"}, "record_id": {"S": record_id}},
            UpdateExpression="SET #s = :st, final_target = :ft, updated_at = :ua",
            ConditionExpression="#s = :pending",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":st": {"S": "diverted"},
                ":ft": {"S": "gamma"},
                ":ua": {"S": now},
                ":pending": {"S": "pending_approval"},
            },
        )
        logger.info("GMF: DPL %s diverted via label on PR #%d", record_id, pr_number)
        return _response(200, {"processed": True, "action": "dpl_diverted_by_label"})
    except Exception as e:
        logger.info("GMF: Divert-on-label skipped for PR #%d: %s", pr_number, e)
        return _response(200, {"processed": False, "reason": "divert_skipped"})


def _gmf_redeclare_on_label(
    pr: Dict, repo_full: str, delivery_id: str, target: str,
) -> Dict:
    """ENC-ISS-247: update DPL.original_target when target:prod label is added
    post-open. Guarded to only overwrite 'undeclared' so human-set or
    system-set values are preserved.
    """
    pr_number = pr.get("number", 0)
    record_id = f"decision#ENC-DPL-{pr_number}"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        ddb = boto3.client("dynamodb", region_name=DYNAMODB_REGION)
        ddb.update_item(
            TableName=DEPLOY_TABLE,
            Key={"project_id": {"S": "enceladus"}, "record_id": {"S": record_id}},
            UpdateExpression="SET original_target = :new_target, updated_at = :ua",
            ConditionExpression="original_target = :undeclared",
            ExpressionAttributeValues={
                ":new_target": {"S": target},
                ":undeclared": {"S": "undeclared"},
                ":ua": {"S": now},
            },
        )
        logger.info(
            "GMF: DPL %s original_target undeclared->%s via label on PR #%d",
            record_id, target, pr_number,
        )
        return _response(200, {
            "processed": True,
            "action": "dpl_target_redeclared",
            "new_target": target,
        })
    except ddb.exceptions.ConditionalCheckFailedException:
        logger.info(
            "GMF: Redeclare-on-label skipped for PR #%d (original_target already set)",
            pr_number,
        )
        return _response(200, {
            "processed": False,
            "reason": "original_target_not_undeclared",
        })
    except Exception as e:
        logger.info("GMF: Redeclare-on-label error for PR #%d: %s", pr_number, e)
        return _response(200, {"processed": False, "reason": "redeclare_error"})


def _gmf_mark_deploying(pr: Dict, repo_full: str, delivery_id: str) -> Dict:
    """On PR merge, record merge_commit_sha only. Status stays pending_approval so
    the Deployment Manager PWA still surfaces the row for human Cognito approval.
    Prior behavior flipped status=deploying here, which hid the row from the PWA
    queue filter and caused GHA Enceladus Approval Gate to fail-closed for every
    merged PR (no approval_token ever minted). Fixed inline by terminal-agent
    override session (2026-04-20) after ENC-ISS-255/273/275 cluster diagnosis
    concluded the DPL state machine was the root of the chicken-and-egg."""
    pr_number = pr.get("number", 0)
    record_id = f"decision#ENC-DPL-{pr_number}"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    merge_sha = pr.get("merge_commit_sha", "")

    try:
        ddb = boto3.client("dynamodb", region_name=DYNAMODB_REGION)
        ddb.update_item(
            TableName=DEPLOY_TABLE,
            Key={"project_id": {"S": "enceladus"}, "record_id": {"S": record_id}},
            UpdateExpression="SET merge_commit_sha = :msha, updated_at = :ua",
            ExpressionAttributeValues={
                ":msha": {"S": merge_sha},
                ":ua": {"S": now},
            },
        )
        logger.info("GMF: DPL %s merged SHA=%s (status unchanged, awaits approval)", record_id, merge_sha[:12])
        return _response(200, {"processed": True, "action": "dpl_merge_sha_recorded"})
    except Exception as e:
        logger.error("GMF: Record merge_sha failed for PR #%d: %s", pr_number, e)
        return _response(200, {"processed": False, "reason": "record_merge_sha_failed"})


def _gmf_mark_reverted(pr: Dict, repo_full: str, delivery_id: str) -> Dict:
    """When PR is closed without merge, update DPL to reverted."""
    pr_number = pr.get("number", 0)
    record_id = f"decision#ENC-DPL-{pr_number}"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        ddb = boto3.client("dynamodb", region_name=DYNAMODB_REGION)
        ddb.update_item(
            TableName=DEPLOY_TABLE,
            Key={"project_id": {"S": "enceladus"}, "record_id": {"S": record_id}},
            UpdateExpression="SET #s = :st, final_target = :ft, updated_at = :ua",
            # ENC-LSN-044: do not re-revert a row that is already in a terminal
            # state. A PR-close-without-merge event can race with or follow a
            # deployed/failed workflow_run event; the later terminal state wins
            # over 'reverted' because the deploy actually happened.
            ConditionExpression="#s <> :s_deployed AND #s <> :s_failed AND #s <> :s_reverted",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":st": {"S": "reverted"},
                ":ft": {"S": "blocked"},
                ":ua": {"S": now},
                ":s_deployed": {"S": "deployed"},
                ":s_failed": {"S": "failed"},
                ":s_reverted": {"S": "reverted"},
            },
        )
        logger.info("GMF: DPL %s → reverted (PR #%d closed without merge)", record_id, pr_number)
        return _response(200, {"processed": True, "action": "dpl_reverted"})
    except Exception as e:
        name = type(e).__name__
        if name == "ConditionalCheckFailedException":
            logger.info("GMF: Mark reverted skipped for PR #%d — row already in a terminal state", pr_number)
            return _response(200, {"processed": False, "reason": "already_terminal"})
        logger.info("GMF: Mark reverted skipped for PR #%d: %s", pr_number, e)
        return _response(200, {"processed": False, "reason": "mark_reverted_skipped"})


def _handle_gamma_success(event: Dict, claims: Dict) -> Dict:
    # POST /api/v1/github/deploy/gamma-success/{pr_number}
    # ENC-TSK-F54: called by deploy-orchestration.yml after gamma-health-gate
    # passes. Advances DPL row pending_approval -> awaiting_prod_approval.
    # Authenticated via X-Coordination-Internal-Key (GHA secret); fails closed.
    _, path = _path_method(event)
    m = re.search(r"/deploy/gamma-success/(\d+)", path)
    if not m:
        return _error(400, "Missing PR number in path: expected /deploy/gamma-success/{pr}")
    pr_number = int(m.group(1))

    body = _parse_body(event) or {}
    commit_sha = str(body.get("commit_sha", ""))
    function_name = str(body.get("function_name", ""))

    record_id = f"decision#ENC-DPL-{pr_number}"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        ddb = boto3.client("dynamodb", region_name=DYNAMODB_REGION)
        ddb.update_item(
            TableName=DEPLOY_TABLE,
            Key={"project_id": {"S": "enceladus"}, "record_id": {"S": record_id}},
            UpdateExpression=(
                "SET #s = :s_awaiting, gamma_success_at = :now, "
                "gamma_success_sha = :sha, gamma_success_fn = :fn, updated_at = :now"
            ),
            # Idempotent: :s_awaiting is accepted so a re-run after success is a no-op.
            # Fail-closed on terminal states (deployed/failed/reverted) and on
            # unexpected states (deploying/approved) — those already advanced
            # past gamma or skipped it.
            ConditionExpression="#s IN (:s_pending, :s_awaiting)",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":s_awaiting": {"S": "awaiting_prod_approval"},
                ":s_pending": {"S": "pending_approval"},
                ":now": {"S": now},
                ":sha": {"S": commit_sha},
                ":fn": {"S": function_name},
            },
        )
        logger.info(
            "GMF: DPL %s → awaiting_prod_approval (PR #%d gamma-success, fn=%s, sha=%s)",
            record_id, pr_number, function_name, commit_sha[:12],
        )
        return _response(200, {
            "processed": True,
            "action": "dpl_awaiting_prod_approval",
            "pr_number": pr_number,
            "status": "awaiting_prod_approval",
        })
    except Exception as e:
        name = type(e).__name__
        if name == "ConditionalCheckFailedException":
            # Fail-closed per AC#4: if gamma-success arrives for a row not in
            # pending_approval/awaiting_prod_approval (e.g. deployed, failed,
            # reverted), do NOT silently regress. Return 409 with current state
            # so the GHA job can surface the mismatch.
            try:
                current = ddb.get_item(
                    TableName=DEPLOY_TABLE,
                    Key={"project_id": {"S": "enceladus"}, "record_id": {"S": record_id}},
                    ProjectionExpression="#s",
                    ExpressionAttributeNames={"#s": "status"},
                ).get("Item", {}).get("status", {}).get("S", "unknown")
            except Exception:
                current = "unknown"
            logger.warning(
                "GMF: gamma-success blocked for PR #%d — row in '%s', not pending/awaiting",
                pr_number, current,
            )
            return _error(
                409,
                f"DPL for PR #{pr_number} is in status '{current}'; gamma-success requires pending_approval or awaiting_prod_approval",
                pr_number=pr_number,
                current_status=current,
                required_status="pending_approval_or_awaiting_prod_approval",
            )
        logger.error("GMF: gamma-success update failed for PR #%d: %s", pr_number, e)
        return _error(500, f"gamma-success update failed: {e}")


# ---------------------------------------------------------------------------
# Existing webhook handlers — issues and comments
# ---------------------------------------------------------------------------


def _webhook_issue_closed(
    project_id: str, record_type: str, record_id: str,
    issue_number: int, repo_full: str, payload: Dict,
) -> Dict:
    """Handle issues.closed → close the linked Enceladus record."""
    closed_by = payload.get("sender", {}).get("login", "unknown")
    api_path = f"{project_id}/{record_type}/{record_id}"

    status, resp = _tracker_api_call("PATCH", api_path, {
        "action": "close",
        "note": f"Closed via GitHub ({repo_full}#{issue_number}) by @{closed_by}",
    })

    logger.info(
        "Webhook issues.closed: record=%s tracker_status=%d",
        record_id, status,
    )

    if status == 200:
        return _response(200, {
            "processed": True, "event": "issues.closed",
            "record_id": record_id, "tracker_status": status,
        })
    elif status == 404:
        return _response(200, {
            "processed": False, "reason": "record_not_found",
            "record_id": record_id,
        })
    elif 400 <= status < 500:
        return _response(200, {
            "processed": False, "reason": "tracker_rejected",
            "record_id": record_id, "tracker_status": status,
            "tracker_error": resp.get("error", ""),
        })
    else:
        return _error(502, f"Tracker API error (status {status})")


def _webhook_issue_reopened(
    project_id: str, record_type: str, record_id: str,
    issue_number: int, repo_full: str,
) -> Dict:
    """Handle issues.reopened → reopen the linked Enceladus record."""
    api_path = f"{project_id}/{record_type}/{record_id}"

    status, resp = _tracker_api_call("PATCH", api_path, {"action": "reopen"})

    logger.info(
        "Webhook issues.reopened: record=%s tracker_status=%d",
        record_id, status,
    )

    if status == 200:
        return _response(200, {
            "processed": True, "event": "issues.reopened",
            "record_id": record_id, "tracker_status": status,
        })
    elif status == 404:
        return _response(200, {
            "processed": False, "reason": "record_not_found",
            "record_id": record_id,
        })
    elif 400 <= status < 500:
        return _response(200, {
            "processed": False, "reason": "tracker_rejected",
            "record_id": record_id, "tracker_status": status,
            "tracker_error": resp.get("error", ""),
        })
    else:
        return _error(502, f"Tracker API error (status {status})")


def _webhook_comment_created(
    project_id: str, record_type: str, record_id: str,
    issue_number: int, repo_full: str, payload: Dict,
) -> Dict:
    """Handle issue_comment.created → append worklog to linked record."""
    comment = payload.get("comment", {})
    comment_author = comment.get("user", {}).get("login", "unknown")
    comment_body = comment.get("body", "").strip()
    comment_url = comment.get("html_url", "")

    # Skip comments from our own bot to prevent feedback loops
    comment_user = comment.get("user", {})
    if comment_user.get("type") == "Bot":
        via_app = comment.get("performed_via_github_app") or {}
        if str(via_app.get("id", "")) == GITHUB_APP_ID:
            return _response(200, {
                "processed": False, "reason": "self_bot_comment",
                "record_id": record_id,
            })

    if not comment_body:
        return _response(200, {
            "processed": False, "reason": "empty_comment",
            "record_id": record_id,
        })

    # Truncate long comments
    max_len = 1500
    if len(comment_body) > max_len:
        comment_body = comment_body[:max_len] + "... (truncated)"

    description = (
        f"[GitHub] @{comment_author} commented on "
        f"{repo_full}#{issue_number}:\n\n{comment_body}"
    )
    if comment_url:
        description += f"\n\n[View comment]({comment_url})"

    api_path = f"{project_id}/{record_type}/{record_id}/log"
    status, resp = _tracker_api_call("POST", api_path, {
        "description": description,
    })

    logger.info(
        "Webhook issue_comment.created: record=%s tracker_status=%d",
        record_id, status,
    )

    if status == 200:
        return _response(200, {
            "processed": True, "event": "issue_comment.created",
            "record_id": record_id, "tracker_status": status,
        })
    elif status == 404:
        return _response(200, {
            "processed": False, "reason": "record_not_found",
            "record_id": record_id,
        })
    elif 400 <= status < 500:
        return _response(200, {
            "processed": False, "reason": "tracker_rejected",
            "record_id": record_id, "tracker_status": status,
        })
    else:
        return _error(502, f"Tracker API error (status {status})")


# ---------------------------------------------------------------------------
# GET /api/v1/github/projects — List org projects (Phase 4)
# ---------------------------------------------------------------------------

_GQL_LIST_PROJECTS = """
query($org: String!, $first: Int!) {
  organization(login: $org) {
    projectsV2(first: $first) {
      nodes {
        id
        title
        shortDescription
        url
        closed
        fields(first: 30) {
          nodes {
            ... on ProjectV2SingleSelectField {
              id
              name
              options { id name }
            }
            ... on ProjectV2Field {
              id
              name
            }
          }
        }
      }
    }
  }
}
"""


def _handle_list_projects(event: Dict, claims: Dict) -> Dict:
    """List GitHub Projects v2 for an organization."""
    qs = event.get("queryStringParameters") or {}
    org = qs.get("org", "NX-2021-L")
    include_closed = qs.get("include_closed", "false").lower() == "true"

    try:
        data = _graphql_request(_GQL_LIST_PROJECTS, {"org": org, "first": 20})
    except ValueError as exc:
        return _error(502, f"GitHub GraphQL error: {exc}")

    org_data = data.get("organization") or {}
    projects_nodes = (org_data.get("projectsV2") or {}).get("nodes") or []

    projects = []
    for p in projects_nodes:
        if not include_closed and p.get("closed"):
            continue
        fields = []
        for f in (p.get("fields") or {}).get("nodes") or []:
            entry = {"id": f.get("id"), "name": f.get("name", "")}
            if "options" in f:
                entry["options"] = [
                    {"id": o["id"], "name": o["name"]} for o in f["options"]
                ]
            fields.append(entry)
        projects.append({
            "node_id": p["id"],
            "title": p.get("title", ""),
            "description": p.get("shortDescription", ""),
            "url": p.get("url", ""),
            "closed": p.get("closed", False),
            "fields": fields,
        })

    return _response(200, {"success": True, "projects": projects})


# ---------------------------------------------------------------------------
# POST /api/v1/github/projects/sync — Add issue to project board (Phase 4)
# ---------------------------------------------------------------------------

_GQL_GET_ISSUE_NODE_ID = """
query($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) {
    issue(number: $number) {
      id
      title
      url
    }
  }
}
"""

_GQL_ADD_TO_PROJECT = """
mutation($projectId: ID!, $contentId: ID!) {
  addProjectV2ItemById(input: {projectId: $projectId, contentId: $contentId}) {
    item {
      id
    }
  }
}
"""

_GQL_UPDATE_FIELD = """
mutation($projectId: ID!, $itemId: ID!, $fieldId: ID!, $optionId: String!) {
  updateProjectV2ItemFieldValue(input: {
    projectId: $projectId,
    itemId: $itemId,
    fieldId: $fieldId,
    value: {singleSelectOptionId: $optionId}
  }) {
    projectV2Item { id }
  }
}
"""

# Enceladus status → GitHub Projects v2 option name (case-insensitive lookup)
_STATUS_MAP = {
    "open": ["todo", "backlog", "open"],
    "in_progress": ["in progress", "in-progress", "doing"],
    "in-progress": ["in progress", "in-progress", "doing"],
    "closed": ["done", "closed", "complete"],
}

# Priority: Enceladus P0/P1/P2 → possible option names
_PRIORITY_MAP = {
    "p0": ["p0", "urgent", "critical"],
    "p1": ["p1", "high"],
    "p2": ["p2", "medium"],
    "p3": ["p3", "low"],
}


def _find_option_id(
    field_entry: Dict, value: str, mapping: Dict[str, List[str]]
) -> Optional[str]:
    """Find a single-select option ID by mapping Enceladus value to GitHub option name."""
    options = field_entry.get("options", {})  # {lower_name: option_id}
    # Direct match first
    if value.lower() in options:
        return options[value.lower()]
    # Mapped aliases
    aliases = mapping.get(value.lower(), [])
    for alias in aliases:
        if alias.lower() in options:
            return options[alias.lower()]
    return None


def _handle_sync_to_project(event: Dict, claims: Dict) -> Dict:
    """Add an issue to a GitHub Projects v2 board and set field values."""
    body = _parse_body(event)
    if not body:
        return _error(400, "Invalid JSON body.")

    owner = str(body.get("owner", "")).strip()
    repo = str(body.get("repo", "")).strip()
    issue_number = body.get("issue_number")
    project_node_id = str(body.get("project_id", "")).strip()
    status_value = str(body.get("status", "")).strip()
    priority_value = str(body.get("priority", "")).strip()

    # Allow issue_url as alternative to owner/repo/number
    issue_url = str(body.get("issue_url", "")).strip()
    if issue_url and not (owner and repo and issue_number):
        m = re.match(
            r"https://github\.com/([^/]+)/([^/]+)/issues/(\d+)", issue_url
        )
        if m:
            owner, repo, issue_number = m.group(1), m.group(2), int(m.group(3))

    if not owner or not repo or not issue_number:
        return _error(400, "Provide owner, repo, issue_number (or issue_url).")
    if not project_node_id:
        return _error(400, "Field 'project_id' (node ID) is required.")

    issue_number = int(issue_number)

    # Step 1: Get issue node ID
    try:
        issue_data = _graphql_request(
            _GQL_GET_ISSUE_NODE_ID,
            {"owner": owner, "repo": repo, "number": issue_number},
            permissions=_GQL_WRITE_PERMISSIONS,
            repositories=[repo],
        )
    except ValueError as exc:
        return _error(502, f"Failed to get issue node ID: {exc}")

    issue_node = (issue_data.get("repository") or {}).get("issue")
    if not issue_node:
        return _error(404, f"Issue {owner}/{repo}#{issue_number} not found.")
    issue_node_id = issue_node["id"]

    # Step 2: Add issue to project
    try:
        add_data = _graphql_request(
            _GQL_ADD_TO_PROJECT,
            {"projectId": project_node_id, "contentId": issue_node_id},
            permissions=_GQL_WRITE_PERMISSIONS,
            repositories=[repo],
        )
    except ValueError as exc:
        return _error(502, f"Failed to add issue to project: {exc}")

    item_id = (add_data.get("addProjectV2ItemById") or {}).get("item", {}).get("id")
    if not item_id:
        return _error(502, "Project item creation returned no item ID.")

    # Step 3: Set field values (Status, Priority)
    field_updates = []
    if status_value or priority_value:
        try:
            fields = _get_project_fields(project_node_id)
        except ValueError as exc:
            logger.warning("Failed to fetch project fields: %s", exc)
            fields = {}

        if status_value and "status" in fields:
            option_id = _find_option_id(fields["status"], status_value, _STATUS_MAP)
            if option_id:
                try:
                    _graphql_request(_GQL_UPDATE_FIELD, {
                        "projectId": project_node_id,
                        "itemId": item_id,
                        "fieldId": fields["status"]["id"],
                        "optionId": option_id,
                    }, permissions=_GQL_WRITE_PERMISSIONS, repositories=[repo])
                    field_updates.append({"field": "Status", "value": status_value})
                except ValueError as exc:
                    logger.warning("Failed to set Status field: %s", exc)

        if priority_value and "priority" in fields:
            option_id = _find_option_id(fields["priority"], priority_value, _PRIORITY_MAP)
            if option_id:
                try:
                    _graphql_request(_GQL_UPDATE_FIELD, {
                        "projectId": project_node_id,
                        "itemId": item_id,
                        "fieldId": fields["priority"]["id"],
                        "optionId": option_id,
                    }, permissions=_GQL_WRITE_PERMISSIONS, repositories=[repo])
                    field_updates.append({"field": "Priority", "value": priority_value})
                except ValueError as exc:
                    logger.warning("Failed to set Priority field: %s", exc)

    logger.info(
        "Synced issue %s/%s#%d to project, item_id=%s fields=%s user=%s",
        owner, repo, issue_number, item_id, field_updates,
        claims.get("email") or claims.get("sub", "unknown"),
    )

    return _response(200, {
        "success": True,
        "item_id": item_id,
        "issue_node_id": issue_node_id,
        "issue": f"{owner}/{repo}#{issue_number}",
        "field_updates": field_updates,
    })


# ---------------------------------------------------------------------------
# Commit validation (ENC-FTR-022)
# ---------------------------------------------------------------------------


def _handle_validate_commit(event: Dict, claims: Dict) -> Dict:
    """GET /api/v1/github/commits/validate?owner=X&repo=Y&sha=Z

    Validates a commit SHA exists in a GitHub repository.
    Used by tracker mutation Lambda to gate the task→pushed transition.
    """
    qs = event.get("queryStringParameters") or {}
    owner = (qs.get("owner") or "").strip()
    repo = (qs.get("repo") or "").strip()
    sha = (qs.get("sha") or "").strip()

    if not owner or not repo or not sha:
        return _error(400, "Required query params: owner, repo, sha")

    full_repo = f"{owner}/{repo}"
    if not _repo_accepted(full_repo, "read"):
        return _error(403, f"Repository not allowed: {full_repo}")

    token = _get_installation_token([repo], {"contents": "read"})
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/commits/{sha}"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
            commit = data.get("commit", {})
            author = commit.get("author", {})
            return _response(200, {
                "valid": True,
                "sha": data.get("sha", sha),
                "message": commit.get("message", "")[:200],
                "author": author.get("name", ""),
                "date": author.get("date", ""),
            })
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 422):
            return _response(200, {"valid": False, "sha": sha, "reason": "commit_not_found"})
        body = exc.read().decode("utf-8", errors="replace")[:500]
        logger.error("GitHub commit validation API error %s: %s", exc.code, body)
        return _error(502, f"GitHub API error ({exc.code})")


def _handle_compare_main(event: Dict, claims: Dict) -> Dict:
    """GET /api/v1/github/commits/compare-main?owner=X&repo=Y&sha=Z

    ENC-TSK-H85 / ENC-FTR-111 Phase 1: confirm that a commit SHA is an ancestor of (or identical to)
    the repository's default `main` branch. The Universal Arc-Walker's code_only|closed leg reuses
    the commit_sha the agent already supplied at `committed` and asks this system-run GitHub compare
    whether it is on main — a mechanical external-fact check, not a human attestation
    (DOC-078C57FC1BE6 §3.1). Mirrors the checkout_service `_validate_code_on_main_evidence` contract
    (ENC-ISS-161): compare base=sha head=main; status 'ahead' (main has commits sha does not) or
    'identical' (sha IS main HEAD) both mean sha is an ancestor of main.
    """
    qs = event.get("queryStringParameters") or {}
    owner = (qs.get("owner") or "").strip()
    repo = (qs.get("repo") or "").strip()
    sha = (qs.get("sha") or "").strip()

    if not owner or not repo or not sha:
        return _error(400, "Required query params: owner, repo, sha")
    if not re.match(r"^[0-9a-f]{40}$", sha.lower()):
        return _response(200, {"valid": False, "sha": sha, "reason": "sha_not_40_hex"})

    full_repo = f"{owner}/{repo}"
    if not _repo_accepted(full_repo, "read"):
        return _error(403, f"Repository not allowed: {full_repo}")

    token = _get_installation_token([repo], {"contents": "read"})
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/compare/{sha}...main"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
            compare_status = data.get("status", "")
            is_ancestor = compare_status in ("ahead", "identical")
            return _response(200, {
                "valid": is_ancestor,
                "sha": sha,
                "status": compare_status,
                "reason": "" if is_ancestor else f"not_ancestor_of_main:{compare_status or 'unknown'}",
            })
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 422):
            return _response(200, {"valid": False, "sha": sha, "reason": "compare_not_found"})
        body = exc.read().decode("utf-8", errors="replace")[:500]
        logger.error("GitHub compare-main API error %s: %s", exc.code, body)
        return _error(502, f"GitHub API error ({exc.code})")


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------


def _list_installation_repos() -> List[str]:
    """The ONE call site of the listing scope (ENC-TSK-T98): metadata read on every repository the
    installation covers. The token is minted, used for the page walk and dropped inside this
    function: it is not cached, returned or logged. Only the names leave."""
    token = get_installation_token(_GITHUB_APP_CONFIG, scope=LIST_INSTALLATION_SCOPE)
    return installation_repos.list_installation_repos(GITHUB_API_BASE, code_snapshot.UrllibTransport(), token)


def _handle_installation_repos(event: Dict, claims: Dict) -> Dict:
    """GET /api/v1/github/code/installation-repos (ENC-TSK-T98). The work is in installation_repos.py."""
    status, payload = installation_repos.handle(claims, list_repos=_list_installation_repos)
    return _response(status, payload)


def _handle_code_snapshot(event: Dict, claims: Dict, context: Any) -> Dict:
    """POST /api/v1/github/code/snapshot (ENC-TSK-T64-0C). The work is in code_snapshot.py."""
    remaining = getattr(context, "get_remaining_time_in_millis", None)
    budget = max(1.0, remaining() / 1000.0 - 4.0) if callable(remaining) else None
    status, payload = code_snapshot.handle(
        _parse_body(event),
        claims,
        mint=_get_installation_token,
        env=os.environ,
        code_repos=_code_repos,  # the one import of the registry module, shared with the webhook set (T64-0B)
        budget_seconds=budget,
    )
    return _response(status, payload)


_DESK_ROUTES = (
    ("/github/pr/status", "pr_status"),
    ("/github/pr/list", "pr_list"),
    ("/github/ci/failure", "ci_failure"),
    ("/github/deploy/status", "deploy_status"),
    ("/github/run/jobs", "run_jobs"),  # ENC-TSK-T66-0R
    ("/github/run/list", "run_list"),
    ("/github/deploy/lambda", "lambda_deploy"),  # ENC-TSK-T66-0P
)


def _handle_desk_read(route: str, event: Dict, claims: Dict, context: Any) -> Dict:
    """GET /api/v1/github/{pr/status,pr/list,ci/failure,deploy/status} (ENC-TSK-T65-0A). The work is in
    desk_reads.py. One token per request, pull_requests read and actions read on the one repo it names,
    minted after the registry check."""
    remaining = getattr(context, "get_remaining_time_in_millis", None)
    budget = max(1.0, remaining() / 1000.0 - 4.0) if callable(remaining) else None
    status, payload = desk_reads.handle(
        route,
        event.get("queryStringParameters") or {},
        claims,
        mint=lambda bare: _get_installation_token([bare], desk_reads.DESK_READ_PERMISSIONS),
        registry=_load_registry(),
        code_repos=_code_repos,
        gate_repo=GATE_REPO,
        transport=code_snapshot.UrllibTransport(),
        api_base=GITHUB_API_BASE,
        budget_seconds=budget,
    )
    return _response(status, payload)


def _write_origins() -> set:
    """Origins that may write on a cookie session (ENC-TSK-U19)."""
    return cookie_write_guard.allowed_origins(
        CORS_ORIGIN, os.environ.get("CORS_ORIGIN"), os.environ.get("APP_BASE_URL"),
        os.environ.get("HUB_SHELL_ORIGINS"))


def _cookie_write_refusal(event: Dict) -> Optional[Dict]:
    """ENC-TSK-U19 / ENC-ISS-963: refuse a cross-site forged write on the session cookie, or None."""
    method = _path_method(event)[0]
    refused = cookie_write_guard.check(method, event.get("headers"), _write_origins(), True)
    if refused is None:
        return None
    status, reason, message = refused
    logger.warning("cookie write refused method=%s reason=%s", method, reason)
    return _error(status, message, reason=reason, code="INVALID_INPUT" if status == 415 else "PERMISSION_DENIED")


def lambda_handler(event: Dict, context: Any) -> Dict:
    method, path = _path_method(event)

    # CORS preflight
    if method == "OPTIONS":
        return {"statusCode": 204, "headers": _cors_headers(), "body": ""}

    # Webhook endpoint — uses HMAC signature, NOT Cognito/internal-key auth
    if method == "POST" and "/github/webhook" in path:
        return _handle_webhook(event)

    # Authenticate (all other routes)
    claims, auth_err = _authenticate(event)
    if auth_err:
        return auth_err

    # ENC-TSK-U19: anything that is not the internal key was authenticated from the cookie.
    if (claims or {}).get("auth_mode") != "internal-key":
        refused = _cookie_write_refusal(event)
        if refused:
            return refused

    # Route
    if method == "POST" and "/github/projects/sync" in path:
        return _handle_sync_to_project(event, claims)
    elif method == "GET" and "/github/projects" in path:
        return _handle_list_projects(event, claims)
    elif method == "GET" and "/github/commits/compare-main" in path:
        return _handle_compare_main(event, claims)
    elif method == "GET" and "/github/commits/validate" in path:
        return _handle_validate_commit(event, claims)
    elif method == "GET" and "/github/code/installation-repos" in path:
        return _handle_installation_repos(event, claims)
    elif method == "POST" and "/github/code/snapshot" in path:
        return _handle_code_snapshot(event, claims, context)
    elif method == "GET" and any(frag in path for frag, _ in _DESK_ROUTES):
        route = next(name for frag, name in _DESK_ROUTES if frag in path)
        return _handle_desk_read(route, event, claims, context)
    elif method == "POST" and "/github/issues" in path:
        return _handle_create_issue(event, claims)
    elif method == "POST" and "/github/deploy/gamma-success/" in path:
        # ENC-TSK-F54: advance DPL pending_approval -> awaiting_prod_approval.
        return _handle_gamma_success(event, claims)
    else:
        return _error(404, f"Route not found: {method} {path}")
