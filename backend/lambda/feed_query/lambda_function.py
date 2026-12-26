"""feed_query/lambda_function.py

Lambda API for Enceladus feed read and subscription lifecycle.

Routes (via API Gateway proxy):
    GET     /api/v1/feed
    GET     /api/v1/feed/corpus
    GET     /api/v1/feed/delta
    GET     /api/v1/feed/plan-scope
    POST    /api/v1/feed/plan-scope
    POST    /api/v1/feed/refresh
    POST    /api/v1/feed/subscriptions
    GET     /api/v1/feed/subscriptions/{subscriptionId}
    DELETE  /api/v1/feed/subscriptions/{subscriptionId}
    OPTIONS /api/v1/feed*

Auth:
    Reads the `enceladus_id_token` cookie from the Cookie header.
    Validates the JWT using Cognito JWKS (RS256, cached module-level).

Environment variables:
    COGNITO_USER_POOL_ID      default: ""
    COGNITO_CLIENT_ID         default: ""
    DYNAMODB_TABLE            default: devops-project-tracker
    SUBSCRIPTIONS_TABLE       default: feed-subscriptions
    COORDINATION_TABLE        default: coordination-requests
    DYNAMODB_REGION           default: us-west-2
    PROJECTS_TABLE            default: projects
    DOCUMENTS_TABLE           default: documents
    GRAPH_QUERY_API_FUNCTION  default: "" (unset disables the OpenSearch tier,
                              ENC-TSK-M39 -- full refresh falls back to the DDB
                              fan-out unconditionally, e.g. on prod where
                              graph_query_api has no OpenSearch/VPC access)
"""

from __future__ import annotations

import base64
import binascii
import concurrent.futures
import datetime as dt
import json
import logging
import os
import re
import sys
import random
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple
import urllib.request

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ReadTimeoutError,
)

try:  # ENC-TSK-U19: vendored to the function root by .build_extras
    import cookie_write_guard
except ImportError:  # repo checkout: the one source lives beside coordination_api
    sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "coordination_api"))
    import cookie_write_guard

import corpus as feed_corpus
import delta as feed_delta
import feed_page
import plan_scope as feed_plan_scope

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

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DYNAMODB_TABLE = os.environ.get("DYNAMODB_TABLE", "devops-project-tracker")
SUBSCRIPTIONS_TABLE = os.environ.get("SUBSCRIPTIONS_TABLE", "feed-subscriptions")
COORDINATION_TABLE = os.environ.get("COORDINATION_TABLE", "coordination-requests")
DYNAMODB_REGION = os.environ.get("DYNAMODB_REGION", "us-west-2")
PROJECTS_TABLE = os.environ.get("PROJECTS_TABLE", "projects")
DOCUMENTS_TABLE = os.environ.get("DOCUMENTS_TABLE", "documents")
COGNITO_USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "")
COGNITO_CLIENT_ID = os.environ.get("COGNITO_CLIENT_ID", "")
FEED_PUBLISHER_FUNCTION = os.environ.get("FEED_PUBLISHER_FUNCTION", "devops-feed-publisher")
# ENC-TSK-M39: graph_query_api is already VPC-attached with OpenSearch access;
# feed_query invokes it as a selection-tier proxy instead of joining the VPC
# itself. Empty/unset means the OpenSearch tier is unavailable (e.g. prod).
GRAPH_QUERY_API_FUNCTION = os.environ.get("GRAPH_QUERY_API_FUNCTION", "")
OPENSEARCH_TIER_INVOKE_TIMEOUT_S = 5
CORS_ORIGIN = "https://enceladus.jreese.net"
FEED_CACHE_CONTROL = "max-age=0, s-maxage=300, must-revalidate"
INCREMENTAL_LOOKBACK_SECONDS = 10

CLOSED_ITEM_MAX_AGE_DAYS = 365
MAX_SCOPE_RECORD_IDS = 500
MAX_SCOPE_STATUSES = 20
MAX_DURATION_MINUTES = 10080
DEFAULT_DURATION_MINUTES = 60
VALID_RECORD_TYPES = {"task", "issue", "feature", "lesson", "plan", "recipe", "recipe_run"}
VALID_DELIVERY_MODES = {"poll", "push"}

_CLOSED_STATUSES = {"closed", "complete", "completed"}

# Status normalisation mappings
_STATUS_TASK = {
    "open", "closed", "in_progress", "planned",
    "coding_complete", "committed", "pushed", "pr",
    "merged_main", "deploy_init", "deploy_success",
    "coding_updates", "deployed",
    "superseded",  # ENC-TSK-V20: terminal; before this it went out as "open"
}
_STATUS_ISSUE = {"open", "in_progress", "closed", "superseded"}  # superseded: ENC-TSK-V20, as for tasks
_STATUS_FEATURE = {"planned", "in_progress", "completed", "closed", "production", "deprecated"}
_VALID_PRIORITIES = {"P0", "P1", "P2", "P3"}
_VALID_SEVERITIES = {"low", "medium", "high", "critical"}

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ---------------------------------------------------------------------------
# Module-level caches
# ---------------------------------------------------------------------------

_jwks_cache: Dict[str, Any] = {}
_jwks_fetched_at: float = 0.0
_JWKS_TTL = 3600.0

_project_cache: Optional[List[Dict[str, str]]] = None
_project_cache_at: float = 0.0
_PROJECT_CACHE_TTL = 300.0

_corpus_cache_entries: Optional[List[Dict[str, Any]]] = None
_corpus_cache_at: float = 0.0
_document_cache_items: Optional[List[Dict[str, Any]]] = None
_document_cache_at: float = 0.0
_CORPUS_CACHE_TTL = 30.0

_ddb = None


def _get_ddb():
    global _ddb
    if _ddb is None:
        _ddb = boto3.client(
            "dynamodb",
            region_name=DYNAMODB_REGION,
            # ENC-TSK-M36: botocore's default max_pool_connections is 10 --
            # with _fan_out_by_project running _MAX_PROJECT_FANOUT_WORKERS
            # (24) threads against this SAME shared client, anything beyond
            # 10 concurrent Query calls would silently queue for a free
            # pooled connection, capping real concurrency at 10 regardless of
            # thread count. Sized to stay >= the fan-out width.
            config=Config(
                retries={"max_attempts": 3, "mode": "standard"},
                max_pool_connections=32,
            ),
        )
    return _ddb


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _now_z() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unix_now() -> int:
    return int(time.time())


def _parse_iso8601(raw: str) -> Optional[dt.datetime]:
    if not raw:
        return None
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _to_iso8601_z(ts: dt.datetime) -> str:
    """Format timestamp in canonical UTC Zulu form (second precision)."""
    return ts.astimezone(dt.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _json_body(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = event.get("body")
    if raw in (None, ""):
        return {}
    if not isinstance(raw, str):
        raise ValueError("JSON body must be a string")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON body: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object")
    return parsed


# ---------------------------------------------------------------------------
# Auth (same Cognito pattern as existing Lambdas)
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
        return jwt.decode(
            token,
            pub_key,
            algorithms=["RS256"],
            audience=COGNITO_CLIENT_ID,
            options={"verify_exp": True},
        )
    except jwt.ExpiredSignatureError:
        raise ValueError("Token has expired. Please sign in again.")
    except jwt.InvalidAudienceError:
        raise ValueError("Token audience mismatch.")
    except jwt.PyJWTError as exc:
        raise ValueError(f"Token validation failed: {exc}") from exc


def _extract_token(event: Dict[str, Any]) -> Optional[str]:
    headers = event.get("headers") or {}
    cookie_header = headers.get("cookie") or headers.get("Cookie") or ""
    for part in cookie_header.split(";"):
        part = part.strip()
        if part.startswith("enceladus_id_token="):
            return part[len("enceladus_id_token=") :]

    event_cookies = event.get("cookies") or []
    if isinstance(event_cookies, list):
        for part in event_cookies:
            if isinstance(part, str) and part.startswith("enceladus_id_token="):
                return part[len("enceladus_id_token=") :]
    return None


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------


def _cors_headers() -> Dict[str, str]:
    return {
        "Access-Control-Allow-Origin": CORS_ORIGIN,
        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Cookie",
        "Access-Control-Allow-Credentials": "true",
    }


def _response(status_code: int, body: Any) -> Dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {**_cors_headers(), "Content-Type": "application/json", "Cache-Control": FEED_CACHE_CONTROL},
        "body": json.dumps(body),
    }


def _error(status_code: int, message: str, **extra: Any) -> Dict[str, Any]:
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
    retryable = bool(extra.pop("retryable", status_code >= 500 or code in {"SUBSCRIPTION_EXPIRED"}))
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


# ---------------------------------------------------------------------------
# DynamoDB helpers
# ---------------------------------------------------------------------------


def _ddb_attr(item: Dict[str, Any], key: str) -> Dict[str, Any]:
    """Safely extract a DynamoDB attribute wrapper dict from ``item[key]``.

    DynamoDB attributes are normally stored as type-tagged dicts like
    ``{"S": "foo"}``. This helper handles three edge cases that broke
    feed_query on 2026-04-07 (ENC-TSK-C31):

    * the attribute is missing: returns ``{}``
    * the attribute is stored as Python ``None``: returns ``{}`` (prior code
      did ``item.get(key, {})`` which returns ``None`` when the key exists
      with value ``None``, then crashed on ``.get("S", ...)``)
    * the attribute is stored as something that is not a dict: returns ``{}``
    """
    attr = item.get(key)
    if isinstance(attr, dict):
        return attr
    return {}


def _ddb_str(item: Dict[str, Any], key: str, default: str = "") -> str:
    v = _ddb_attr(item, key).get("S", default)
    return v if isinstance(v, str) else default


def _ddb_int(item: Dict[str, Any], key: str, default: int = 0) -> int:
    try:
        return int(_ddb_attr(item, key).get("N", str(default)))
    except (ValueError, TypeError):
        return default


def _ddb_float(item: Dict[str, Any], key: str, default: float = 0.0) -> float:
    try:
        return float(_ddb_attr(item, key).get("N", str(default)))
    except (ValueError, TypeError):
        return default


def _ddb_bool(item: Dict[str, Any], key: str, default: bool = False) -> bool:
    """Extract a boolean from a DynamoDB item, handling both BOOL and string types."""
    attr = _ddb_attr(item, key)
    if "BOOL" in attr:
        return bool(attr["BOOL"])
    if "S" in attr:
        s = attr["S"]
        return isinstance(s, str) and s.lower() in ("true", "1", "yes", "on")
    return default


def _ddb_str_list_lenient(item: Dict[str, Any], key: str) -> List[str]:
    """ENC-TSK-P60 (ENC-ISS-714): read a list attribute, tolerating the
    string-typed anomaly. A DynamoDB S value is coerced to a one-element list
    and logged with the item id so the offending record is identifiable."""
    attr = _ddb_attr(item, key)
    if "S" in attr:
        raw = str(attr.get("S") or "").strip()
        if raw:
            logger.warning(
                "feed_query: item %s field %s stored as DynamoDB S (%r) — coerced to one-element list (ENC-ISS-714)",
                _ddb_str(item, "item_id"),
                key,
                raw,
            )
            return [raw]
        return []
    return _ddb_str_set(item, key)


def _ddb_str_set(item: Dict[str, Any], key: str) -> List[str]:
    attr = _ddb_attr(item, key)
    ss = attr.get("SS")
    if isinstance(ss, list):
        return sorted(str(v) for v in ss if str(v).strip())
    raw_list = attr.get("L")
    if isinstance(raw_list, list):
        values: List[str] = []
        for entry in raw_list:
            if isinstance(entry, dict) and "S" in entry:
                text = str(entry["S"]).strip()
                if text:
                    values.append(text)
        return values
    return []


MAX_HISTORY_ENTRIES = 10

# Per-type caps on full-refresh response (ENC-TSK-C34). The full /api/v1/feed
# response is a single synchronous Lambda payload and must fit under the AWS
# Lambda 6 MB sync response limit. With history entries populated per-record
# (ENC-TSK-C01), the pre-cap response exceeded that limit and produced the
# opaque {"message":"Internal Server Error"} that broke PWA plan + lesson
# rendering. The rows this cap applies to are the minimal 5-field snapshot
# projection (_handle_snapshot._rows), not full record bodies, so headroom
# under the 6 MB limit is large.
#
# ENC-TSK-M36: these caps are applied PER ACTIVE PROJECT (see
# _query_all_records), not globally across every project sharing this table
# -- a global cap meant one recently-active project could crowd out another
# project's entire issue/feature/lesson/plan representation in the snapshot.
# Worst case with N active projects is now N x (100 + 10*4) rows; at ~150
# bytes/row that's comfortably inside the 6 MB limit even for a few dozen
# projects, and the frontend already caps the visible feed list at 50 items
# post-fetch (frontend/ui-v2/src/api/feeds.ts::fetchFeedSnapshot).
MAX_TASKS_FULL_REFRESH = 100
MAX_ISSUES_FULL_REFRESH = 10
MAX_FEATURES_FULL_REFRESH = 10
MAX_LESSONS_FULL_REFRESH = 10
MAX_PLANS_FULL_REFRESH = 10

# ENC-TSK-M74: global cap on the bare GET /api/v1/feed full-refresh page. The
# per-type caps above are applied PER ACTIVE PROJECT, so the merged page still
# grew to ~919 records across projects -- the measured dominant term in feed p95
# (hydration + multi-MB serialization on a 256MB Lambda). This caps the merged
# page to the N most-recently-updated records TOTAL and returns a continuation
# cursor (feed_page.apply_page_cap) reusing the corpus next_cursor contract. No
# consumer reads 919 records in a feed view; full corpus stays available via the
# already-paginated /api/v1/feed/corpus SWR path.
MAX_FEED_PAGE_RECORDS = 75


def _cap_by_updated_at(records: List[Dict[str, Any]], cap: int) -> List[Dict[str, Any]]:
    """Return the ``cap`` most-recently-updated records.

    Sort key is the ``updated_at`` ISO-8601 string descending; records with a
    missing or empty ``updated_at`` sort last so they are the first to be
    dropped when the cap is exceeded. If ``records`` is already at or below
    ``cap`` it is returned unchanged.
    """
    if cap <= 0 or len(records) <= cap:
        return records
    # Pair records with a sort key that naturally places empties at the end.
    def _sort_key(r: Dict[str, Any]) -> str:
        v = r.get("updated_at")
        return v if isinstance(v, str) and v else ""
    # Sort descending; Python's sort is stable so ties preserve original order.
    ordered = sorted(records, key=_sort_key, reverse=True)
    return ordered[:cap]


def _ddb_history(item: Dict[str, Any], key: str = "history") -> List[Dict[str, str]]:
    """Extract history entries from a DynamoDB item, capped at MAX_HISTORY_ENTRIES.

    Returns a list of {timestamp, status, description} dicts matching the
    HistoryEntry TypeScript interface consumed by the PWA HistoryFeed component.
    Only the most recent entries are returned when the list exceeds the cap.

    Hardened against any unexpected input shape: attribute stored as None,
    malformed L list, non-dict or M=None entries, and nested values that are
    not the expected {'S': ...} wire format. Any single bad entry is skipped;
    any uncaught failure returns [] rather than crashing the caller.
    """
    try:
        # _ddb_attr coerces missing / None / non-dict attribute to {}.
        attr = _ddb_attr(item, key)
        raw_list = attr.get("L")
        if not isinstance(raw_list, list):
            return []
        entries: List[Dict[str, str]] = []
        for entry in raw_list:
            try:
                if not isinstance(entry, dict):
                    continue
                m = entry.get("M")
                if not isinstance(m, dict):
                    continue

                def _s(field: str) -> str:
                    node = m.get(field)
                    if not isinstance(node, dict):
                        return ""
                    v = node.get("S", "")
                    return v if isinstance(v, str) else ""

                entries.append({
                    "timestamp": _s("timestamp"),
                    "status": _s("status"),
                    "description": _s("description"),
                })
            except Exception as entry_exc:  # noqa: BLE001
                logger.warning(
                    "_ddb_history: skipping malformed entry in item_id=%s: %s",
                    _ddb_str(item, "item_id") or "?",
                    entry_exc,
                )
                continue
        if len(entries) > MAX_HISTORY_ENTRIES:
            entries = entries[-MAX_HISTORY_ENTRIES:]
        return entries
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "_ddb_history: unexpected failure for item_id=%s: %s",
            _ddb_str(item, "item_id") or "?",
            exc,
        )
        return []


def _ddb_list_of_maps(item: Dict[str, Any], key: str) -> List[Dict[str, Any]]:
    """Extract a list of maps from a DynamoDB item (L type containing M types).

    Handles nested S, N, BOOL, and L-of-S values within each map entry.
    Used for structured attributes like acceptance_criteria and evidence.
    """
    attr = _ddb_attr(item, key)
    raw_list = attr.get("L")
    if not isinstance(raw_list, list):
        return []
    result: List[Dict[str, Any]] = []
    for entry in raw_list:
        if not isinstance(entry, dict) or "M" not in entry:
            continue
        m = entry["M"]
        if not isinstance(m, dict):
            continue
        obj: Dict[str, Any] = {}
        for k, v in m.items():
            if "S" in v:
                obj[k] = v["S"]
            elif "N" in v:
                try:
                    obj[k] = int(v["N"])
                except (ValueError, TypeError):
                    obj[k] = v["N"]
            elif "BOOL" in v:
                obj[k] = bool(v["BOOL"])
            elif "L" in v:
                obj[k] = [
                    sub.get("S", "") for sub in v["L"]
                    if isinstance(sub, dict) and "S" in sub
                ]
        result.append(obj)
    return result


# ---------------------------------------------------------------------------
# Project discovery
# ---------------------------------------------------------------------------


def _get_active_projects() -> List[Dict[str, str]]:
    """Fetch active projects from the projects table (cached 5 min)."""
    global _project_cache, _project_cache_at
    now = time.time()
    if _project_cache is not None and (now - _project_cache_at) < _PROJECT_CACHE_TTL:
        return _project_cache

    ddb = _get_ddb()
    try:
        # ENC-TSK-T46: the prefix rides along so POST /feed/plan-scope can key a bare record id (ENC-TSK-1 -> enceladus)
        # without a tracker read. "#pfx" because the attribute name is not used bare in any other expression here.
        resp = ddb.scan(
            TableName=PROJECTS_TABLE,
            ProjectionExpression="project_id, #pfx",
            ExpressionAttributeNames={"#pfx": "prefix"},
        )
        projects = []
        for item in resp.get("Items", []):
            if "project_id" not in item:
                continue
            project: Dict[str, str] = {"project_id": item["project_id"]["S"]}
            prefix = str((item.get("prefix") or {}).get("S") or "").strip().upper()
            if prefix:
                project["prefix"] = prefix
            projects.append(project)
        _project_cache = projects
        _project_cache_at = now
        return projects
    except Exception as exc:
        logger.warning("Failed to scan projects table: %s", exc)
        return _project_cache or []


# ---------------------------------------------------------------------------
# Subscription helpers (DVP-TSK-254)
# ---------------------------------------------------------------------------


def _new_subscription_id() -> str:
    return f"SUB-{uuid.uuid4().hex[:12].upper()}"


def _collect_coordination_record_ids(coordination_request_id: str) -> List[str]:
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=COORDINATION_TABLE,
            Key={"request_id": {"S": coordination_request_id}},
            ConsistentRead=True,
        )
    except (BotoCoreError, ClientError):
        return []

    item = resp.get("Item") or {}
    if not item:
        return []

    out: List[str] = []
    feature_id = _ddb_str(item, "feature_id")
    if feature_id:
        out.append(feature_id)
    out.extend(_ddb_str_set(item, "task_ids"))
    out.extend(_ddb_str_set(item, "issue_ids"))

    seen = set()
    uniq: List[str] = []
    for rid in out:
        normalized = str(rid).strip().upper()
        if not normalized or normalized in seen:
            continue
        uniq.append(normalized)
        seen.add(normalized)
    return uniq


def _normalize_scope(scope: Any, coordination_request_id: Optional[str]) -> Dict[str, Any]:
    if scope in (None, {}):
        scope = {}
    if not isinstance(scope, dict):
        raise ValueError("'scope' must be an object")

    project_id = str(scope.get("project_id") or "").strip()

    raw_record_ids = scope.get("record_ids") or []
    if not isinstance(raw_record_ids, list):
        raise ValueError("'scope.record_ids' must be an array")

    record_ids: List[str] = []
    seen_ids = set()
    for rid in raw_record_ids[:MAX_SCOPE_RECORD_IDS]:
        normalized = str(rid).strip().upper()
        if not normalized or normalized in seen_ids:
            continue
        record_ids.append(normalized)
        seen_ids.add(normalized)

    if coordination_request_id:
        for rid in _collect_coordination_record_ids(coordination_request_id):
            if rid not in seen_ids:
                record_ids.append(rid)
                seen_ids.add(rid)

    raw_record_types = scope.get("record_types") or []
    if not isinstance(raw_record_types, list):
        raise ValueError("'scope.record_types' must be an array")

    record_types: List[str] = []
    for rtype in raw_record_types:
        normalized = str(rtype).strip().lower()
        if normalized in VALID_RECORD_TYPES and normalized not in record_types:
            record_types.append(normalized)

    filters = scope.get("filters") or {}
    if not isinstance(filters, dict):
        raise ValueError("'scope.filters' must be an object")

    raw_statuses = filters.get("status") or []
    if not isinstance(raw_statuses, list):
        raise ValueError("'scope.filters.status' must be an array")

    statuses: List[str] = []
    for status in raw_statuses[:MAX_SCOPE_STATUSES]:
        normalized = str(status).strip().replace("-", "_").lower()
        if normalized and normalized not in statuses:
            statuses.append(normalized)

    updated_since = str(filters.get("updated_since") or "").strip()
    if updated_since and _parse_iso8601(updated_since) is None:
        raise ValueError("'scope.filters.updated_since' must be ISO-8601 UTC")

    return {
        "project_id": project_id or None,
        "record_ids": record_ids,
        "record_types": record_types,
        "filters": {
            "status": statuses,
            "updated_since": updated_since or None,
        },
    }


def _deserialize_subscription(item: Dict[str, Any]) -> Dict[str, Any]:
    scope_raw = _ddb_str(item, "scope_json", "{}")
    push_raw = _ddb_str(item, "push_config_json", "{}")
    try:
        scope = json.loads(scope_raw) if scope_raw else {}
    except json.JSONDecodeError:
        scope = {}
    try:
        push_config = json.loads(push_raw) if push_raw else {}
    except json.JSONDecodeError:
        push_config = {}

    return {
        "subscription_id": _ddb_str(item, "subscription_id"),
        "state": _ddb_str(item, "state", "active"),
        "requestor_id": _ddb_str(item, "requestor_id"),
        "scope": scope,
        "duration_minutes": _ddb_int(item, "duration_minutes", DEFAULT_DURATION_MINUTES),
        "delivery_mode": _ddb_str(item, "delivery_mode", "poll"),
        "push_config": push_config,
        "coordination_request_id": _ddb_str(item, "coordination_request_id") or None,
        "created_at": _ddb_str(item, "created_at") or None,
        "activated_at": _ddb_str(item, "activated_at") or None,
        "updated_at": _ddb_str(item, "updated_at") or None,
        "expires_at": _ddb_str(item, "expires_at") or None,
        "expires_epoch": _ddb_int(item, "expires_epoch"),
        "cancelled_at": _ddb_str(item, "cancelled_at") or None,
        "created_by": _ddb_str(item, "created_by") or None,
    }


def _subscription_public(sub: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "subscription_id": sub.get("subscription_id"),
        "state": sub.get("state"),
        "scope": sub.get("scope") or {},
        "duration_minutes": sub.get("duration_minutes"),
        "delivery_mode": sub.get("delivery_mode"),
        "coordination_request_id": sub.get("coordination_request_id"),
        "created_at": sub.get("created_at"),
        "activated_at": sub.get("activated_at"),
        "updated_at": sub.get("updated_at"),
        "expires_at": sub.get("expires_at"),
        "cancelled_at": sub.get("cancelled_at"),
    }


def _expire_subscription_if_needed(sub: Dict[str, Any]) -> Dict[str, Any]:
    if sub.get("state") != "active":
        return sub

    expires_epoch = int(sub.get("expires_epoch") or 0)
    if expires_epoch <= _unix_now():
        ddb = _get_ddb()
        now = _now_z()
        try:
            ddb.update_item(
                TableName=SUBSCRIPTIONS_TABLE,
                Key={"subscription_id": {"S": sub["subscription_id"]}},
                UpdateExpression="SET #state = :expired, updated_at = :ts",
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues={
                    ":expired": {"S": "expired"},
                    ":ts": {"S": now},
                },
            )
        except Exception:
            pass
        sub = {**sub, "state": "expired", "updated_at": now}
    return sub


def _get_subscription(subscription_id: str) -> Optional[Dict[str, Any]]:
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=SUBSCRIPTIONS_TABLE,
            Key={"subscription_id": {"S": subscription_id}},
            ConsistentRead=True,
        )
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"Failed reading subscription: {exc}") from exc

    item = resp.get("Item")
    if not item:
        return None

    return _expire_subscription_if_needed(_deserialize_subscription(item))


def _create_subscription(body: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    requestor_id = str(body.get("requestor_id") or "").strip()
    if not requestor_id:
        requestor_id = str(claims.get("sub") or claims.get("email") or "").strip()
    if not requestor_id:
        raise ValueError("'requestor_id' is required")

    coordination_request_id = str(body.get("coordination_request_id") or "").strip() or None

    scope = _normalize_scope(body.get("scope"), coordination_request_id)

    duration_raw = body.get("duration_minutes", DEFAULT_DURATION_MINUTES)
    try:
        duration_minutes = int(duration_raw)
    except (ValueError, TypeError) as exc:
        raise ValueError("'duration_minutes' must be an integer") from exc
    if duration_minutes < 1 or duration_minutes > MAX_DURATION_MINUTES:
        raise ValueError(f"'duration_minutes' must be in range 1..{MAX_DURATION_MINUTES}")

    delivery_mode = str(body.get("delivery_mode") or "poll").strip().lower()
    if delivery_mode not in VALID_DELIVERY_MODES:
        raise ValueError("'delivery_mode' must be 'poll' or 'push'")

    push_config = body.get("push_config") or {}
    if not isinstance(push_config, dict):
        raise ValueError("'push_config' must be an object")

    now_epoch = _unix_now()
    created_at = _now_z()
    expires_epoch = now_epoch + duration_minutes * 60
    expires_at = dt.datetime.fromtimestamp(expires_epoch, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    subscription_id = _new_subscription_id()
    created_by = str(claims.get("email") or claims.get("sub") or "unknown")

    ddb_item: Dict[str, Any] = {
        "subscription_id": {"S": subscription_id},
        "state": {"S": "active"},
        "requestor_id": {"S": requestor_id},
        "scope_json": {"S": json.dumps(scope, separators=(",", ":"), sort_keys=True)},
        "duration_minutes": {"N": str(duration_minutes)},
        "delivery_mode": {"S": delivery_mode},
        "push_config_json": {"S": json.dumps(push_config, separators=(",", ":"), sort_keys=True)},
        "created_at": {"S": created_at},
        "activated_at": {"S": created_at},
        "updated_at": {"S": created_at},
        "expires_at": {"S": expires_at},
        "expires_epoch": {"N": str(expires_epoch)},
        "created_by": {"S": created_by},
    }
    if coordination_request_id:
        ddb_item["coordination_request_id"] = {"S": coordination_request_id}

    ddb = _get_ddb()
    try:
        ddb.put_item(
            TableName=SUBSCRIPTIONS_TABLE,
            Item=ddb_item,
            ConditionExpression="attribute_not_exists(subscription_id)",
        )
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"Failed creating subscription: {exc}") from exc

    return {
        "subscription_id": subscription_id,
        "state": "active",
        "requestor_id": requestor_id,
        "scope": scope,
        "duration_minutes": duration_minutes,
        "delivery_mode": delivery_mode,
        "push_config": push_config,
        "coordination_request_id": coordination_request_id,
        "created_at": created_at,
        "activated_at": created_at,
        "updated_at": created_at,
        "expires_at": expires_at,
        "expires_epoch": expires_epoch,
        "created_by": created_by,
    }


def _cancel_subscription(subscription_id: str) -> Optional[Dict[str, Any]]:
    ddb = _get_ddb()
    now = _now_z()
    try:
        ddb.update_item(
            TableName=SUBSCRIPTIONS_TABLE,
            Key={"subscription_id": {"S": subscription_id}},
            ConditionExpression="attribute_exists(subscription_id)",
            UpdateExpression="SET #state = :cancelled, cancelled_at = :ts, updated_at = :ts",
            ExpressionAttributeNames={"#state": "state"},
            ExpressionAttributeValues={
                ":cancelled": {"S": "cancelled"},
                ":ts": {"S": now},
            },
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        return None
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"Failed cancelling subscription: {exc}") from exc

    return _get_subscription(subscription_id)


def _apply_subscription_scope(
    tasks: List[Dict[str, Any]],
    issues: List[Dict[str, Any]],
    features: List[Dict[str, Any]],
    lessons: List[Dict[str, Any]],
    plans: List[Dict[str, Any]],
    subscription: Dict[str, Any],
) -> Tuple[
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    int,
]:
    scope = subscription.get("scope") or {}
    scope_project_id = str(scope.get("project_id") or "").strip()

    scope_record_ids = {
        str(r).strip().upper()
        for r in (scope.get("record_ids") or [])
        if str(r).strip()
    }

    raw_record_types = scope.get("record_types") or []
    scope_record_types = {
        str(r).strip().lower()
        for r in raw_record_types
        if str(r).strip().lower() in VALID_RECORD_TYPES
    }

    filters = scope.get("filters") or {}
    status_filters = {
        str(s).strip().replace("-", "_").lower()
        for s in (filters.get("status") or [])
        if str(s).strip()
    }
    updated_since = _parse_iso8601(str(filters.get("updated_since") or ""))

    def keep_item(item: Dict[str, Any], item_id_key: str, record_type: str) -> bool:
        if scope_record_types and record_type not in scope_record_types:
            return False

        if scope_project_id and item.get("project_id") != scope_project_id:
            return False

        item_id = str(item.get(item_id_key) or "").strip().upper()
        if scope_record_ids and item_id not in scope_record_ids:
            return False

        if status_filters:
            status = str(item.get("status") or "").strip().replace("-", "_").lower()
            if status not in status_filters:
                return False

        if updated_since is not None:
            updated_at = _parse_iso8601(str(item.get("updated_at") or ""))
            if updated_at is None or updated_at < updated_since:
                return False

        return True

    scoped_tasks = [t for t in tasks if keep_item(t, "task_id", "task")]
    scoped_issues = [i for i in issues if keep_item(i, "issue_id", "issue")]
    scoped_features = [f for f in features if keep_item(f, "feature_id", "feature")]
    scoped_lessons = [l for l in lessons if keep_item(l, "lesson_id", "lesson")]
    scoped_plans = [p for p in plans if keep_item(p, "plan_id", "plan")]

    matched = (
        len(scoped_tasks)
        + len(scoped_issues)
        + len(scoped_features)
        + len(scoped_lessons)
        + len(scoped_plans)
    )
    return (
        scoped_tasks,
        scoped_issues,
        scoped_features,
        scoped_lessons,
        scoped_plans,
        matched,
    )


# ---------------------------------------------------------------------------
# Feed query + transform
# ---------------------------------------------------------------------------


def _normalize_status(raw: str, valid: set, default: str) -> str:
    """Normalise status values (e.g. 'in-progress' -> 'in_progress')."""
    s = raw.replace("-", "_").lower().strip()
    return s if s in valid else default


def _normalize_priority(raw: str) -> str:
    p = raw.upper().strip()
    return p if p in _VALID_PRIORITIES else "P3"


def _normalize_severity(raw: str) -> str:
    s = raw.lower().strip()
    return s if s in _VALID_SEVERITIES else "medium"


def _is_stale_closed(item: Dict[str, Any], cutoff: dt.datetime) -> bool:
    """Check if a DDB item is closed and older than the cutoff."""
    status = _ddb_str(item, "status").replace("-", "_").lower()
    if status not in _CLOSED_STATUSES:
        return False
    updated = _ddb_str(item, "updated_at")
    if not updated:
        return True
    parsed = _parse_iso8601(updated)
    if parsed is None:
        return True
    return parsed < cutoff


def _transform_task_from_ddb(item: Dict[str, Any], project_id: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "task_id": _ddb_str(item, "item_id"),
        "project_id": project_id,
        "title": _ddb_str(item, "title"),
        "description": "",
        "status": _normalize_status(_ddb_str(item, "status"), _STATUS_TASK, "open"),
        "priority": _normalize_priority(_ddb_str(item, "priority", "P3")),
        "assigned_to": _ddb_str(item, "assigned_to") or None,
        "related_feature_ids": _ddb_str_set(item, "related_feature_ids"),
        "related_task_ids": _ddb_str_set(item, "related_task_ids"),
        "related_issue_ids": _ddb_str_set(item, "related_issue_ids"),
        "checklist_total": _ddb_int(item, "checklist_total"),
        "checklist_done": _ddb_int(item, "checklist_done"),
        "checklist": [],
        "history": _ddb_history(item),
        "updated_at": _ddb_str(item, "updated_at") or None,
        "last_update_note": _ddb_str(item, "last_update_note") or None,
        "created_at": _ddb_str(item, "created_at") or None,
        "parent": _ddb_str(item, "parent") or None,
        "active_agent_session": _ddb_bool(item, "active_agent_session"),
        "active_agent_session_parent": _ddb_bool(item, "active_agent_session_parent"),
        "checkout_state": _ddb_str(item, "checkout_state") or None,
        "checked_out_by": _ddb_str(item, "checked_out_by") or None,
        "checked_out_at": _ddb_str(item, "checked_out_at") or None,
        "checked_in_by": _ddb_str(item, "checked_in_by") or None,
        "checked_in_at": _ddb_str(item, "checked_in_at") or None,
        "coordination": _ddb_bool(item, "coordination"),
        # Philosophy fields (ENC-FTR-017 / ENC-TSK-606)
        "category": _ddb_str(item, "category") or None,
        "intent": _ddb_str(item, "intent") or None,
        "acceptance_criteria": _ddb_str_set(item, "acceptance_criteria"),
        # Plan tree fields (ENC-ISS-139 / ENC-TSK-A57)
        "subtask_ids": _ddb_str_set(item, "subtask_ids"),
        "transition_type": _ddb_str(item, "transition_type") or None,
        # ENC-TSK-P60: component chips ride the corpus; lenient reader coerces
        # the string-typed anomaly instead of hiding it (ENC-ISS-714).
        "components": _ddb_str_list_lenient(item, "components"),
        # ENC-TSK-S97-0A (ENC-PLN-108 W2.1): optional wave field (W1.6, ENC-TSK-S96-0F); None until a task carries it.
        "wave": _ddb_str(item, "wave") or None,
    }
    session_id = _ddb_str(item, "active_agent_session_id")
    if session_id:
        result["active_agent_session_id"] = session_id
    return result


def _transform_issue_from_ddb(item: Dict[str, Any], project_id: str) -> Dict[str, Any]:
    return {
        "issue_id": _ddb_str(item, "item_id"),
        "project_id": project_id,
        "title": _ddb_str(item, "title"),
        "description": "",
        "status": _normalize_status(_ddb_str(item, "status"), _STATUS_ISSUE, "open"),
        "priority": _normalize_priority(_ddb_str(item, "priority", "P3")),
        "severity": _normalize_severity(_ddb_str(item, "severity", "medium")),
        "hypothesis": None,
        "related_feature_ids": _ddb_str_set(item, "related_feature_ids"),
        "related_task_ids": _ddb_str_set(item, "related_task_ids"),
        "related_issue_ids": _ddb_str_set(item, "related_issue_ids"),
        "history": _ddb_history(item),
        "updated_at": _ddb_str(item, "updated_at") or None,
        "last_update_note": _ddb_str(item, "last_update_note") or None,
        "created_at": _ddb_str(item, "created_at") or None,
        "parent": _ddb_str(item, "parent") or None,
        "coordination": _ddb_bool(item, "coordination"),
        # Philosophy fields (ENC-FTR-017 / ENC-TSK-606)
        "category": _ddb_str(item, "category") or None,
        "intent": _ddb_str(item, "intent") or None,
        "primary_task": _ddb_str(item, "primary_task") or None,
        "evidence": _ddb_list_of_maps(item, "evidence"),
    }


def _transform_feature_from_ddb(item: Dict[str, Any], project_id: str) -> Dict[str, Any]:
    return {
        "feature_id": _ddb_str(item, "item_id"),
        "project_id": project_id,
        "title": _ddb_str(item, "title"),
        "description": "",
        "status": _normalize_status(_ddb_str(item, "status"), _STATUS_FEATURE, "planned"),
        "owners": _ddb_str_set(item, "owners"),
        "success_metrics_count": _ddb_int(item, "success_metrics_count"),
        "success_metrics": [],
        "related_task_ids": _ddb_str_set(item, "related_task_ids"),
        "related_feature_ids": _ddb_str_set(item, "related_feature_ids"),
        "related_issue_ids": _ddb_str_set(item, "related_issue_ids"),
        "history": _ddb_history(item),
        "updated_at": _ddb_str(item, "updated_at") or None,
        "last_update_note": _ddb_str(item, "last_update_note") or None,
        "created_at": _ddb_str(item, "created_at") or None,
        "parent": _ddb_str(item, "parent") or None,
        "coordination": _ddb_bool(item, "coordination"),
        # Philosophy fields (ENC-FTR-017 / ENC-TSK-606)
        "category": _ddb_str(item, "category") or None,
        "intent": _ddb_str(item, "intent") or None,
        "user_story": _ddb_str(item, "user_story") or None,
        "primary_task": _ddb_str(item, "primary_task") or None,
        "acceptance_criteria": _ddb_list_of_maps(item, "acceptance_criteria"),
    }


_STATUS_LESSON = {"draft", "active", "graduated", "deprecated"}

# ENC-FTR-058: Plan record type
_STATUS_PLAN = {"drafted", "started", "complete", "incomplete"}


def _transform_plan_from_ddb(item: Dict[str, Any], project_id: str) -> Dict[str, Any]:
    return {
        "plan_id": _ddb_str(item, "item_id"),
        "project_id": project_id,
        "title": _ddb_str(item, "title"),
        "description": _ddb_str(item, "description") or "",
        "status": _normalize_status(_ddb_str(item, "status"), _STATUS_PLAN, "drafted"),
        "priority": _normalize_priority(_ddb_str(item, "priority", "P2")),
        "category": _ddb_str(item, "category") or None,
        "objectives_set": _ddb_str_set(item, "objectives_set"),
        "attached_documents": _ddb_str_set(item, "attached_documents"),
        "related_feature_id": _ddb_str(item, "related_feature_id") or None,
        "checkout_state": _ddb_str(item, "checkout_state") or None,
        "checked_out_by": _ddb_str(item, "checked_out_by") or None,
        "checked_out_at": _ddb_str(item, "checked_out_at") or None,
        "related_task_ids": _ddb_str_set(item, "related_task_ids"),
        "related_issue_ids": _ddb_str_set(item, "related_issue_ids"),
        "related_feature_ids": _ddb_str_set(item, "related_feature_ids"),
        "history": _ddb_history(item),
        "updated_at": _ddb_str(item, "updated_at") or None,
        "last_update_note": _ddb_str(item, "last_update_note") or None,
        "created_at": _ddb_str(item, "created_at") or None,
    }


def _ddb_map(item: Dict[str, Any], key: str) -> Dict[str, Any]:
    """Extract a DynamoDB Map attribute as a plain dict with N values as floats."""
    attr = _ddb_attr(item, key)
    m = attr.get("M", {})
    if not isinstance(m, dict):
        return {}
    result = {}
    for k, v in m.items():
        if not isinstance(v, dict):
            continue
        if "N" in v:
            try:
                result[k] = float(v["N"])
            except (ValueError, TypeError):
                continue
        elif "S" in v:
            result[k] = v["S"]
        elif "BOOL" in v:
            result[k] = v["BOOL"]
    return result


def _transform_lesson_from_ddb(item: Dict[str, Any], project_id: str) -> Dict[str, Any]:
    return {
        "lesson_id": _ddb_str(item, "item_id"),
        "project_id": project_id,
        "title": _ddb_str(item, "title"),
        "observation": _ddb_str(item, "observation"),
        "insight": _ddb_str(item, "insight"),
        "evidence_chain": _ddb_str_set(item, "evidence_chain"),
        "provenance": _ddb_str(item, "provenance"),
        "confidence": _ddb_float(item, "confidence"),
        "pillar_scores": _ddb_map(item, "pillar_scores"),
        "resonance_score": _ddb_float(item, "resonance_score"),
        "pillar_composite": _ddb_float(item, "pillar_composite"),
        "extensions": _ddb_list_of_maps(item, "extensions"),
        "category": _ddb_str(item, "category") or None,
        "status": _normalize_status(_ddb_str(item, "status"), _STATUS_LESSON, "active"),
        "lesson_version": _ddb_int(item, "lesson_version", 1),
        "analysis_reference": _ddb_str(item, "analysis_reference") or None,
        "governance_proposal": _ddb_str(item, "governance_proposal") or None,
        "related_task_ids": _ddb_str_set(item, "related_task_ids"),
        "related_issue_ids": _ddb_str_set(item, "related_issue_ids"),
        "related_feature_ids": _ddb_str_set(item, "related_feature_ids"),
        "history": _ddb_history(item),
        "updated_at": _ddb_str(item, "updated_at") or None,
        "last_update_note": _ddb_str(item, "last_update_note") or None,
        "created_at": _ddb_str(item, "created_at") or None,
    }


_TRANSFORM = {
    "task": _transform_task_from_ddb,
    "issue": _transform_issue_from_ddb,
    "feature": _transform_feature_from_ddb,
    "lesson": _transform_lesson_from_ddb,
    "plan": _transform_plan_from_ddb,
}


# ENC-TSK-M36: bound how many active projects are fanned out to concurrently.
# A plain constant rather than "len(projects)" unbounded, so an unexpectedly
# large projects table can't spawn hundreds of simultaneous DynamoDB queries
# from a single Lambda invocation.
#
# Verified live against gamma post-deploy: with max_workers=8 the measured
# /api/v1/feed/tasks.json Lambda execution `Duration` (CloudWatch REPORT
# lines, not network/API-Gateway overhead) stayed ~19-24s -- essentially
# unchanged from the pre-fix serial baseline. Each per-project Query is
# I/O-bound (network + DynamoDB service time, no CPU work), so raising the
# thread count costs nothing but connection-pool headroom; 8 was too narrow
# relative to the number of active projects sharing project-type-index for
# concurrency to move the wall-clock number. Raised to 24 -- still cheap for
# a 256 MB Lambda making read-only Query calls.
_MAX_PROJECT_FANOUT_WORKERS = 24


def _corpus_record_from_raw(
    raw_item: Dict[str, Any], pid: str, cutoff: dt.datetime
) -> Optional[Tuple[str, Dict[str, Any], Optional[dt.datetime]]]:
    """One raw tracker item -> (record_type, transformed record, stale_after) or None when it is not a corpus row.

    The ONE place that decides what a corpus record looks like (ENC-TSK-V04): the full read and the incremental
    refresh both call it, so a refreshed record equals a fully built one. ``stale_after`` is the instant a closed
    record passes the age cutoff without being written (None for an open record); both closed-age rules
    (_is_stale_closed at read time, this value later) use the same arithmetic. A single malformed record is
    skipped, as before (ENC-TSK-C31)."""
    record_type = _ddb_str(raw_item, "record_type")
    if record_type not in _TRANSFORM:
        return None
    try:
        if _is_stale_closed(raw_item, cutoff):
            return None
        transformed = _TRANSFORM[record_type](raw_item, pid)
        # ENC-TSK-Q34 (AC-2): corpus entries carry the tracker version_seq so clients can seed their delta cursor.
        version_seq = _ddb_int(raw_item, "version_seq")
        if version_seq > 0:
            transformed["version_seq"] = version_seq
        stale_after: Optional[dt.datetime] = None
        if _ddb_str(raw_item, "status").replace("-", "_").lower() in _CLOSED_STATUSES:
            parsed = _parse_iso8601(_ddb_str(raw_item, "updated_at"))
            if parsed is not None:
                stale_after = parsed + dt.timedelta(days=CLOSED_ITEM_MAX_AGE_DAYS)
    except Exception as rec_exc:  # noqa: BLE001
        logger.error(
            "feed_query: skipping record_type=%s item_id=%s project=%s: %s",
            record_type,
            _ddb_str(raw_item, "item_id") or "?",
            pid,
            rec_exc,
        )
        return None
    return record_type, transformed, stale_after


def _read_project_records(
    pid: str,
    cutoff: dt.datetime,
    ddb: Any,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Every tracker record of ONE project via project-type-index, fail-open as it always was: a failed page read is
    logged and what was read so far is returned (the callers of /feed/tasks.json and friends rely on it). The corpus
    reads through _read_project_strict instead (ENC-ISS-732)."""
    tasks: List[Dict[str, Any]] = []
    issues: List[Dict[str, Any]] = []
    features: List[Dict[str, Any]] = []
    lessons: List[Dict[str, Any]] = []
    plans: List[Dict[str, Any]] = []

    paginator = ddb.get_paginator("query")
    try:
        for page in paginator.paginate(
            TableName=DYNAMODB_TABLE,
            IndexName="project-type-index",
            KeyConditionExpression="project_id = :pid",
            ExpressionAttributeValues={":pid": {"S": pid}},
        ):
            for raw_item in page.get("Items", []):
                got = _corpus_record_from_raw(raw_item, pid, cutoff)
                if got is None:
                    continue
                record_type, transformed, _stale_after = got
                if record_type == "task":
                    tasks.append(transformed)
                elif record_type == "issue":
                    issues.append(transformed)
                elif record_type == "feature":
                    features.append(transformed)
                elif record_type == "lesson":
                    lessons.append(transformed)
                elif record_type == "plan":
                    plans.append(transformed)
    except (BotoCoreError, ClientError) as exc:
        logger.error("DynamoDB query failed for project %s: %s", pid, exc)

    return tasks, issues, features, lessons, plans


def _query_project_tracker_records(
    pid: str, cutoff: dt.datetime
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Query every tracker record for ONE project via project-type-index (fail-open, as before).

    Factored out of what were two near-identical copies of this loop
    (_query_all_records / _query_corpus_tracker_records, ENC-TSK-L23) so the
    per-project fetch happens in exactly one place. Called concurrently, one
    call per active project (ENC-TSK-M36). The corpus itself no longer uses this fail-open form: it reads through
    _read_project_records(strict=True) and reports a failed project (ENC-ISS-732)."""
    return _read_project_records(pid, cutoff, _get_ddb())


def _fan_out_by_project(
    projects: List[Dict[str, str]], cutoff: dt.datetime
) -> List[Tuple[str, Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]]]:
    """Run `_query_project_tracker_records` for every project concurrently.

    Returns `[(project_id, (tasks, issues, features, lessons, plans)), ...]`
    in the SAME project order as the input list (order is restored after the
    executor map so both callers stay deterministic) -- a raised per-project
    exception is already caught and logged inside `_query_project_tracker_records`
    itself, so this never needs to handle executor-side failures specially.
    """
    if not projects:
        return []
    max_workers = min(_MAX_PROJECT_FANOUT_WORKERS, len(projects))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        results = list(
            pool.map(lambda proj: _query_project_tracker_records(proj["project_id"], cutoff), projects)
        )
    return [(proj["project_id"], result) for proj, result in zip(projects, results)]


_FEED_RECORD_TYPE_CAPS = {
    "task": MAX_TASKS_FULL_REFRESH,
    "issue": MAX_ISSUES_FULL_REFRESH,
    "feature": MAX_FEATURES_FULL_REFRESH,
    "lesson": MAX_LESSONS_FULL_REFRESH,
    "plan": MAX_PLANS_FULL_REFRESH,
}

_graph_query_lambda_client = None

# Set right before _query_all_records() returns; read immediately afterward by
# the two callers (ENC-TSK-M39, live AC verification). Safe as module state --
# a single Lambda execution environment processes one invocation at a time.
_last_feed_query_source = "ddb_fanout"


def _get_graph_query_lambda_client():
    global _graph_query_lambda_client
    if _graph_query_lambda_client is None:
        _graph_query_lambda_client = boto3.client(
            "lambda",
            region_name=DYNAMODB_REGION,
            # ENC-TSK-M39: bound the circuit-breaker's worst case. Without an
            # explicit read_timeout this would inherit botocore's 60s default,
            # which would make an OpenSearch-tier hang far slower than just
            # falling straight back to the DDB fan-out this replaces.
            config=Config(connect_timeout=2, read_timeout=OPENSEARCH_TIER_INVOKE_TIMEOUT_S, retries={"max_attempts": 1}),
        )
    return _graph_query_lambda_client


def _query_all_records_via_opensearch(
    projects: List[Dict[str, str]],
    cutoff: dt.datetime,
    page_size: Optional[int] = None,
    cursor: Optional[str] = None,
) -> Optional[Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]]:
    """OpenSearch-tier fast path for the full feed refresh (ENC-TSK-M39).

    feed_query is not VPC-attached and the OpenSearch domain is only reachable
    from inside the VPC graph_query_api already runs in -- rather than adding a
    new VPC attachment to this Lambda, this invokes graph_query_api (action=
    "feed_selection") as a selection-tier proxy: it asks the records_read
    OpenSearch alias (CDC-fresh, ENC-TSK-L41-L44) for the top-N most-recently-
    updated record keys per (project, record_type), then hydrates full record
    bodies with a bounded DynamoDB BatchGetItem via the same helper the
    incremental/delta path already uses -- replacing N sequential/concurrent
    paginated GSI Query calls (one per project, unbounded result size) with a
    single OpenSearch selection round-trip plus a handful of BatchGetItem
    calls bounded by the existing per-type caps.

    Returns None on ANY failure (invoke error, timeout, malformed response, or
    an explicit ok=False) so the caller falls back to the DDB fan-out -- this
    IS the circuit breaker; there is no retry or trip-state, matching the only
    other fallback pattern in this codebase (graph_query_api's OpenSearch ->
    Neo4j keyword-rank fallback).
    """
    if not GRAPH_QUERY_API_FUNCTION:
        return None

    project_ids = [p["project_id"] for p in projects if p.get("project_id")]
    if not project_ids:
        return [], [], [], [], []

    # ENC-TSK-M76: upstream page-cap mode. When page_size is provided, ask the
    # selection tier for page_size+1 candidates per (project,type) WITH their
    # updated_at (plus an updated_at<=before cursor bound for deep pages),
    # merge them into one global (updated_at DESC, record_key ASC) order --
    # the exact ordering feed_page.apply_page_cap uses -- keep only the window
    # strictly after the request cursor, and hydrate ONLY that <=page_size+1
    # page instead of the whole corpus. Absent page_size this is the legacy
    # ENC-TSK-M39 full-selection path, byte-identical.
    page_mode = page_size is not None
    cursor_sort: Optional[str] = None
    cursor_key: Optional[str] = None
    if page_mode and cursor:
        decoded = feed_corpus.decode_cursor(cursor)
        if decoded is not None:
            cursor_sort, cursor_key = decoded

    payload: Dict[str, Any] = {
        "action": "feed_selection",
        "project_ids": project_ids,
        "caps": _FEED_RECORD_TYPE_CAPS,
    }
    if page_mode:
        payload["page_size"] = int(page_size)
        if cursor_sort:
            payload["before"] = cursor_sort
    try:
        response = _get_graph_query_lambda_client().invoke(
            FunctionName=GRAPH_QUERY_API_FUNCTION,
            InvocationType="RequestResponse",
            Payload=json.dumps(payload).encode("utf-8"),
        )
        result = json.loads(response["Payload"].read())
    except (BotoCoreError, ClientError, ValueError, KeyError) as exc:
        logger.warning(
            "feed_query: OpenSearch-tier selection invoke failed, falling back to DDB fan-out: %s", exc
        )
        return None

    if response.get("FunctionError") or not isinstance(result, dict) or not result.get("ok"):
        logger.warning(
            "feed_query: OpenSearch-tier selection returned an error, falling back to DDB fan-out: %s", result
        )
        return None

    selection = result.get("selection") or {}

    if not page_mode:
        changed_keys: List[Dict[str, Dict[str, str]]] = []
        for pid in project_ids:
            for rtype in _FEED_RECORD_TYPE_CAPS:
                for bare_id in selection.get(f"{pid}#{rtype}", []) or []:
                    changed_keys.append({
                        "project_id": {"S": pid},
                        "record_id": {"S": f"{rtype}#{bare_id}"},
                    })
        if not changed_keys:
            return [], [], [], [], []
        tasks, issues, features, lessons, plans, _closed_ids = _hydrate_records_via_batch_get(changed_keys, cutoff)
        return tasks, issues, features, lessons, plans

    # --- page-cap mode: global merge -> strict-after-cursor -> cap -> hydrate only the page ---
    candidates: List[Tuple[str, str, Dict[str, Dict[str, str]]]] = []
    for pid in project_ids:
        for rtype in _FEED_RECORD_TYPE_CAPS:
            for entry in selection.get(f"{pid}#{rtype}", []) or []:
                if not isinstance(entry, dict):
                    continue
                bare_id = str(entry.get("id") or "")
                if not bare_id:
                    continue
                updated_at = str(entry.get("updated_at") or "")
                record_key = feed_corpus.tracker_record_key(pid, bare_id)
                ddb_key = {"project_id": {"S": pid}, "record_id": {"S": f"{rtype}#{bare_id}"}}
                candidates.append((updated_at, record_key, ddb_key))

    # Global order (updated_at DESC, record_key ASC) -- matches feed_page._flatten_ordered.
    candidates.sort(key=lambda c: c[1])
    candidates.sort(key=lambda c: c[0], reverse=True)

    if cursor_sort is not None and cursor_key is not None:
        def _strictly_after(cand: Tuple[str, str, Dict[str, Dict[str, str]]]) -> bool:
            updated_at, record_key, _ = cand
            if updated_at != cursor_sort:
                return updated_at < cursor_sort  # older == later in DESC order
            return record_key > cursor_key       # same updated_at: larger key is later
        candidates = [c for c in candidates if _strictly_after(c)]

    page_keys = [c[2] for c in candidates[: int(page_size) + 1]]
    logger.info(
        "feed_query: opensearch upstream page-cap hydrating keys=%d (page_size=%s, candidates=%d)",
        len(page_keys), page_size, len(candidates),
    )
    if not page_keys:
        return [], [], [], [], []
    tasks, issues, features, lessons, plans, _closed_ids = _hydrate_records_via_batch_get(page_keys, cutoff)
    return tasks, issues, features, lessons, plans


def _query_all_records(
    cursor: Optional[str] = None, page_size: Optional[int] = None
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    global _last_feed_query_source
    projects = _get_active_projects()
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CLOSED_ITEM_MAX_AGE_DAYS)

    try:
        opensearch_result = _query_all_records_via_opensearch(
            projects, cutoff, page_size=page_size, cursor=cursor
        )
    except Exception as exc:  # noqa: BLE001 — never let the fast path take the feed down
        logger.warning("feed_query: OpenSearch-tier path raised unexpectedly, falling back to DDB fan-out: %s", exc)
        opensearch_result = None

    if opensearch_result is not None:
        _last_feed_query_source = "opensearch"
        return opensearch_result

    _last_feed_query_source = "ddb_fanout"
    ddb_result = _query_all_records_via_ddb(projects, cutoff)
    if page_size is not None:
        # ENC-TSK-M76: cap the DDB fallback to the SAME page window so both
        # sources return the identical <=page_size+1 set from _query_all_records
        # (the handler's retained apply_page_cap then trims both to the final
        # page identically). The DDB fan-out is still bounded upstream by its
        # existing per-type/per-project caps.
        t, i, f, l, p, _nc = feed_page.apply_page_cap(
            *ddb_result, cursor=cursor, cap=int(page_size) + 1
        )
        return t, i, f, l, p
    return ddb_result


def _query_all_records_via_ddb(
    projects: List[Dict[str, str]], cutoff: dt.datetime
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    all_tasks: List[Dict[str, Any]] = []
    all_issues: List[Dict[str, Any]] = []
    all_features: List[Dict[str, Any]] = []
    all_lessons: List[Dict[str, Any]] = []
    all_plans: List[Dict[str, Any]] = []

    # ENC-TSK-M36 (feed data-truth): the per-type caps below used to apply
    # to the GLOBAL cross-project pool (all projects' lessons merged, THEN
    # capped to 10 total). tasks.json/project-type-index is shared by every
    # governed project in this table (enceladus, plus several others) -- a
    # global cap meant any project's issue/feature/lesson/plan representation
    # in the cold-start snapshot could be crowded out entirely by a more
    # recently active sibling project, even though that project's own data
    # was never actually missing from DynamoDB (confirmed via /feed/corpus,
    # which has no caps and returns the full per-project set). Capping PER
    # PROJECT before merging guarantees every active project keeps its own
    # fair slice of the snapshot regardless of what other tenants are doing.
    for _pid, (tasks, issues, features, lessons, plans) in _fan_out_by_project(projects, cutoff):
        all_tasks.extend(_cap_by_updated_at(tasks, MAX_TASKS_FULL_REFRESH))
        all_issues.extend(_cap_by_updated_at(issues, MAX_ISSUES_FULL_REFRESH))
        all_features.extend(_cap_by_updated_at(features, MAX_FEATURES_FULL_REFRESH))
        all_lessons.extend(_cap_by_updated_at(lessons, MAX_LESSONS_FULL_REFRESH))
        all_plans.extend(_cap_by_updated_at(plans, MAX_PLANS_FULL_REFRESH))

    all_tasks.sort(key=lambda x: x.get("task_id", ""))
    all_issues.sort(key=lambda x: x.get("issue_id", ""))
    all_features.sort(key=lambda x: x.get("feature_id", ""))
    all_lessons.sort(key=lambda x: x.get("lesson_id", ""))
    all_plans.sort(key=lambda x: x.get("plan_id", ""))

    return all_tasks, all_issues, all_features, all_lessons, all_plans


def _query_corpus_tracker_records() -> Tuple[
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
]:
    """Load the full tracker corpus without per-type refresh caps (ENC-TSK-L23).

    ENC-TSK-M36: shares `_query_project_tracker_records` / `_fan_out_by_project`
    with `_query_all_records` -- this used to be its own near-identical copy of
    the per-project query loop, run sequentially. Same concurrency fix applies
    here since this is the function `seedCacheFromCorpus` (warm IndexedDB
    cache) and the Home dashboard's count tiles ultimately depend on.
    """
    projects = _get_active_projects()
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CLOSED_ITEM_MAX_AGE_DAYS)

    all_tasks: List[Dict[str, Any]] = []
    all_issues: List[Dict[str, Any]] = []
    all_features: List[Dict[str, Any]] = []
    all_lessons: List[Dict[str, Any]] = []
    all_plans: List[Dict[str, Any]] = []

    for _pid, (tasks, issues, features, lessons, plans) in _fan_out_by_project(projects, cutoff):
        all_tasks.extend(tasks)
        all_issues.extend(issues)
        all_features.extend(features)
        all_lessons.extend(lessons)
        all_plans.extend(plans)

    return all_tasks, all_issues, all_features, all_lessons, all_plans


def _deserialize_document_item(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "document_id": _ddb_str(item, "document_id"),
        "project_id": _ddb_str(item, "project_id"),
        "title": _ddb_str(item, "title"),
        "status": _ddb_str(item, "status") or "active",
        "updated_at": _ddb_str(item, "updated_at") or None,
        "created_at": _ddb_str(item, "created_at") or None,
        "document_subtype": _ddb_str(item, "document_subtype") or "general",
        "subtypepattern": _ddb_str(item, "subtypepattern") or "",
        "keywords": _ddb_str_set(item, "keywords"),
        "record_type": _ddb_str(item, "record_type"),
        "version_seq": _ddb_int(item, "version_seq") or None,
    }


def _scan_documents(ddb: Any, *, strict: bool, deadline: Optional[float] = None) -> List[Dict[str, Any]]:
    """Full Scan of the documents table. strict=False is the long-standing fail-open form (a failed page ends the scan
    with what was read); strict=True raises (ENC-ISS-732) so the corpus can report the failure."""
    items: List[Dict[str, Any]] = []
    scan_params: Dict[str, Any] = {"TableName": DOCUMENTS_TABLE}
    try:
        while True:
            if deadline is not None and time.time() > deadline:
                raise TimeoutError("corpus documents scan passed its time budget")
            resp = ddb.scan(**scan_params)
            for raw_item in resp.get("Items", []):
                try:
                    items.append(_deserialize_document_item(raw_item))
                except Exception as exc:  # noqa: BLE001
                    logger.error("feed_query corpus: skipping document item: %s", exc)
            last_key = resp.get("LastEvaluatedKey")
            if not isinstance(last_key, dict) or not last_key:
                break
            scan_params["ExclusiveStartKey"] = last_key
    except (BotoCoreError, ClientError, TimeoutError) as exc:
        logger.error("Corpus documents scan failed: %s", exc)
        if strict:
            raise
    return items


def _scan_documents_for_corpus() -> List[Dict[str, Any]]:
    return _scan_documents(_get_ddb(), strict=False)


def _get_document_items() -> List[Dict[str, Any]]:
    """Deserialized DOCUMENTS_TABLE rows, cached per container for the corpus TTL. Shared by the corpus and the document
    half of /feed/delta (ENC-TSK-Q34) so a delta call on a warm container costs no extra scan. With the incremental
    corpus (ENC-TSK-V04) the rows come from the corpus state (bookkeeping rows left out, which the delta skips anyway)."""
    global _document_cache_items, _document_cache_at
    if _corpus_incremental_enabled():
        _get_corpus_entries()
        state = _corpus_state
        if state is not None:
            return list(state.doc_items.values())
    now = time.time()
    if _document_cache_items is not None and now - _document_cache_at < _CORPUS_CACHE_TTL:
        return _document_cache_items
    _document_cache_items = _scan_documents_for_corpus()
    _document_cache_at = now
    return _document_cache_items


def _get_corpus_entries_full() -> List[Dict[str, Any]]:
    """The corpus as it was built before ENC-TSK-V04: a full read after every TTL. Kept as the way back
    (FEED_CORPUS_INCREMENTAL=off) and as the reference the correctness test compares against."""
    global _corpus_cache_entries, _corpus_cache_at
    now = time.time()
    if _corpus_cache_entries is not None and now - _corpus_cache_at < _CORPUS_CACHE_TTL:
        return _corpus_cache_entries

    tasks, issues, features, lessons, plans = _query_corpus_tracker_records()
    tracker_entries = feed_corpus.build_tracker_entries_from_records(
        tasks, issues, features, lessons, plans
    )
    document_entries = [
        entry
        for entry in (
            feed_corpus.build_document_entry(doc) for doc in _get_document_items()
        )
        if entry
    ]
    _corpus_cache_entries = tracker_entries + document_entries
    _corpus_cache_at = now
    return _corpus_cache_entries


# ---------------------------------------------------------------------------
# Incremental corpus (ENC-TSK-V04; ENC-ISS-A05, ENC-ISS-732; design DOC-E1D72A1D4013)
# ---------------------------------------------------------------------------
# One full build per container, then each refresh reads only what changed: the tracker through version-seq-index
# (the index /feed/delta already uses), documents through project-updated-index. A failed project read keeps the
# project's last good entries and is reported in the answer (incomplete, incomplete_projects). Every read of a request
# shares ONE deadline; reads ask only for the attributes the corpus entries are built from.


def _env_number(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return float(default)


def _corpus_incremental_enabled() -> bool:
    """FEED_CORPUS_INCREMENTAL, read on every call, default on. 'off' gives the corpus exactly as before."""
    return (os.environ.get("FEED_CORPUS_INCREMENTAL") or "on").strip().lower() not in ("off", "0", "false", "no")


# A full rebuild at least this often (default 6 h) is the safety net for anything a refresh cannot see.
_FULL_REBUILD_MAX_AGE_S = _env_number("FEED_CORPUS_FULL_REBUILD_S", 21600.0)
# A refresh starts this many version numbers below the mark: a change can get its number before another and show up in
# the index after it. Rows already held at that version are skipped without a read, so the overlap costs index rows only.
_REFRESH_SEQ_OVERLAP = int(_env_number("FEED_CORPUS_SEQ_OVERLAP", 200))
# Documents: updated_at is written by the writer and the index is eventually consistent; re-read the last two minutes.
_REFRESH_DOC_OVERLAP_S = 120.0
_REFRESH_RETRY_AFTER_S = 5.0
_REFRESH_MAX_ROWS_CALLS = 4  # 4 x 500 rows; more changes than that and the container builds in full
# ONE time limit per request, shared by every step the request runs (refresh, retry of a failed part, full build). The
# function's limit is 60 s and the gateway in front of it answers at about 30 s (the slowest production request was
# 29.0 s). Reads stop starting new calls when it is used up; one call already in flight can still take its socket
# timeouts (connect + read below), and building the entries after the reads takes some CPU, hence the margin.
# ENC-TSK-V07: nine cold containers building at once (a Home load from an old web app that still asks nine questions) need
# about 6,000 read units each on one project-type-index key = 54,000 units at 3,000 a second = 18 s of partition time.
# 20 s covers that; more would break the worst-case rule of the gateway's 30 s (budget + connect 2 + read 4 + 3 s of
# CPU for the entries must stay under 30, see test_the_worst_case_of_a_request_fits_inside_the_function_and_the_gateway_limit).
_REQUEST_BUDGET_S = _env_number("FEED_CORPUS_REQUEST_BUDGET_S", 20.0)
_CONNECT_TIMEOUT_S = 2
_READ_TIMEOUT_S = 4
_MAX_CALL_ATTEMPTS = 4  # time-outs, network errors and 5xx answers: tried at most this often (throttling: until the deadline)
_RETRYABLE_CODES = frozenset({"InternalServerError", "ServiceUnavailable"})  # retried like a time-out, at most _MAX_CALL_ATTEMPTS
_CORPUS_RECORD_TYPES = ("task", "issue", "feature", "lesson", "plan")

# The attributes the corpus entries are built from, and no others. The corpus reads (index queries, batch gets,
# document reads) ask for exactly these, so DynamoDB sends and botocore parses a fraction of each row (a row holds
# descriptions, histories, evidence and so on that no entry shows). test_corpus_incremental_v04 fails when an entry
# built from a row restricted to these differs from the entry built from the whole row, so a transform that starts to
# feed another attribute into an entry cannot go unnoticed.
_TRACKER_KEY_ATTRS = ("project_id", "record_id", "item_id", "record_type", "version_seq")
_CORPUS_RECORD_ATTRS = (
    "category", "checkout_state", "components", "created_at", "objectives_set", "parent", "priority",
    "severity", "status", "title", "updated_at", "wave",
)
_CORPUS_DOC_ATTRS = (
    "document_id", "project_id", "title", "status", "updated_at", "created_at", "document_subtype", "subtypepattern",
    "keywords", "record_type", "version_seq",
)


def _projection(attrs: Tuple[str, ...]) -> Dict[str, Any]:
    names = {f"#a{i}": name for i, name in enumerate(attrs)}
    return {"ProjectionExpression": ", ".join(names), "ExpressionAttributeNames": names}


_TRACKER_PROJECTION = _projection(_TRACKER_KEY_ATTRS + _CORPUS_RECORD_ATTRS)
_DOC_PROJECTION = _projection(_CORPUS_DOC_ATTRS)

_ddb_corpus = None


def _get_ddb_corpus():
    """Client for the corpus reads. No botocore retries (max_attempts 1): retrying is done by _ddb_call, which checks the
    request's deadline before every attempt. Short socket timeouts, so one attempt is at most connect + read."""
    global _ddb_corpus
    if _ddb_corpus is None:
        _ddb_corpus = boto3.client(
            "dynamodb",
            region_name=DYNAMODB_REGION,
            config=Config(
                retries={"max_attempts": 1, "mode": "standard"},
                connect_timeout=_CONNECT_TIMEOUT_S,
                read_timeout=_READ_TIMEOUT_S,
                max_pool_connections=40,
            ),
        )
    return _ddb_corpus


_THROTTLE_CODES = frozenset(
    {"ProvisionedThroughputExceededException", "ThrottlingException", "RequestLimitExceeded", "LimitExceededException"}
)


def _ddb_call(fn: Callable[..., Any], deadline: float, stats: Optional[Dict[str, int]] = None, **kwargs: Any) -> Any:
    """One DynamoDB call, retried inside the request's deadline (a time.time() value).

    A THROTTLING answer is retried until the deadline: all records of one project sit under one key of
    project-type-index, one partition gives at most 3,000 read units a second, and several cold containers building
    at once are held back by it for a while, then served. A time-out or a network error is retried at most
    _MAX_CALL_ATTEMPTS times; any other error is raised at once. No attempt starts after the deadline and no pause
    runs past it. ``stats`` (optional) counts the throttled answers ("throttled") and the retried errors ("retried")."""
    attempt = 0  # time-outs and network errors
    throttles = 0
    while True:
        if time.time() >= deadline:
            raise TimeoutError("corpus read passed the request's time budget")
        try:
            return fn(**kwargs)
        except ClientError as exc:
            code = str((exc.response.get("Error") or {}).get("Code") or "")
            if code in _THROTTLE_CODES:
                throttles += 1
                if stats is not None:
                    stats["throttled"] = stats.get("throttled", 0) + 1
                err: Exception = exc
                pause = min(0.1 * (2 ** min(throttles, 6)), 1.0) * (0.5 + random.random() / 2)
            elif code in _RETRYABLE_CODES:
                attempt += 1
                if attempt >= _MAX_CALL_ATTEMPTS:
                    raise
                err = exc
                pause = min(0.1 * (2 ** attempt), 1.0) * (0.5 + random.random() / 2)
            else:
                raise
        except (ReadTimeoutError, ConnectTimeoutError, EndpointConnectionError, ConnectionClosedError) as exc:
            attempt += 1
            if attempt >= _MAX_CALL_ATTEMPTS:
                raise
            err = exc
            pause = min(0.1 * (2 ** attempt), 1.0) * (0.5 + random.random() / 2)
        if stats is not None:
            stats["retried"] = stats.get("retried", 0) + 1
        if time.time() + pause >= deadline:
            raise TimeoutError("corpus read passed the request's time budget") from err
        time.sleep(pause)


class _DeadlineClient:
    """The few DynamoDB calls the corpus makes, each through _ddb_call with the one deadline of the request."""

    def __init__(self, client: Any, deadline: float) -> None:
        self._client = client
        self.deadline = deadline
        self.stats: Dict[str, int] = {"throttled": 0, "retried": 0}

    def query(self, **kw: Any) -> Dict[str, Any]:
        return _ddb_call(self._client.query, self.deadline, self.stats, **kw)

    def scan(self, **kw: Any) -> Dict[str, Any]:
        return _ddb_call(self._client.scan, self.deadline, self.stats, **kw)

    def batch_get_item(self, **kw: Any) -> Dict[str, Any]:
        return _ddb_call(self._client.batch_get_item, self.deadline, self.stats, **kw)


def _pages(call: Callable[..., Dict[str, Any]], **params: Any):
    """Every page of a Query or Scan."""
    while True:
        resp = call(**params)
        yield resp
        last_key = resp.get("LastEvaluatedKey")
        if not last_key:
            return
        params = dict(params, ExclusiveStartKey=last_key)


class _CorpusState:
    """What one container knows about the corpus between requests."""

    def __init__(self) -> None:
        self.entries: Dict[str, Dict[str, Any]] = {}
        self.stale_after: Dict[str, dt.datetime] = {}
        # The order the records were read from the index (ENC-TSK-V05): /feed/tasks.json caps a project's records by
        # updated_at and the old path kept the index order among equal dates; the same order is kept here.
        self.order: Dict[str, int] = {}
        self.order_next = 0
        self.doc_items: Dict[str, Dict[str, Any]] = {}
        self.projects: set = set()
        self.tracker_mark = 0
        self.doc_since = ""
        self.read_started = 0.0
        self.built_at = 0.0
        self.refreshed_at = 0.0
        self.retry_at = 0.0
        self.incomplete: List[str] = []
        self.entries_list: Optional[List[Dict[str, Any]]] = None


_corpus_state: Optional[_CorpusState] = None
_corpus_lock = threading.Lock()


class _NeedFullBuild(Exception):
    """More changed than a refresh may carry, or the state cannot be refreshed: build in full."""


def _iso_z(epoch: float) -> str:
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _state_entries(state: _CorpusState) -> List[Dict[str, Any]]:
    if state.entries_list is None:
        state.entries_list = sorted(state.entries.values(), key=lambda e: str(e.get("record_key") or ""))
    return state.entries_list


def _state_put_tracker(
    state: _CorpusState,
    tasks: List[Dict[str, Any]],
    issues: List[Dict[str, Any]],
    features: List[Dict[str, Any]],
    lessons: List[Dict[str, Any]],
    plans: List[Dict[str, Any]],
    stale: Dict[str, Tuple[str, dt.datetime]],
) -> None:
    for entry in feed_corpus.build_tracker_entries_from_records(tasks, issues, features, lessons, plans):
        state.entries[entry["record_key"]] = entry
    for group in (tasks, issues, features, lessons, plans):
        for record in group:
            rid = str(record.get("task_id") or record.get("issue_id") or record.get("feature_id")
                      or record.get("lesson_id") or record.get("plan_id") or "")
            if not rid:
                continue
            key = feed_corpus.tracker_record_key(str(record.get("project_id") or ""), rid)
            if key not in state.order:
                state.order[key] = state.order_next
                state.order_next += 1
    for key, (_pid, when) in stale.items():
        state.stale_after[key] = when
    state.entries_list = None


def _state_drop_project(state: _CorpusState, pid: str) -> None:
    for key in [k for k, e in state.entries.items() if e.get("source") == "tracker" and e.get("project_id") == pid]:
        state.entries.pop(key, None)
        state.stale_after.pop(key, None)
        state.order.pop(key, None)
    state.entries_list = None


def _state_put_document(state: _CorpusState, item: Dict[str, Any]) -> None:
    if feed_corpus.is_document_counter_row(item):
        return
    document_id = str(item.get("document_id") or "")
    key = feed_corpus.document_record_key(document_id)
    state.doc_items[document_id] = item
    entry = feed_corpus.build_document_entry(item)
    if entry:
        state.entries[key] = entry
    else:
        state.entries.pop(key, None)  # archived or deleted
    state.entries_list = None


def _stale_for(pid: str, stale: Dict[str, dt.datetime]) -> Dict[str, Tuple[str, dt.datetime]]:
    return {feed_corpus.tracker_record_key(pid, item_id): (pid, when) for item_id, when in stale.items()}


def _read_project_type(
    client: _DeadlineClient, pid: str, record_type: str, cutoff: dt.datetime
) -> Tuple[List[Dict[str, Any]], Dict[str, dt.datetime]]:
    """One project's records of one type, strict: a failed page raises (ENC-ISS-732), the row asks only for the corpus
    attributes."""
    records: List[Dict[str, Any]] = []
    stale: Dict[str, dt.datetime] = {}
    for page in _pages(
        client.query,
        TableName=DYNAMODB_TABLE,
        IndexName="project-type-index",
        KeyConditionExpression="project_id = :pid AND record_type = :rt",
        ExpressionAttributeValues={":pid": {"S": pid}, ":rt": {"S": record_type}},
        **_TRACKER_PROJECTION,
    ):
        for raw_item in page.get("Items", []):
            got = _corpus_record_from_raw(raw_item, pid, cutoff)
            if got is None:
                continue
            _record_type, transformed, stale_after = got
            records.append(transformed)
            if stale_after is not None:
                stale[_ddb_str(raw_item, "item_id")] = stale_after
    return records, stale


def _read_project_strict(client: _DeadlineClient, pid: str, cutoff: dt.datetime):
    """One whole project, strict; the types are read one after the other (the build runs many projects at once)."""
    by_type: Dict[str, List[Dict[str, Any]]] = {}
    stale_all: Dict[str, dt.datetime] = {}
    for record_type in _CORPUS_RECORD_TYPES:
        records, stale = _read_project_type(client, pid, record_type, cutoff)
        by_type[record_type] = records
        stale_all.update(stale)
    return by_type, stale_all


def _read_documents_strict(client: _DeadlineClient) -> List[Dict[str, Any]]:
    """The documents table in four parallel Scan segments, asking only for the corpus attributes. Strict."""
    segments = 4

    def one(segment: int) -> List[Dict[str, Any]]:
        got: List[Dict[str, Any]] = []
        for page in _pages(
            client.scan, TableName=DOCUMENTS_TABLE, Segment=segment, TotalSegments=segments, **_DOC_PROJECTION
        ):
            for raw_item in page.get("Items", []):
                try:
                    got.append(_deserialize_document_item(raw_item))
                except Exception as exc:  # noqa: BLE001
                    logger.error("feed_query corpus: skipping document item: %s", exc)
        return got

    with concurrent.futures.ThreadPoolExecutor(max_workers=segments) as pool:
        out: List[Dict[str, Any]] = []
        for part in pool.map(one, range(segments)):
            out.extend(part)
    return out


def _read_documents_by_index(client: _DeadlineClient, since_iso: str, project_ids: List[str]) -> List[Dict[str, Any]]:
    """Documents of the given projects updated after ``since_iso``, through project-updated-index (no table scan)."""

    def one(pid: str) -> List[Dict[str, Any]]:
        got: List[Dict[str, Any]] = []
        for page in _pages(
            client.query,
            TableName=DOCUMENTS_TABLE,
            IndexName="project-updated-index",
            KeyConditionExpression="project_id = :pid AND updated_at > :since",
            ExpressionAttributeValues={":pid": {"S": pid}, ":since": {"S": since_iso}},
            **_DOC_PROJECTION,
        ):
            for raw_item in page.get("Items", []):
                try:
                    got.append(_deserialize_document_item(raw_item))
                except Exception as exc:  # noqa: BLE001
                    logger.error("feed_query corpus: skipping document item: %s", exc)
        return got

    out: List[Dict[str, Any]] = []
    if not project_ids:
        return out
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(project_ids))) as pool:
        for part in pool.map(one, project_ids):
            out.extend(part)
    return out


def _read_updated_rows(client: _DeadlineClient, since_iso: str, active: set) -> List[Dict[str, str]]:
    """Tracker rows whose updated_at is after ``since_iso``, through type-updated-index, whether or not the writer stamped a
    version number (the audit of ENC-TSK-V04: checkout and release, the creates of the coordination API, deploy
    worklogs and others change shown fields and set updated_at but stamp no version_seq). Keys only, no records."""
    rows: List[Dict[str, str]] = []

    def one(record_type: str) -> List[Dict[str, str]]:
        got: List[Dict[str, str]] = []
        for page in _pages(
            client.query,
            TableName=DYNAMODB_TABLE,
            IndexName="type-updated-index",
            KeyConditionExpression="record_type = :rt AND updated_at > :since",
            ExpressionAttributeValues={":rt": {"S": record_type}, ":since": {"S": since_iso}},
            ProjectionExpression="project_id, record_id, item_id, record_type, updated_at",
        ):
            for raw_item in page.get("Items", []):
                pid = _ddb_str(raw_item, "project_id")
                rid = _ddb_str(raw_item, "record_id")
                if pid in active and rid:
                    got.append(
                        {
                            "project_id": pid,
                            "record_id": rid,
                            "item_id": _ddb_str(raw_item, "item_id") or rid.split("#", 1)[-1],
                            "updated_at": _ddb_str(raw_item, "updated_at"),
                        }
                    )
        return got

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(_CORPUS_RECORD_TYPES)) as pool:
        for part in pool.map(one, _CORPUS_RECORD_TYPES):
            rows.extend(part)
    return rows


def _active_project_ids() -> List[str]:
    projects = [p["project_id"] for p in _get_active_projects() if p.get("project_id")]
    if not projects:
        raise RuntimeError("no active projects readable")
    return projects


def _build_corpus_state(previous: Optional[_CorpusState], deadline: float) -> _CorpusState:
    """A full read. A project (or the documents) that cannot be read keeps its entries from ``previous`` (last good) and is
    listed in ``incomplete``. With NO earlier state to fall back on, any failure is an error: the first build never
    returns less than the whole corpus."""
    started = time.time()
    client = _DeadlineClient(_get_ddb_corpus(), deadline)
    state = _CorpusState()
    # The mark is read BEFORE the data: whatever is written during the build is applied again by the next refresh.
    state.tracker_mark = feed_delta.top_version_seq(client, DYNAMODB_TABLE)
    state.doc_since = _iso_z(started - _REFRESH_DOC_OVERLAP_S)
    state.read_started = started
    project_ids = _active_project_ids()
    state.projects = set(project_ids)
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CLOSED_ITEM_MAX_AGE_DAYS)

    def read_pair(pair: Tuple[str, str]):
        pid, record_type = pair
        try:
            return pid, record_type, _read_project_type(client, pid, record_type, cutoff), None
        except Exception as exc:  # noqa: BLE001 - reported per project below
            return pid, record_type, None, exc

    pairs = [(pid, rt) for pid in project_ids for rt in _CORPUS_RECORD_TYPES]
    # The documents scan runs at the same time as the projects, not after them.
    with concurrent.futures.ThreadPoolExecutor(max_workers=_MAX_PROJECT_FANOUT_WORKERS + 4) as pool:
        docs_future = pool.submit(_read_documents_strict, client)
        results = list(pool.map(read_pair, pairs))
        try:
            doc_items: Optional[List[Dict[str, Any]]] = docs_future.result()
            docs_error: Optional[Exception] = None
        except Exception as exc:  # noqa: BLE001
            doc_items, docs_error = None, exc

    by_type: Dict[str, List[Dict[str, Any]]] = {rt: [] for rt in _CORPUS_RECORD_TYPES}
    stale_all: Dict[str, Tuple[str, dt.datetime]] = {}
    failed: Dict[str, Exception] = {}
    for pid, record_type, res, exc in results:
        if exc is not None or res is None:
            failed.setdefault(pid, exc or RuntimeError("no result"))
            continue
        records, stale = res
        by_type[record_type].extend(records)
        stale_all.update(_stale_for(pid, stale))
    if failed:
        # A project with one failed type is failed as a whole: take none of its records from this read.
        by_type = {rt: [r for r in recs if str(r.get("project_id") or "") not in failed] for rt, recs in by_type.items()}
        stale_all = {k: v for k, v in stale_all.items() if v[0] not in failed}
    if (failed or docs_error is not None) and previous is None:
        parts = sorted(failed) + (["documents"] if docs_error is not None else [])
        first = next(iter(failed.values()), docs_error)
        raise RuntimeError(f"corpus first build incomplete ({', '.join(parts)}): {first}")
    _state_put_tracker(state, by_type["task"], by_type["issue"], by_type["feature"], by_type["lesson"], by_type["plan"], stale_all)
    incomplete = sorted(failed)
    for pid in failed:
        logger.error("feed_query corpus: project %s not read (%s); keeping its last good entries", pid, failed[pid])
        assert previous is not None
        for key, entry in previous.entries.items():
            if entry.get("source") == "tracker" and entry.get("project_id") == pid:
                state.entries[key] = entry
                if key in previous.stale_after:
                    state.stale_after[key] = previous.stale_after[key]
    if docs_error is None:
        for item in doc_items or []:
            _state_put_document(state, item)
    else:
        assert previous is not None
        incomplete.append("documents")
        logger.error("feed_query corpus: documents not read (%s); keeping the last good ones", docs_error)
        for item in previous.doc_items.values():
            _state_put_document(state, item)
        state.doc_since = previous.doc_since
    state.incomplete = sorted(incomplete)
    state.built_at = started
    state.refreshed_at = time.time()
    state.retry_at = state.refreshed_at + _REFRESH_RETRY_AFTER_S if incomplete else 0.0
    state.entries_list = None
    logger.info(
        "[INFO] feed corpus full build: entries=%d documents=%d mark=%d incomplete=%s throttled=%d retried=%d ms=%d",
        len(state.entries), len(state.doc_items), state.tracker_mark, state.incomplete,
        client.stats["throttled"], client.stats["retried"], int((time.time() - started) * 1000),
    )
    return state


def _refresh_corpus_state(state: _CorpusState, deadline: float) -> None:
    """Apply what changed since the last read. Every read happens first; the state is changed only after all of them
    succeeded, so a failed refresh leaves the state exactly as it was (the caller reports it and tries again soon)."""
    started = time.time()
    client = _DeadlineClient(_get_ddb_corpus(), deadline)
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CLOSED_ITEM_MAX_AGE_DAYS)
    active = set(_active_project_ids())  # the same filter as the full build: the projects table
    added = sorted(active - state.projects)
    removed = sorted(state.projects - active)

    rows, latest, more = feed_delta.query_version_rows(
        client, DYNAMODB_TABLE, max(0, state.tracker_mark - _REFRESH_SEQ_OVERLAP), max_calls=_REFRESH_MAX_ROWS_CALLS
    )
    if more:
        raise _NeedFullBuild()

    tracker_removals: Dict[str, int] = {}  # record_key -> tombstone version_seq (same counter as the records)
    document_removals: Dict[str, str] = {}  # record_key -> tombstone updated_at (documents count in their own sequence)
    fetch: Dict[str, Dict[str, Dict[str, str]]] = {}
    for row in rows:
        seq = int(row["version_seq"])
        if row["record_type"] == feed_delta.FEED_TOMBSTONE_RECORD_TYPE:
            target_record = row["target_record_id"]
            item_id = row["item_id"] or target_record.split("#", 1)[-1]
            if row["target_record_type"] == "document":
                key = feed_corpus.document_record_key(item_id)
                document_removals[key] = max(document_removals.get(key, ""), row["updated_at"])
            else:
                if row["target_project_id"] not in active:
                    continue
                key = feed_corpus.tracker_record_key(row["target_project_id"], item_id)
                tracker_removals[key] = max(tracker_removals.get(key, 0), seq)
            continue
        if row["record_type"] not in _TRANSFORM or not row["project_id"] or not row["record_id"]:
            continue
        if row["project_id"] not in active or row["project_id"] in added:
            continue  # an added project is read whole below
        item_id = row["item_id"] or row["record_id"].split("#", 1)[-1]
        key = feed_corpus.tracker_record_key(row["project_id"], item_id)
        held = state.entries.get(key)
        if held is not None and int(held.get("version_seq") or 0) >= seq:
            continue  # already held at this version (the overlap rows)
        fetch[key] = {"project_id": {"S": row["project_id"]}, "record_id": {"S": row["record_id"]}}

    # Writers that stamp no version number (checkout and release, creates of the coordination API, worklogs of deploys):
    # they all set updated_at, so the rows changed since the last read are found through type-updated-index as well.
    recent_iso = _iso_z(state.read_started - 2)
    for row in _read_updated_rows(client, state.doc_since, active):
        if row["project_id"] in added:
            continue
        key = feed_corpus.tracker_record_key(row["project_id"], row["item_id"])
        held = state.entries.get(key)
        # read it when it is new to us, when its date moved, or when it changed in the same second as the last read
        if held is None or str(held.get("updated_at") or "") != row["updated_at"] or row["updated_at"] >= recent_iso:
            fetch[key] = {"project_id": {"S": row["project_id"]}, "record_id": {"S": row["record_id"]}}

    new_records: Dict[str, Tuple[str, Dict[str, Any], Optional[dt.datetime]]] = {}
    drops: List[str] = []
    keys = list(fetch.values())
    for start in range(0, len(keys), 100):
        pending = keys[start : start + 100]
        for attempt in range(4):
            resp = client.batch_get_item(
                RequestItems={DYNAMODB_TABLE: dict({"Keys": pending, "ConsistentRead": False}, **_TRACKER_PROJECTION)}
            )
            for raw_item in resp.get("Responses", {}).get(DYNAMODB_TABLE, []):
                pid = _ddb_str(raw_item, "project_id")
                key = feed_corpus.tracker_record_key(pid, _ddb_str(raw_item, "item_id"))
                got = _corpus_record_from_raw(raw_item, pid, cutoff)
                if got is None:
                    drops.append(key)  # not a corpus row any more (closed too long, or not a feed type)
                else:
                    new_records[key] = got
            pending = resp.get("UnprocessedKeys", {}).get(DYNAMODB_TABLE, {}).get("Keys", [])
            if not pending:
                break
            if time.time() >= deadline:
                raise TimeoutError("corpus refresh passed the request's time budget")
            time.sleep(0.05 * (2 ** attempt))
        if pending:
            raise RuntimeError("corpus refresh: keys left unprocessed")

    added_reads: Dict[str, Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, dt.datetime]]] = {}
    for pid in added:  # a project that came into the projects table since the build
        added_reads[pid] = _read_project_strict(client, pid, cutoff)

    doc_projects = sorted(active | ({str(i.get("project_id") or "") for i in state.doc_items.values()} - {""}))
    doc_started = time.time()
    doc_updates = _read_documents_by_index(client, state.doc_since, doc_projects) if state.doc_since else None
    if doc_updates is None:
        raise _NeedFullBuild()

    # ---- all reads done: apply ----
    for pid in removed:  # a project that left the projects table: the full build would not show it
        _state_drop_project(state, pid)
    for key, seq in tracker_removals.items():
        held = state.entries.get(key)
        if held is not None and seq > int(held.get("version_seq") or 0):
            state.entries.pop(key, None)
            state.stale_after.pop(key, None)
    for key, tombstone_updated in document_removals.items():
        held = state.entries.get(key)
        if held is None:
            continue
        # a document written again after it was deleted has a later updated_at than the tombstone
        if not tombstone_updated or not str(held.get("updated_at") or "") or str(held.get("updated_at")) <= tombstone_updated:
            state.entries.pop(key, None)
            state.doc_items.pop(str(held.get("record_id") or ""), None)
    for key in drops:
        state.entries.pop(key, None)
        state.stale_after.pop(key, None)
    by_type: Dict[str, List[Dict[str, Any]]] = {rt: [] for rt in _CORPUS_RECORD_TYPES}
    stale: Dict[str, Tuple[str, dt.datetime]] = {}
    for key, (record_type, transformed, stale_after) in new_records.items():
        by_type.setdefault(record_type, []).append(transformed)
        state.stale_after.pop(key, None)
        if stale_after is not None:
            stale[key] = (str(transformed.get("project_id") or ""), stale_after)
    for pid, (records_by_type, stale_by_item) in added_reads.items():
        _state_drop_project(state, pid)
        for record_type, records in records_by_type.items():
            by_type[record_type].extend(records)
        stale.update(_stale_for(pid, stale_by_item))
    _state_put_tracker(
        state, by_type["task"], by_type["issue"], by_type["feature"], by_type["lesson"], by_type["plan"], stale
    )
    for item in doc_updates:
        _state_put_document(state, item)
    now_dt = dt.datetime.now(dt.timezone.utc)
    for key in [k for k, when in state.stale_after.items() if now_dt > when]:
        state.entries.pop(key, None)
        state.stale_after.pop(key, None)
    state.entries_list = None
    state.projects = active
    state.tracker_mark = max(state.tracker_mark, latest)
    state.doc_since = _iso_z(doc_started - _REFRESH_DOC_OVERLAP_S)
    state.read_started = doc_started
    state.refreshed_at = time.time()
    if "*" in state.incomplete:
        state.incomplete = [p for p in state.incomplete if p != "*"]
    logger.info(
        "[INFO] feed corpus refresh: rows=%d fetched=%d tombstones=%d docs=%d added=%s removed=%s mark=%d "
        "throttled=%d retried=%d ms=%d",
        len(rows), len(fetch), len(tracker_removals) + len(document_removals), len(doc_updates), added, removed,
        state.tracker_mark, client.stats["throttled"], client.stats["retried"], int((time.time() - started) * 1000),
    )


def _retry_incomplete(state: _CorpusState, deadline: float) -> None:
    """Read again only what the last build could not read (one project, or the documents)."""
    started = time.time()
    client = _DeadlineClient(_get_ddb_corpus(), deadline)
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CLOSED_ITEM_MAX_AGE_DAYS)
    still: List[str] = []
    for pid in list(state.incomplete):
        if pid == "*":
            continue
        try:
            if pid == "documents":
                items = _read_documents_strict(client)
                state.doc_items.clear()
                for key in [k for k, e in state.entries.items() if e.get("source") == "document"]:
                    state.entries.pop(key, None)
                for item in items:
                    _state_put_document(state, item)
                state.doc_since = _iso_z(started - _REFRESH_DOC_OVERLAP_S)
            else:
                by_type, stale = _read_project_strict(client, pid, cutoff)
                _state_drop_project(state, pid)
                _state_put_tracker(
                    state, by_type["task"], by_type["issue"], by_type["feature"], by_type["lesson"], by_type["plan"],
                    _stale_for(pid, stale),
                )
        except Exception as exc:  # noqa: BLE001
            logger.error("feed_query corpus: retry of %s failed: %s", pid, exc)
            still.append(pid)
    state.incomplete = sorted(still + (["*"] if "*" in state.incomplete else []))
    state.retry_at = time.time() + _REFRESH_RETRY_AFTER_S if state.incomplete else 0.0


def _corpus_incomplete() -> List[str]:
    """Projects (or "documents", or "*" for a refresh that failed) whose last read failed; empty = complete."""
    state = _corpus_state
    return list(state.incomplete) if state is not None and _corpus_incremental_enabled() else []


def _get_corpus_entries() -> List[Dict[str, Any]]:
    global _corpus_state, _corpus_cache_entries, _corpus_cache_at
    if not _corpus_incremental_enabled():
        return _get_corpus_entries_full()
    with _corpus_lock:  # threads of one container share one read
        now = time.time()
        deadline = now + _REQUEST_BUDGET_S  # one limit for everything this request reads
        state = _corpus_state
        try:
            if state is None or now - state.built_at >= _FULL_REBUILD_MAX_AGE_S:
                state = _corpus_state = _build_corpus_state(state, deadline)
            elif now - state.refreshed_at >= _CORPUS_CACHE_TTL:
                try:
                    _refresh_corpus_state(state, deadline)
                except _NeedFullBuild:
                    state = _corpus_state = _build_corpus_state(state, deadline)
                if state.incomplete and now >= state.retry_at:
                    _retry_incomplete(state, deadline)
            elif state.incomplete and now >= state.retry_at:
                _retry_incomplete(state, deadline)
        except Exception as exc:  # noqa: BLE001
            if state is None:
                raise
            logger.error("feed_query corpus: read failed (%s); serving the last good corpus and saying so", exc)
            state.incomplete = sorted(set(state.incomplete) | {"*"})
            state.refreshed_at = now - _CORPUS_CACHE_TTL + _REFRESH_RETRY_AFTER_S
            state.retry_at = now + _REFRESH_RETRY_AFTER_S
        entries = _state_entries(state)
        _corpus_cache_entries = entries
        _corpus_cache_at = state.refreshed_at
        return entries


# ---------------------------------------------------------------------------
# Typed relationship edges (ENC-ISS-137 / ENC-FTR-049 / ENC-TSK-A57)
# ---------------------------------------------------------------------------

def _query_typed_relationships(project_ids: List[str]) -> Dict[str, List[Dict[str, Any]]]:
    """Query typed relationship edges for given projects.

    Returns a dict mapping source_record_id -> list of edge dicts.
    Each edge: {relationship_type, target_id, weight, confidence, reason, created_at}
    """
    ddb = _get_ddb()
    edges_by_source: Dict[str, List[Dict[str, Any]]] = {}

    for pid in project_ids:
        try:
            paginator = ddb.get_paginator("query")
            for page in paginator.paginate(
                TableName=DYNAMODB_TABLE,
                KeyConditionExpression="project_id = :pid AND begins_with(SK, :rel_prefix)",
                ExpressionAttributeValues={
                    ":pid": {"S": pid},
                    ":rel_prefix": {"S": "rel#"},
                },
            ):
                for raw_item in page.get("Items", []):
                    sk = _ddb_str(raw_item, "SK")
                    if not sk or not sk.startswith("rel#"):
                        continue
                    # SK format: rel#{source_id}#{relationship_type}#{target_id}
                    parts = sk.split("#", 4)
                    if len(parts) < 4:
                        continue
                    _, source_id, rel_type, target_id = parts[0], parts[1], parts[2], parts[3]

                    status = _ddb_str(raw_item, "status")
                    if status == "archived":
                        continue

                    edge = {
                        "relationship_type": rel_type,
                        "target_id": target_id,
                        "weight": _ddb_float(raw_item, "weight"),
                        "confidence": _ddb_float(raw_item, "confidence"),
                        "reason": _ddb_str(raw_item, "reason") or None,
                        "created_at": _ddb_str(raw_item, "created_at") or None,
                    }
                    edges_by_source.setdefault(source_id, []).append(edge)
        except (BotoCoreError, ClientError) as exc:
            logger.error("Relationship query failed for project %s: %s", pid, exc)
            continue

    return edges_by_source


def _attach_typed_relationships(
    records: List[Dict[str, Any]],
    id_key: str,
    edges_by_source: Dict[str, List[Dict[str, Any]]],
) -> None:
    """Attach typed_relationships array to each record that has edges."""
    for record in records:
        record_id = record.get(id_key, "")
        edges = edges_by_source.get(record_id, [])
        if edges:
            record["typed_relationships"] = edges


# ENC-TSK-M48: batches fan out concurrently (see _hydrate_records_via_batch_get)
# with the same reasoning/sizing as _MAX_PROJECT_FANOUT_WORKERS (ENC-TSK-M36) --
# each BatchGetItem call is I/O-bound, and the shared DDB client's
# max_pool_connections=32 (also M36) already has headroom for this.
_MAX_BATCH_GET_WORKERS = 24


def _fetch_and_transform_batch(
    batch: List[Dict[str, Dict[str, str]]],
    cutoff: dt.datetime,
    overlay: Optional[Callable[[Dict[str, Any], Dict[str, Any]], None]] = None,
) -> Tuple[
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[str],
]:
    """BatchGetItem + ``_TRANSFORM`` for a single <=100-key chunk.

    `overlay(raw_item, transformed)` (ENC-TSK-T05) lets the plan-scoped read copy attributes the shared transforms
    deliberately do not carry. Absent, behaviour is exactly as before.
    """
    ddb = _get_ddb()
    tasks: List[Dict[str, Any]] = []
    issues: List[Dict[str, Any]] = []
    features: List[Dict[str, Any]] = []
    lessons: List[Dict[str, Any]] = []
    plans: List[Dict[str, Any]] = []
    closed_ids: List[str] = []

    try:
        resp = ddb.batch_get_item(
            RequestItems={DYNAMODB_TABLE: {"Keys": batch, "ConsistentRead": False}}
        )
        items_to_process = resp.get("Responses", {}).get(DYNAMODB_TABLE, [])

        # One retry for unprocessed keys (DynamoDB throughput back-off).
        unprocessed = (
            resp.get("UnprocessedKeys", {}).get(DYNAMODB_TABLE, {}).get("Keys", [])
        )
        if unprocessed:
            resp2 = ddb.batch_get_item(
                RequestItems={DYNAMODB_TABLE: {"Keys": unprocessed, "ConsistentRead": False}}
            )
            items_to_process.extend(resp2.get("Responses", {}).get(DYNAMODB_TABLE, []))

        for raw_item in items_to_process:
            record_type = _ddb_str(raw_item, "record_type")
            pid = _ddb_str(raw_item, "project_id")
            if record_type not in _TRANSFORM:
                continue

            item_id = _ddb_str(raw_item, "item_id")
            # Per-record isolation: a single malformed record must not
            # take down the entire delta response (ENC-TSK-C31).
            try:
                if _is_stale_closed(raw_item, cutoff):
                    if item_id:
                        closed_ids.append(item_id)
                    continue
                transformed = _TRANSFORM[record_type](raw_item, pid)
                if overlay is not None:
                    overlay(raw_item, transformed)
            except Exception as rec_exc:  # noqa: BLE001
                logger.error(
                    "feed_query hydrate: skipping record_type=%s item_id=%s project=%s: %s",
                    record_type,
                    item_id or "?",
                    pid,
                    rec_exc,
                )
                continue
            if record_type == "task":
                tasks.append(transformed)
            elif record_type == "issue":
                issues.append(transformed)
            elif record_type == "feature":
                features.append(transformed)
            elif record_type == "lesson":
                lessons.append(transformed)
            elif record_type == "plan":
                plans.append(transformed)

    except (BotoCoreError, ClientError) as exc:
        logger.error("BatchGetItem failed: %s", exc)

    return tasks, issues, features, lessons, plans, closed_ids


def _hydrate_records_via_batch_get(
    changed_keys: List[Dict[str, Dict[str, str]]],
    cutoff: dt.datetime,
    overlay: Optional[Callable[[Dict[str, Any], Dict[str, Any]], None]] = None,
) -> Tuple[
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[str],
]:
    """BatchGetItem + ``_TRANSFORM`` hydration for a list of (project_id, record_id) keys.

    Factored out of ``_query_incremental`` (ENC-TSK-M39) so the OpenSearch-tier
    selection path can reuse the exact same bounded-fetch/transform/sort logic
    instead of re-deriving it -- the two callers differ only in how they arrive
    at ``changed_keys`` (a GSI query here, an OpenSearch msearch selection for
    the full-refresh path). Returns (tasks, issues, features, lessons, plans,
    closed_ids), sorted the same way both callers already expect.

    ENC-TSK-M48: chunks fan out concurrently instead of one BatchGetItem call
    at a time -- fine for the incremental path's small per-poll delta, but the
    OpenSearch-tier full-refresh path can hand this thousands of keys across
    20+ active projects, and sequential chunking was the actual live-latency
    bottleneck (graph_query_api's own selection round trip is already fast).
    """
    if not changed_keys:
        return [], [], [], [], [], []

    batches = [changed_keys[i : i + 100] for i in range(0, len(changed_keys), 100)]
    max_workers = min(_MAX_BATCH_GET_WORKERS, len(batches))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        # The overlay is passed only when asked for, so every pre-T05 caller keeps its exact call shape.
        if overlay is None:
            batch_results = list(pool.map(lambda batch: _fetch_and_transform_batch(batch, cutoff), batches))
        else:
            batch_results = list(
                pool.map(lambda batch: _fetch_and_transform_batch(batch, cutoff, overlay), batches)
            )

    all_tasks: List[Dict[str, Any]] = []
    all_issues: List[Dict[str, Any]] = []
    all_features: List[Dict[str, Any]] = []
    all_lessons: List[Dict[str, Any]] = []
    all_plans: List[Dict[str, Any]] = []
    closed_ids: List[str] = []
    for tasks, issues, features, lessons, plans, batch_closed_ids in batch_results:
        all_tasks.extend(tasks)
        all_issues.extend(issues)
        all_features.extend(features)
        all_lessons.extend(lessons)
        all_plans.extend(plans)
        closed_ids.extend(batch_closed_ids)

    all_tasks.sort(key=lambda x: x.get("task_id", ""))
    all_issues.sort(key=lambda x: x.get("issue_id", ""))
    all_features.sort(key=lambda x: x.get("feature_id", ""))
    all_lessons.sort(key=lambda x: x.get("lesson_id", ""))
    all_plans.sort(key=lambda x: x.get("plan_id", ""))

    return all_tasks, all_issues, all_features, all_lessons, all_plans, closed_ids


def _query_incremental(
    since_iso: str,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    """Query records updated since *since_iso* using the type-updated-index GSI.

    Strategy (ENC-TSK-605):
      1. For each record_type (task, issue, feature), query the GSI with
         ``updated_at > :since`` to collect (project_id, record_id) keys.
      2. BatchGetItem on the main table for full attributes.
      3. Transform via ``_TRANSFORM`` — records filtered by ``_is_stale_closed``
         are captured in *closed_ids* so the client can evict them.

    Returns (tasks, issues, features, closed_ids).
    """
    ddb = _get_ddb()
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CLOSED_ITEM_MAX_AGE_DAYS)

    # Step 1: Collect keys of recently changed records from the GSI.
    # Table keys (project_id, record_id) are always projected into any GSI.
    changed_keys: List[Dict[str, Dict[str, str]]] = []

    for rtype in ("task", "issue", "feature", "lesson", "plan"):
        try:
            paginator = ddb.get_paginator("query")
            for page in paginator.paginate(
                TableName=DYNAMODB_TABLE,
                IndexName="type-updated-index",
                KeyConditionExpression="record_type = :rt AND updated_at > :since",
                ExpressionAttributeValues={
                    ":rt": {"S": rtype},
                    ":since": {"S": since_iso},
                },
                ProjectionExpression="project_id, record_id, record_type",
            ):
                for item in page.get("Items", []):
                    pid = _ddb_str(item, "project_id")
                    rid = _ddb_str(item, "record_id")
                    if pid and rid:
                        changed_keys.append({
                            "project_id": {"S": pid},
                            "record_id": {"S": rid},
                        })
        except (BotoCoreError, ClientError) as exc:
            logger.error("Incremental GSI query failed for %s: %s", rtype, exc)

    if not changed_keys:
        return [], [], [], [], [], []

    # Step 2: BatchGetItem + transform (shared with the OpenSearch-tier path).
    return _hydrate_records_via_batch_get(changed_keys, cutoff)


# ---------------------------------------------------------------------------
# Feed refresh (ENC-TSK-797)
# ---------------------------------------------------------------------------

_lambda_client = None


def _get_lambda_client():
    global _lambda_client
    if _lambda_client is None:
        _lambda_client = boto3.client("lambda", region_name=DYNAMODB_REGION)
    return _lambda_client


def _handle_feed_refresh() -> Dict[str, Any]:
    """Invoke feed_publisher synchronously to regenerate all S3 feeds."""
    try:
        response = _get_lambda_client().invoke(
            FunctionName=FEED_PUBLISHER_FUNCTION,
            InvocationType="RequestResponse",
            Payload=json.dumps({"Records": [], "source": "pwa_refresh"}).encode("utf-8"),
        )
        status_code = response.get("StatusCode", 500)
        payload_raw = response["Payload"].read()
        try:
            payload = json.loads(payload_raw)
        except (json.JSONDecodeError, TypeError):
            payload = {"raw": payload_raw.decode("utf-8", errors="replace")}

        if status_code == 200 and not response.get("FunctionError"):
            return _response(200, {
                "success": True,
                "message": "Feed regeneration complete",
                "generated_at": payload.get("generated_at"),
            })
        else:
            logger.error("feed_publisher invoke error: status=%d payload=%s", status_code, payload)
            return _error(502, "Feed regeneration failed")
    except (BotoCoreError, ClientError) as exc:
        logger.error("feed_publisher invoke exception: %s", exc)
        return _error(502, f"Feed regeneration failed: {exc}")


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------


_SNAPSHOT_CAPS = (
    ("task", MAX_TASKS_FULL_REFRESH),
    ("issue", MAX_ISSUES_FULL_REFRESH),
    ("feature", MAX_FEATURES_FULL_REFRESH),
    ("lesson", MAX_LESSONS_FULL_REFRESH),
    ("plan", MAX_PLANS_FULL_REFRESH),
)


def _snapshot_rows_from_entries(entries: List[Dict[str, Any]], order: Optional[Dict[str, int]] = None) -> List[Dict[str, Any]]:
    """The rows of GET /feed/tasks.json from the held corpus entries, as _query_all_records_via_ddb and _handle_snapshot's
    own _rows built them (ENC-TSK-V05): per project and type the most recently updated records up to the old caps, then
    every record of a type ordered by its id, types in the order task, issue, feature, lesson, plan; an entry has the
    id, so a record without an item_id is left out as before; defaults as before (status open, priority null, title
    falls back to the id). Among records with the same updated_at at a cap, the one read first from the index stays (``order``)."""
    order = order or {}
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for entry in entries:
        if entry.get("source") != "tracker":
            continue
        attrs = entry.get("attrs") or {}
        groups.setdefault((str(entry.get("project_id") or ""), str(entry.get("record_type") or "")), []).append(
            {
                "id": entry.get("record_id"),
                "title": entry.get("title"),
                "status": attrs.get("status"),
                "priority": attrs.get("priority"),
                "updated_at": entry.get("updated_at"),
                "_pos": order.get(str(entry.get("record_key") or ""), 1 << 60),
            }
        )
    for records in groups.values():
        records.sort(key=lambda r: r["_pos"])
    rows: List[Dict[str, Any]] = []
    for record_type, cap in _SNAPSHOT_CAPS:
        picked: List[Dict[str, Any]] = []
        for (_pid, rtype), records in groups.items():
            if rtype == record_type:
                picked.extend(_cap_by_updated_at(records, cap))
        for rec in sorted(picked, key=lambda r: str(r.get("id") or "")):
            rid = rec["id"]
            rows.append(
                {
                    "item_id": rid,
                    "title": rec.get("title") or rid,
                    "status": rec.get("status") or "open",
                    "record_type": record_type,
                    "updated_at": rec.get("updated_at") or None,
                    "priority": rec.get("priority") or None,
                }
            )
    return rows


def _handle_snapshot() -> Dict[str, Any]:
    """
    ENC-TSK-K98 — authenticated cold-start snapshot (GET /api/v1/feed/tasks.json).

    Replaces the previously PUBLIC S3 object at /mobile/v1/tasks.json. The whole
    handler is JWT-gated (see lambda_handler: token is extracted + verified
    before any dispatch), so an unauthenticated request 401s here instead of
    reading a public file. Returns only the minimal fields the ui-v2 cockpit
    needs to seed its feed before the realtime WSS connects
    ({item_id, title, status, record_type, updated_at}) across all record types.
    The minimal projection also shrinks the payload from ~7.7MB of full records
    to a few KB and stops leaking descriptions / session / worklog data.
    """
    if _corpus_incremental_enabled():
        # ENC-TSK-V05: the held corpus state already carries the six fields of every record; no table read of its own.
        try:
            held_entries = _get_corpus_entries()
        except Exception as exc:  # noqa: BLE001 — the same structured 500 as the old path
            logger.error("snapshot query failed: %s", exc)
            return _error(500, "Failed to query snapshot. Please try again.")
        body = {
            "generated_at": _now_z(),
            "tasks": _snapshot_rows_from_entries(held_entries, _corpus_state.order if _corpus_state is not None else None),
            "feed_source": "corpus_state",
        }
        # ENC-ISS-732: never a shorter list without saying so (absent when complete, so the body is as before).
        incomplete_projects = _corpus_incomplete()
        if incomplete_projects:
            body["incomplete"] = True
            body["incomplete_projects"] = incomplete_projects
        return {
            "statusCode": 200,
            "headers": {
                **_cors_headers(),
                "Content-Type": "application/json",
                "Cache-Control": "no-cache, no-store, must-revalidate",
            },
            "body": json.dumps(body),
        }

    try:
        tasks, issues, features, lessons, plans = _query_all_records()
    except Exception as exc:  # noqa: BLE001 — surface a structured 500, not opaque
        logger.error("snapshot query failed: %s", exc)
        return _error(500, "Failed to query snapshot. Please try again.")

    def _rows(records: List[Dict[str, Any]], id_key: str, record_type: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for r in records:
            rid = r.get(id_key) or r.get("item_id")
            if not rid:
                continue
            out.append(
                {
                    "item_id": rid,
                    "title": r.get("title") or rid,
                    "status": r.get("status") or "open",
                    "record_type": record_type,
                    "updated_at": r.get("updated_at") or None,
                    # ENC-TSK-P60: governed priority rides the snapshot so the
                    # client event path stops rendering metadata-less cards.
                    "priority": r.get("priority") or None,
                }
            )
        return out

    rows = (
        _rows(tasks, "task_id", "task")
        + _rows(issues, "issue_id", "issue")
        + _rows(features, "feature_id", "feature")
        + _rows(lessons, "lesson_id", "lesson")
        + _rows(plans, "plan_id", "plan")
    )

    body = {"generated_at": _now_z(), "tasks": rows, "feed_source": _last_feed_query_source}
    return {
        "statusCode": 200,
        "headers": {
            **_cors_headers(),
            "Content-Type": "application/json",
            "Cache-Control": "no-cache, no-store, must-revalidate",
        },
        "body": json.dumps(body),
    }


def _delta_corpus_entry(raw_item: Dict[str, Any], project_id: str) -> Optional[Dict[str, Any]]:
    record_type = _ddb_str(raw_item, "record_type")
    if record_type not in _TRANSFORM:
        return None
    transformed = _TRANSFORM[record_type](raw_item, project_id)
    item_id = _ddb_str(raw_item, "item_id") or transformed.get(f"{record_type}_id", "")
    attrs: Dict[str, Any] = {}
    for key in ("status", "priority", "category", "severity"):
        value = transformed.get(key)
        if value:
            attrs[key] = value
    # ENC-TSK-P60: keep delta entries attr-parity with the corpus builder.
    components = feed_corpus.normalize_str_list(
        transformed.get("components"), str(item_id), "components"
    )
    if components:
        attrs["components"] = components
    if transformed.get("checkout_state"):
        attrs["checkout_state"] = transformed["checkout_state"]
    # ENC-TSK-S97-0A: same three lens attributes as the corpus builder (shared helper, no drift).
    attrs.update(feed_corpus.lens_attrs(record_type, str(item_id), transformed))
    return feed_corpus.build_tracker_entry(
        record_type,
        str(item_id),
        project_id,
        str(transformed.get("title") or item_id),
        transformed.get("updated_at"),
        attrs,
    )


def _handle_delta(qs: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/feed/delta?since=<version_seq> — version-ordered incremental sync (ENC-TSK-L27)."""
    qs = qs or {}
    since = feed_delta.parse_since_version(qs.get("since"))
    if since is None:
        return _error(400, "'since' must be a non-negative integer version_seq")
    # ENC-TSK-Q34 (AC-1): documents travel on their own cursor. Absent
    # doc_since keeps the pre-Q34 tracker-only contract for older clients.
    raw_doc_since = qs.get("doc_since")
    doc_since: Optional[int] = None
    if raw_doc_since is not None and str(raw_doc_since).strip() != "":
        doc_since = feed_delta.parse_since_version(raw_doc_since)
        if doc_since is None:
            return _error(400, "'doc_since' must be a non-negative integer version_seq")

    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CLOSED_ITEM_MAX_AGE_DAYS)
    try:
        items, tombstones, latest, truncated = feed_delta.query_version_delta(
            _get_ddb(),
            DYNAMODB_TABLE,
            since,
            is_stale_closed=_is_stale_closed,
            transform_record=_delta_corpus_entry,
            cutoff=cutoff,
        )
        doc_items: List[Dict[str, Any]] = []
        doc_tombstones: List[Dict[str, Any]] = []
        latest_doc: Optional[int] = None
        doc_truncated = False
        if doc_since is not None:
            doc_items, doc_tombstones, latest_doc, doc_truncated = feed_delta.query_document_delta(
                _get_document_items(),
                doc_since,
                build_entry=feed_corpus.build_document_entry,
                is_counter_row=feed_corpus.is_document_counter_row,
            )
    except Exception as exc:  # noqa: BLE001
        logger.error("feed delta query failed: %s", exc)
        return _error(500, "Failed to query feed delta. Please try again.")

    logger.info(
        "[INFO] feed delta since=%s doc_since=%s -> items=%d tombstones=%d latest=%s "
        "truncated=%s doc_items=%d doc_tombstones=%d latest_doc=%s doc_truncated=%s",
        since,
        doc_since,
        len(items),
        len(tombstones),
        latest,
        truncated,
        len(doc_items),
        len(doc_tombstones),
        latest_doc,
        doc_truncated,
    )

    body: Dict[str, Any] = {
        "success": True,
        "generated_at": _now_z(),
        "since": since,
        "latest_version_seq": latest,
        "truncated": truncated,
        "items": items + doc_items,
        "tombstones": tombstones + doc_tombstones,
    }
    if doc_since is not None:
        body["doc_since"] = doc_since
        body["latest_doc_version_seq"] = latest_doc
        body["doc_truncated"] = doc_truncated
    return {
        "statusCode": 200,
        "headers": {
            **_cors_headers(),
            "Content-Type": "application/json",
            "Cache-Control": "no-cache, no-store, must-revalidate",
        },
        "body": json.dumps(body),
    }


# ---------------------------------------------------------------------------
# Plan-scoped read (ENC-TSK-T05, ENC-PLN-108 W2.6, DOC-5E1E205FA664 section 5.3, rulings D-9 / D-26 / D-27 / D-28)
# ---------------------------------------------------------------------------

_task_parent_cache: Optional[Dict[str, Tuple[str, str]]] = None
_task_parent_cache_at: float = 0.0


def _plan_scope_overlay(raw_item: Dict[str, Any], transformed: Dict[str, Any]) -> None:
    """Copy what the shared transforms deliberately do not carry, for the plan scope only.

    first_checked_out_at, closed_at, superseded_at (ENC-TSK-V20) and checkout_count (ENC-TSK-T55) are read here, from the raw item, rather than added
    to _transform_task_from_ddb: that transform also feeds GET /api/v1/feed and /feed/tasks.json, whose bytes must not
    change. version_seq is what
    the corpus loader stamps (ENC-TSK-Q34) so a plan-scope row has the same fields as a corpus row.
    """
    for key in ("first_checked_out_at", "closed_at", "superseded_at"):
        value = _ddb_str(raw_item, key)
        if value:
            transformed[key] = value
    version_seq = _ddb_int(raw_item, "version_seq")
    if version_seq > 0:
        transformed["version_seq"] = version_seq
    # ENC-TSK-T55: the tooltip's Checkouts line. Only when the item carries the attribute, so a task never checked out
    # has no count rather than an invented 0. transition_type already rides the task transform.
    if "N" in _ddb_attr(raw_item, "checkout_count"):
        transformed["checkout_count"] = _ddb_int(raw_item, "checkout_count", -1)


def _query_project_plan_records(pid: str, cutoff: dt.datetime) -> List[Dict[str, Any]]:
    """Every plan of ONE project, through project-type-index (key condition project_id AND record_type = plan)."""
    ddb = _get_ddb()
    plans: List[Dict[str, Any]] = []
    try:
        for page in ddb.get_paginator("query").paginate(
            TableName=DYNAMODB_TABLE,
            IndexName="project-type-index",
            KeyConditionExpression="project_id = :pid AND record_type = :rt",
            ExpressionAttributeValues={":pid": {"S": pid}, ":rt": {"S": "plan"}},
        ):
            for raw_item in page.get("Items", []):
                # Per-record isolation, as in the corpus loader: one malformed plan must not sink the page.
                try:
                    if _is_stale_closed(raw_item, cutoff):
                        continue
                    transformed = _transform_plan_from_ddb(raw_item, pid)
                    _plan_scope_overlay(raw_item, transformed)
                except Exception as rec_exc:  # noqa: BLE001
                    logger.error(
                        "feed_query plan-scope: skipping plan item_id=%s project=%s: %s",
                        _ddb_str(raw_item, "item_id") or "?",
                        pid,
                        rec_exc,
                    )
                    continue
                plans.append(transformed)
    except (BotoCoreError, ClientError) as exc:
        logger.error("DynamoDB plan query failed for project %s: %s", pid, exc)
    return plans


def _query_plan_records(project_ids: List[str], cutoff: dt.datetime) -> List[Dict[str, Any]]:
    if not project_ids:
        return []
    max_workers = min(_MAX_PROJECT_FANOUT_WORKERS, len(project_ids))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        results = list(pool.map(lambda pid: _query_project_plan_records(pid, cutoff), project_ids))
    return [plan for plans in results for plan in plans]


def _get_task_parent_index() -> Dict[str, Tuple[str, str]]:
    """task_id -> (project_id, parent or "") for every task the corpus holds: the only input the tree walk needs.

    Parent pointers cannot be queried (the tracker table has no GSI on parent), so the walk needs the task->parent
    map. It is taken from the corpus cache when that is warm (those rows carry parent since ENC-TSK-S97-0A, so this
    is free), otherwise from one corpus-style tracker load kept in a small compact cache of its own for the same TTL.
    Either way it is the same population the corpus serves (closed tasks older than CLOSED_ITEM_MAX_AGE_DAYS are out),
    which is what the Plans page resolves waves against.
    """
    global _task_parent_cache, _task_parent_cache_at
    now = time.time()
    if _corpus_cache_entries is not None and now - _corpus_cache_at < _CORPUS_CACHE_TTL:
        return {
            str(entry.get("record_id")): (
                str(entry.get("project_id") or ""),
                str((entry.get("attrs") or {}).get("parent") or ""),
            )
            for entry in _corpus_cache_entries
            if entry.get("source") == "tracker" and entry.get("record_type") == "task" and entry.get("record_id")
        }
    if _task_parent_cache is not None and now - _task_parent_cache_at < _CORPUS_CACHE_TTL:
        return _task_parent_cache
    tasks = _query_corpus_tracker_records()[0]
    index = {
        str(task.get("task_id")): (
            str(task.get("project_id") or ""),
            str(task.get("parent") or "").strip(),
        )
        for task in tasks
        if task.get("task_id")
    }
    _task_parent_cache = index
    _task_parent_cache_at = now
    return index


def _handle_plan_scope(qs: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/feed/plan-scope[?project_id=a,b] -- the newest 20 plans and the task rows of their trees.

    ONE row contract, two scopes: every row is produced by corpus.build_tracker_entries_from_records, the builder the
    corpus uses, at the plan lens scope. A row here is a corpus row plus created_at / first_checked_out_at / closed_at
    (ruling D-26 keeps those three off the corpus). Project scoping and auth are /feed/corpus's: the JWT (or internal
    key) is enforced in lambda_handler before routing, and every active project is readable unless narrowed by the
    same case-insensitive project_id list the corpus accepts.
    """
    wanted = set(feed_corpus.parse_corpus_query(qs or {})["project_id"])
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CLOSED_ITEM_MAX_AGE_DAYS)
    try:
        project_ids = [
            p["project_id"]
            for p in _get_active_projects()
            if p.get("project_id") and (not wanted or p["project_id"].lower() in wanted)
        ]
        all_plans = _query_plan_records(project_ids, cutoff)
        plans = feed_plan_scope.newest_plans(all_plans, feed_plan_scope.PLAN_PAGE_SIZE)
        parent_index = _get_task_parent_index()
        task_ids, truncated = feed_plan_scope.collect_tree_task_ids(plans, parent_index)
        keys = [
            {"project_id": {"S": parent_index[task_id][0]}, "record_id": {"S": f"task#{task_id}"}}
            for task_id in task_ids
            if parent_index[task_id][0]
        ]
        tasks = _hydrate_records_via_batch_get(keys, cutoff, _plan_scope_overlay)[0] if keys else []
        entries = feed_corpus.build_tracker_entries_from_records(
            tasks, [], [], [], list(plans), lens_scope=feed_corpus.LENS_SCOPE_PLAN
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("feed plan-scope query failed: %s", exc)
        return _error(500, "Failed to query feed plan scope. Please try again.")

    # Plans first in the order selected (newest first), then the task rows in task-id order.
    plan_rank = {str(plan.get("plan_id")): index for index, plan in enumerate(plans)}
    plan_entries = sorted(
        (e for e in entries if e["record_type"] == "plan"), key=lambda e: plan_rank.get(e["record_id"], 0)
    )
    task_entries = [e for e in entries if e["record_type"] == "task"]
    body = {
        "success": True,
        "generated_at": _now_z(),
        "version": "1.0",
        "scope": feed_corpus.LENS_SCOPE_PLAN,
        "page_size": feed_plan_scope.PLAN_PAGE_SIZE,
        "total_plans": len(all_plans),
        "plan_count": len(plan_entries),
        "task_count": len(task_entries),
        "truncated": truncated,
        "items": plan_entries + task_entries,
    }
    logger.info(
        "[INFO] feed plan-scope projects=%d total_plans=%d plans=%d tasks=%d truncated=%s",
        len(project_ids),
        len(all_plans),
        len(plan_entries),
        len(task_entries),
        truncated,
    )
    return {
        "statusCode": 200,
        "headers": {
            **_cors_headers(),
            "Content-Type": "application/json",
            "Cache-Control": "no-cache, no-store, must-revalidate",
        },
        "body": json.dumps(body),
    }


# ENC-TSK-T46 (ENC-ISS-933, DOC-AE30A50B5D31 D-2 as amended by section 9): the client names the ids, so the server never
# rebuilds the task->parent index (the 12,500-row tracker load that made GET take 15 to 21 s on a cold cache).
PLAN_SCOPE_POST_MAX_IDS = 1000
_PLAN_SCOPE_ID_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]*)-(TSK|PLN)-([A-Za-z0-9][A-Za-z0-9-]*)$")
_PLAN_SCOPE_ID_TYPES = {"TSK": "task", "PLN": "plan"}


def _plan_scope_keys(
    asks: List[Tuple[str, Optional[str]]],
) -> Tuple[List[Dict[str, Dict[str, str]]], List[str]]:
    """BatchGetItem keys for (record id, project_id or None) asks, and the ids that cannot be keyed.

    The project the CLIENT names wins: it is the project_id on the corpus row the client already holds, and it is the
    only reliable source. An id's prefix does not determine its project in general -- on gamma every prod-copied record
    keeps its prod id (ENC-PLN-051) while the gamma project carries a gamma prefix (ZNC), which is how the first gamma
    reading skipped all 158 ids (ENC-TSK-T46 follow-up). A bare id falls back to the prefix through the projects table
    (cached), so keying never costs a tracker read. The record type always comes from the id's type segment.
    """
    by_prefix: Optional[Dict[str, str]] = None
    keys: List[Dict[str, Dict[str, str]]] = []
    skipped: List[str] = []
    for record_id, named_project in asks:
        match = _PLAN_SCOPE_ID_RE.match(record_id)
        project_id = named_project
        if match and not project_id:
            if by_prefix is None:
                by_prefix = {
                    str(p.get("prefix") or "").upper(): p["project_id"]
                    for p in _get_active_projects()
                    if p.get("project_id") and p.get("prefix")
                }
            project_id = by_prefix.get(match.group(1).upper())
        if not match or not project_id:
            skipped.append(record_id)
            continue
        record_type = _PLAN_SCOPE_ID_TYPES[match.group(2).upper()]
        keys.append({"project_id": {"S": project_id}, "record_id": {"S": f"{record_type}#{record_id}"}})
    return keys, skipped


def _handle_plan_scope_post(event: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/feed/plan-scope {ids: [...]} -- plan-scope rows for exactly the plan and task ids the client names.

    Each entry is {"id": ..., "project_id": ...} (the project from the client's own corpus row; preferred) or a bare id
    string, keyed by its prefix as a fallback. See _plan_scope_keys for why the client's project wins.

    The Plans page orders plans from the corpus (plan rows carry created_at since this task, D-1a), resolves each
    visible plan's tree from the parent pointers the corpus already holds (D-28), and asks here for the time scale of
    exactly those records. Rows are the GET route's rows: _hydrate_records_via_batch_get with the plan-scope overlay,
    then corpus.build_tracker_entries_from_records at LENS_SCOPE_PLAN. No parent index, no plan query, no tracker load.

    Ids that are not plans or tasks, carry an unknown prefix, do not exist, or are closed past the corpus window are
    skipped, never an error: the caller learns which by their absence. More than PLAN_SCOPE_POST_MAX_IDS ids is a 400.
    Plans come first in request order, then tasks in request order.
    """
    started = time.monotonic()
    try:
        if event.get("isBase64Encoded") and isinstance(event.get("body"), str):
            event = {**event, "body": base64.b64decode(event["body"]).decode("utf-8")}
        body = _json_body(event)
    except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
        return _error(400, str(exc))
    raw_ids = body.get("ids", [])
    shape_error = "'ids' must be an array of record ids or {id, project_id} objects"
    if not isinstance(raw_ids, list):
        return _error(400, shape_error)
    if len(raw_ids) > PLAN_SCOPE_POST_MAX_IDS:
        return _error(400, f"'ids' holds {len(raw_ids)} ids; at most {PLAN_SCOPE_POST_MAX_IDS} per request")
    # An entry is a bare id, or {id, project_id} naming the project from the client's corpus row (preferred).
    asks: List[Tuple[str, Optional[str]]] = []
    seen: set = set()
    for raw in raw_ids:
        if isinstance(raw, str):
            record_id, project_id = raw.strip(), None
        elif isinstance(raw, dict) and isinstance(raw.get("id"), str):
            named = raw.get("project_id")
            if named is not None and not isinstance(named, str):
                return _error(400, shape_error)
            record_id, project_id = raw["id"].strip(), (named or "").strip() or None
        else:
            return _error(400, shape_error)
        if record_id and record_id not in seen:
            seen.add(record_id)
            asks.append((record_id, project_id))
    ids = [record_id for record_id, _ in asks]

    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=CLOSED_ITEM_MAX_AGE_DAYS)
    try:
        keys, unkeyed = _plan_scope_keys(asks) if asks else ([], [])
        if keys:
            tasks, _issues, _features, _lessons, plans, _closed = _hydrate_records_via_batch_get(
                keys, cutoff, _plan_scope_overlay
            )
        else:
            tasks, plans = [], []
        entries = feed_corpus.build_tracker_entries_from_records(
            tasks, [], [], [], plans, lens_scope=feed_corpus.LENS_SCOPE_PLAN
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("feed plan-scope POST failed: %s", exc)
        return _error(500, "Failed to query feed plan scope. Please try again.")

    rank = {record_id: index for index, record_id in enumerate(ids)}
    plan_entries = sorted((e for e in entries if e["record_type"] == "plan"), key=lambda e: rank.get(e["record_id"], 0))
    task_entries = sorted((e for e in entries if e["record_type"] == "task"), key=lambda e: rank.get(e["record_id"], 0))
    skipped = len(ids) - len(plan_entries) - len(task_entries)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    logger.info(
        "[INFO] feed plan-scope POST ids=%d keys=%d plans=%d tasks=%d skipped=%d unkeyed=%d ms=%d",
        len(ids),
        len(keys),
        len(plan_entries),
        len(task_entries),
        skipped,
        len(unkeyed),
        elapsed_ms,
    )
    return {
        "statusCode": 200,
        "headers": {
            **_cors_headers(),
            "Content-Type": "application/json",
            "Cache-Control": "no-cache, no-store, must-revalidate",
        },
        "body": json.dumps(
            {
                "success": True,
                "generated_at": _now_z(),
                "version": "1.0",
                "scope": feed_corpus.LENS_SCOPE_PLAN,
                "requested": len(ids),
                "plan_count": len(plan_entries),
                "task_count": len(task_entries),
                "skipped": skipped,
                "items": plan_entries + task_entries,
            }
        ),
    }


def _corpus_single(qs: Dict[str, Any], entries: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """GET /api/v1/feed/corpus — cursor-paginated multi-table feed corpus (ENC-TSK-L23). One question, one answer.
    ``entries`` (ENC-TSK-V05) lets the batch answer all its questions from the one state it already read."""
    query = feed_corpus.parse_corpus_query(qs or {})
    if query["sort"] not in feed_corpus.VALID_SORTS:
        return _error(400, f"Invalid sort '{query['sort']}'")

    if query["cursor"] and feed_corpus.decode_cursor(query["cursor"], feed_corpus.cursor_filter(query)) is None:
        return _error(400, "Invalid cursor", code="cursor_invalid")

    try:
        if entries is None:
            entries = _get_corpus_entries()
        page = feed_corpus.paginate_corpus(entries, query)
    except Exception as exc:  # noqa: BLE001
        logger.error("feed corpus query failed: %s", exc)
        return _error(500, "Failed to query feed corpus. Please try again.")

    body = {
        "success": True,
        "generated_at": _now_z(),
        "version": "1.0",
        **page,
    }
    # ENC-ISS-732: say so when a project (or the documents, or a whole refresh) could not be read; absent when complete.
    incomplete_projects = _corpus_incomplete()
    if incomplete_projects:
        body["incomplete"] = True
        body["incomplete_projects"] = incomplete_projects
    return {
        "statusCode": 200,
        "headers": {
            **_cors_headers(),
            "Content-Type": "application/json",
            "Cache-Control": "no-cache, no-store, must-revalidate",
        },
        "body": json.dumps(body),
    }


# ENC-TSK-V05: several corpus questions in one request. Home asks nine at once; nine concurrent requests need nine
# containers and so nine builds. ``queries`` is a JSON list of objects: a unique ``name`` and any of the parameters of
# a single request. Each is answered by the very same code as a request of its own, from the one state read once.
_CORPUS_BATCH_MAX = 12
_CORPUS_BATCH_KEYS = frozenset({"name", "limit", "cursor", "sort", "q", "record_type", "status", "project_id", "priority"})


def _handle_corpus_batch(qs: Dict[str, Any]) -> Dict[str, Any]:
    raw = qs.get("queries")
    try:
        specs = json.loads(str(raw)) if raw is not None else None
    except (TypeError, ValueError):
        return _error(400, "'queries' must be a JSON list of query objects")
    if not isinstance(specs, list) or not specs:
        return _error(400, "'queries' must be a non-empty JSON list of query objects")
    if len(specs) > _CORPUS_BATCH_MAX:
        return _error(400, f"At most {_CORPUS_BATCH_MAX} queries in one request")
    names: List[str] = []
    prepared: List[Dict[str, Any]] = []
    for spec in specs:
        if not isinstance(spec, dict):
            return _error(400, "Every query must be a JSON object")
        name = spec.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 64:
            return _error(400, "Every query needs a 'name' of 1 to 64 characters")
        if name in names:
            return _error(400, f"Duplicate query name '{name}'")
        unknown = sorted(set(spec) - _CORPUS_BATCH_KEYS)
        if unknown:
            return _error(400, f"Unknown query parameter(s): {', '.join(unknown)}")
        names.append(name)
        sub: Dict[str, Any] = {}
        for key, value in spec.items():
            if key == "name" or value is None:
                continue
            sub[key] = ",".join(str(v) for v in value) if isinstance(value, list) else str(value)
        prepared.append(sub)
    try:
        entries = _get_corpus_entries()
    except Exception as exc:  # noqa: BLE001
        logger.error("feed corpus query failed: %s", exc)
        return _error(500, "Failed to query feed corpus. Please try again.")
    results: List[Dict[str, Any]] = []
    for name, sub in zip(names, prepared):
        response = _corpus_single(sub, entries)
        results.append({"name": name, "status": response["statusCode"], "body": json.loads(response["body"])})
    body = {"success": True, "generated_at": _now_z(), "version": "1.0", "results": results}
    return {
        "statusCode": 200,
        "headers": {
            **_cors_headers(),
            "Content-Type": "application/json",
            "Cache-Control": "no-cache, no-store, must-revalidate",
        },
        "body": json.dumps(body),
    }


def _handle_corpus(qs: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/feed/corpus. With the optional ``queries`` parameter: several questions in one request (ENC-TSK-V05);
    without it the answer is the single-question answer, byte for byte as before."""
    qs = qs or {}
    if "queries" in qs:
        return _handle_corpus_batch(qs)
    return _corpus_single(qs)


def _write_origins() -> set:
    """Origins that may write on a cookie session (ENC-TSK-U19)."""
    return cookie_write_guard.allowed_origins(
        CORS_ORIGIN, os.environ.get("CORS_ORIGIN"), os.environ.get("APP_BASE_URL"),
        os.environ.get("HUB_SHELL_ORIGINS"))


def _cookie_write_refusal(event: Dict[str, Any]) -> Optional[Dict]:
    """ENC-TSK-U19 / ENC-ISS-963: refuse a cross-site forged write on the session cookie, or None."""
    method = (
        (event.get("requestContext") or {}).get("http", {}).get("method") or event.get("httpMethod", ""))
    refused = cookie_write_guard.check(method, event.get("headers"), _write_origins(), True)
    if refused is None:
        return None
    status, reason, message = refused
    logger.warning("cookie write refused method=%s reason=%s", method, reason)
    return _error(status, message, reason=reason, code="INVALID_INPUT" if status == 415 else "PERMISSION_DENIED")


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    method = (
        (event.get("requestContext") or {}).get("http", {}).get("method")
        or event.get("httpMethod", "")
    ).upper()
    path = event.get("rawPath") or event.get("path") or ""

    if method == "OPTIONS":
        return {"statusCode": 204, "headers": _cors_headers(), "body": ""}

    token = _extract_token(event)
    headers = event.get("headers") or {}
    internal_key = headers.get("x-coordination-internal-key") or headers.get("X-Coordination-Internal-Key")
    internal_ok = False
    if internal_key:
        expected = os.environ.get("COORDINATION_INTERNAL_API_KEY", "")
        previous = os.environ.get("COORDINATION_INTERNAL_API_KEY_PREVIOUS", "")
        valid = {k for k in (expected, previous) if k}
        internal_ok = internal_key in valid

    if not token and not internal_ok:
        return _error(401, "Authentication required. Please sign in.")

    claims: Dict[str, Any] = {"internal_service": True} if internal_ok and not token else {}
    if token:
        try:
            claims = _verify_token(token)
        except ValueError as exc:
            return _error(401, str(exc))

    # ENC-TSK-U19: without a valid internal key the request got in on the cookie.
    if not internal_ok:
        refused = _cookie_write_refusal(event)
        if refused:
            return refused

    if method == "POST" and re.search(r"/api/v1/feed/refresh/?$", path):
        return _handle_feed_refresh()

    if method == "POST" and re.search(r"/api/v1/feed/subscriptions/?$", path):
        try:
            body = _json_body(event)
            subscription = _create_subscription(body, claims)
        except ValueError as exc:
            return _error(400, str(exc))
        except RuntimeError as exc:
            return _error(500, str(exc))

        return _response(
            201,
            {
                "success": True,
                "subscription": _subscription_public(subscription),
            },
        )

    match_sub = re.search(r"/api/v1/feed/subscriptions/([A-Za-z0-9_-]+)/?$", path)
    if method == "GET" and match_sub:
        subscription_id = match_sub.group(1)
        try:
            sub = _get_subscription(subscription_id)
        except RuntimeError as exc:
            return _error(500, str(exc))

        if not sub:
            return _error(404, f"Subscription '{subscription_id}' not found")

        return _response(200, {"success": True, "subscription": _subscription_public(sub)})

    if method == "DELETE" and match_sub:
        subscription_id = match_sub.group(1)
        try:
            sub = _cancel_subscription(subscription_id)
        except RuntimeError as exc:
            return _error(500, str(exc))

        if not sub:
            return _error(404, f"Subscription '{subscription_id}' not found")

        return _response(200, {"success": True, "subscription": _subscription_public(sub)})

    # ENC-TSK-K98 — authenticated cold-start snapshot; replaces the public
    # /mobile/v1/tasks.json S3 object. JWT already enforced above.
    if method == "GET" and re.search(r"/api/v1/feed/tasks\.json/?$", path):
        return _handle_snapshot()

    if method == "GET" and re.search(r"/api/v1/feed/corpus/?$", path):
        return _handle_corpus(event.get("queryStringParameters") or {})

    if method == "GET" and re.search(r"/api/v1/feed/delta/?$", path):
        return _handle_delta(event.get("queryStringParameters") or {})

    # ENC-TSK-T05: the Plans page's one plan-scoped read, called once per page open and by no other route.
    if method == "GET" and re.search(r"/api/v1/feed/plan-scope/?$", path):
        return _handle_plan_scope(event.get("queryStringParameters") or {})

    # ENC-TSK-T46 (ENC-ISS-933): the same rows for exactly the ids the Plans page names; no parent index, no tracker load.
    if method == "POST" and re.search(r"/api/v1/feed/plan-scope/?$", path):
        return _handle_plan_scope_post(event)

    if method != "GET" or not re.search(r"/api/v1/feed/?$", path):
        return _error(404, f"Unsupported route: {method} {path}")

    qs = event.get("queryStringParameters") or {}

    # --- Incremental delta query (ENC-TSK-607) ---
    since_param = str(qs.get("since") or "").strip()
    if since_param:
        parsed_since = _parse_iso8601(since_param)
        if parsed_since is None:
            return _error(400, "'since' must be ISO-8601 UTC (e.g. 2026-02-25T12:00:00Z)")
        # Add a small overlap window to avoid permanently missing updates when
        # GSI propagation lags behind the client watermark by a few seconds.
        incremental_since = _to_iso8601_z(
            parsed_since - dt.timedelta(seconds=INCREMENTAL_LOOKBACK_SECONDS)
        )
        try:
            tasks, issues, features, lessons, plans, closed_ids = _query_incremental(incremental_since)
        except Exception as exc:
            logger.error("incremental feed query failed: %s", exc)
            return _error(500, "Failed to query feed delta. Please try again.")

        body = {
            "generated_at": _now_z(),
            "version": "1.0",
            "tasks": tasks,
            "issues": issues,
            "features": features,
            "lessons": lessons,
            "plans": plans,
            "closed_ids": closed_ids,
        }
        return {
            "statusCode": 200,
            "headers": {
                **_cors_headers(),
                "Content-Type": "application/json",
                "Cache-Control": "no-cache, no-store, must-revalidate",
            },
            "body": json.dumps(body),
        }

    # --- Full query (existing behaviour, unchanged) ---
    # ENC-TSK-C32 follow-up: wrap the ENTIRE full-refresh tail in a broad
    # try/except so ANY unexpected exception (JSON serialization of Decimal,
    # datetime, or other non-serializable values; post-query attachment
    # crashes; anything else) returns a structured _error envelope with the
    # exception class + message instead of escaping the handler and letting
    # Lambda runtime return the opaque {"message":"Internal Server Error"}
    # that made the live 500 impossible to diagnose from the client side.
    # ENC-TSK-M74: continuation cursor for the server-side page cap. Validate
    # up front so a malformed cursor 400s before any query work, matching the
    # /feed/corpus contract (opaque base64; same encode/decode as corpus.py).
    feed_cursor = str(qs.get("cursor") or "").strip()
    if feed_cursor and feed_corpus.decode_cursor(feed_cursor) is None:
        return _error(400, "Invalid cursor", code="cursor_invalid")

    try:
        try:
            # ENC-TSK-M76: push the page cap UPSTREAM into the selection tier --
            # _query_all_records now hydrates only the page window (<=cap+1
            # records after the cursor) instead of the whole ~919-record corpus.
            # The retained apply_page_cap below stays the final cap + cursor +
            # next_cursor authority (M74 safety net); because the returned window
            # is already strictly-after-cursor, it re-caps to the identical page.
            tasks, issues, features, lessons, plans = _query_all_records(
                cursor=feed_cursor or None, page_size=MAX_FEED_PAGE_RECORDS
            )
        except Exception as exc:
            logger.error("feed query failed: %s", exc)
            return _error(500, "Failed to query feed data. Please try again.")

        # --- ENC-TSK-M74 server-side page cap + continuation cursor (retained safety net) ---
        # Cap the merged page to MAX_FEED_PAGE_RECORDS most-recently-updated
        # records BEFORE the (edge attach + serialization) tail so those costs
        # only ever process the capped window -- this collapses the feed p95
        # term. next_cursor is computed on the pre-scope window so continuation
        # is stable regardless of any subscription scope applied below.
        tasks, issues, features, lessons, plans, feed_next_cursor = feed_page.apply_page_cap(
            tasks,
            issues,
            features,
            lessons,
            plans,
            cursor=feed_cursor or None,
            cap=MAX_FEED_PAGE_RECORDS,
        )

        # --- Attach typed relationship edges + context node scores (ENC-TSK-A57/K26) ---
        try:
            project_ids = list({r.get("project_id", "") for r in tasks + issues + features + lessons + plans if r.get("project_id")})
            if project_ids:
                from record_extensions import (
                    attach_record_extensions,
                    query_typed_relationships_for_projects,
                )

                edges_by_source = query_typed_relationships_for_projects(
                    _get_ddb(),
                    DYNAMODB_TABLE,
                    project_ids,
                    ddb_str=_ddb_str,
                    ddb_float=_ddb_float,
                )
                attach_record_extensions(tasks, "task_id", "task", edges_by_source)
                attach_record_extensions(issues, "issue_id", "issue", edges_by_source)
                attach_record_extensions(features, "feature_id", "feature", edges_by_source)
                attach_record_extensions(lessons, "lesson_id", "lesson", edges_by_source)
                attach_record_extensions(plans, "plan_id", "plan", edges_by_source)
        except Exception as exc:
            logger.warning("Failed to attach record extensions: %s", exc)

        subscription_meta = {
            "subscription_id": None,
            "scope_applied": False,
            "items_matched": len(tasks) + len(issues) + len(features) + len(lessons) + len(plans),
        }

        subscription_id = str(qs.get("subscription_id") or "").strip()
        if subscription_id:
            try:
                sub = _get_subscription(subscription_id)
            except RuntimeError as exc:
                return _error(500, str(exc))

            if not sub:
                return _error(404, f"Subscription '{subscription_id}' not found")

            state = str(sub.get("state") or "")
            if state == "expired":
                return _error(
                    410,
                    "Subscription has expired",
                    code="SUBSCRIPTION_EXPIRED",
                    retryable=False,
                    subscription_id=subscription_id,
                )
            if state != "active":
                return _error(409, f"Subscription state '{state}' does not permit feed queries")

            (
                tasks,
                issues,
                features,
                lessons,
                plans,
                matched,
            ) = _apply_subscription_scope(tasks, issues, features, lessons, plans, sub)
            subscription_meta = {
                "subscription_id": subscription_id,
                "scope_applied": True,
                "items_matched": matched,
            }

        return _response(
            200,
            {
                "generated_at": _now_z(),
                "version": "1.0",
                "tasks": tasks,
                "issues": issues,
                "features": features,
                "lessons": lessons,
                "plans": plans,
                "subscription": subscription_meta,
                "feed_source": _last_feed_query_source,
                "next_cursor": feed_next_cursor,
            },
        )
    except Exception as outer_exc:  # noqa: BLE001
        # Final safety net for the full-refresh path (ENC-TSK-C32 follow-up).
        # Catches json.dumps serialization failures (e.g. boto3 Decimal,
        # datetime), post-query attachment errors, and anything else that
        # would otherwise escape the handler and surface as the opaque
        # {"message":"Internal Server Error"} from Lambda runtime. Returns a
        # structured _error envelope with the exception class and message so
        # the PWA (and any diagnosing curl) gets actionable information.
        logger.exception("feed full refresh failed in outer safety net")
        return _error(
            500,
            f"Full refresh failed: {type(outer_exc).__name__}: {outer_exc}",
        )
