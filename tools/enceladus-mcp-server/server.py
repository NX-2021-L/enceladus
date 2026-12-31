#!/usr/bin/env python3
"""Enceladus MCP Server — governed tool/resource endpoint for agent sessions.

Exposes allowlisted Enceladus system resources as MCP tools and resources
so provider sessions (Codex, Claude Agent SDK, AWS native) can read context
and write approved updates through one governed contract.

Architecture (from DVP-FTR-023 v0.3):
  Agent Session -> Enceladus MCP Client -> THIS SERVER -> Enceladus System Resources

System resources accessed:
  - DynamoDB: devops-project-tracker, projects, documents, coordination-requests
  - S3: reference docs, agent documents, deployment artifacts
  - HTTPS API: coordination API, deployment API (for orchestration-dependent ops)

Transport: stdio (for provider session integration via MCP profile)

Related: DVP-TSK-245, DVP-TSK-252, DVP-FTR-023, DVP-TSK-248
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import base64
import contextvars
import hashlib
import hmac
import json
import logging
import os
import platform
import re
import ssl
import sys
import time
import http.client
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

_MODULE_T0 = time.perf_counter()  # ENC-TSK-S26-0A: cold-start init_ms baseline

from mcp.server import Server
from mcp.types import (
    CallToolResult,
    Resource,
    ResourceTemplate,
    TextContent,
    TextResourceContents,
    Tool,
    ToolAnnotations,
)
try:
    from enceladus_shared.appconfig_flags import flag as _appconfig_flag
except ImportError:
    from appconfig_flags import flag as _appconfig_flag  # local fallback for testing

# ---------------------------------------------------------------------------
# Lazy boto3 import (provider sessions may need pip install)
# ---------------------------------------------------------------------------

try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError

    _BOTO_AVAILABLE = True
except ImportError:
    _BOTO_AVAILABLE = False

# ---------------------------------------------------------------------------
# SSL context for HTTPS requests (macOS Python may lack default CA bundle)
# ---------------------------------------------------------------------------

def _build_ssl_context() -> ssl.SSLContext:
    """Build an SSL context with proper CA certificates.

    Python framework installs on macOS often lack the default CA bundle at
    /Library/Frameworks/Python.framework/.../cert.pem. If SSL_CERT_FILE env
    var is not set, fall back to certifi's CA bundle if available.
    """
    # If SSL_CERT_FILE is explicitly set, default context will use it
    if os.environ.get("SSL_CERT_FILE"):
        return ssl.create_default_context()

    # Check if default OpenSSL CA paths exist
    paths = ssl.get_default_verify_paths()
    if paths.cafile and os.path.isfile(paths.cafile):
        return ssl.create_default_context()

    # Default CA bundle missing — try certifi
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        # Last resort: return default context (may fail on verify)
        return ssl.create_default_context()


_SSL_CTX = _build_ssl_context()


def _first_nonempty_env(*names: str) -> str:
    for name in names:
        value = str(os.environ.get(name, "")).strip()
        if value:
            return value
    return ""


def _collect_nonempty_env_keys(*names: str) -> tuple[str, ...]:
    seen: set[str] = set()
    keys: List[str] = []
    for name in names:
        raw = str(os.environ.get(name, "")).strip()
        if not raw:
            continue
        for part in raw.split(","):
            key = part.strip()
            if not key or key in seen:
                continue
            seen.add(key)
            keys.append(key)
    return tuple(keys)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TRACKER_TABLE = os.environ.get("ENCELADUS_TRACKER_TABLE", "devops-project-tracker")
PROJECTS_TABLE = os.environ.get("ENCELADUS_PROJECTS_TABLE", "projects")
DOCUMENTS_TABLE = os.environ.get("ENCELADUS_DOCUMENTS_TABLE", "documents")
COORDINATION_TABLE = os.environ.get("ENCELADUS_COORDINATION_TABLE", "coordination-requests")
DEPLOY_TABLE = os.environ.get("ENCELADUS_DEPLOY_TABLE", "devops-deployment-manager")
GOVERNANCE_POLICIES_TABLE = os.environ.get(
    "ENCELADUS_GOVERNANCE_POLICIES_TABLE",
    "governance-policies",
)
AGENT_COMPLIANCE_TABLE = os.environ.get(
    "ENCELADUS_AGENT_COMPLIANCE_TABLE",
    "agent-compliance-violations",
)
DOCUMENT_STORAGE_POLICY_ID = os.environ.get(
    "ENCELADUS_DOCUMENT_STORAGE_POLICY_ID",
    "document_storage_cloud_only",
)
COMPLIANCE_ENFORCEMENT_DEFAULT = os.environ.get(
    "ENCELADUS_COMPLIANCE_ENFORCEMENT_DEFAULT",
    "enforce",
).strip().lower()
AWS_REGION = os.environ.get("ENCELADUS_REGION", "us-west-2")
S3_BUCKET = os.environ.get("ENCELADUS_S3_BUCKET", "jreese-net")
S3_REFERENCE_PREFIX = os.environ.get("ENCELADUS_S3_REFERENCE_PREFIX", "mobile/v1/reference")
S3_DOCUMENTS_PREFIX = os.environ.get("ENCELADUS_S3_DOCUMENTS_PREFIX", "agent-documents")
GOVERNANCE_PROJECT_ID = os.environ.get("ENCELADUS_GOVERNANCE_PROJECT_ID", "devops")
GOVERNANCE_KEYWORD = os.environ.get("ENCELADUS_GOVERNANCE_KEYWORD", "governance-file")
GOVERNANCE_CATALOG_TTL_SECONDS = int(os.environ.get("ENCELADUS_GOVERNANCE_CATALOG_TTL_SECONDS", "300"))
GOVERNANCE_RESOURCE_BODY_TTL_SECONDS = float(
    os.environ.get("ENCELADUS_GOVERNANCE_RESOURCE_BODY_TTL_SECONDS", "30")
)
S3_GOVERNANCE_PREFIX = os.environ.get("ENCELADUS_S3_GOVERNANCE_PREFIX", "governance/live")
# ENC-TSK-R32 (C2.8): cost digest surfaced by connection_health. Producer is ENC-TSK-R24, which writes this S3 object;
# the MCP path only ever READS it (no Cost Explorer call anywhere on the MCP path). The bucket lives in us-west-1, so the
# digest read uses its own client rather than the us-west-2 _get_s3() client.
COST_DIGEST_BUCKET = os.environ.get("ENCELADUS_COST_DIGEST_BUCKET", "jreese-net")
COST_DIGEST_KEY = os.environ.get("ENCELADUS_COST_DIGEST_KEY", "governance/cost-digest/latest.json")
COST_DIGEST_REGION = os.environ.get("ENCELADUS_COST_DIGEST_REGION", "us-west-1")
COST_DIGEST_TTL_SECONDS = float(os.environ.get("ENCELADUS_COST_DIGEST_TTL_SECONDS", "3600"))
COST_DIGEST_UNAVAILABLE_TTL_SECONDS = float(os.environ.get("ENCELADUS_COST_DIGEST_UNAVAILABLE_TTL_SECONDS", "60"))
S3_GOVERNANCE_HISTORY_PREFIX = os.environ.get("ENCELADUS_S3_GOVERNANCE_HISTORY_PREFIX", "governance/history")
# ENC-TSK-I27 / ENC-FTR-116: canonical governance-version record written by devops-recompute-governance.
GOVERNANCE_VERSION_TABLE = os.environ.get("GOVERNANCE_VERSION_TABLE", "governance-version")
GOVERNANCE_VERSION_RECORD_ID = "governance-version-current"
# ENC-TSK-S28-0C: in-process governance cache keyed by content hash. A request hash equal to the cached hash validates
# with no network call until the entry is older than this probe TTL, after which the canonical record is re-read.
GOVERNANCE_PROBE_TTL_S = float(os.environ.get("GOVERNANCE_PROBE_TTL_S", "300"))
# Best-effort canonical read at module init; 0/false skips it.
# Default: on inside Lambda (cold start), off elsewhere so imports never trigger credential lookups.
GOVERNANCE_CACHE_PRELOAD = os.environ.get(
    "GOVERNANCE_CACHE_PRELOAD", "1" if os.environ.get("AWS_LAMBDA_FUNCTION_NAME") else "0"
).strip().lower() not in {"0", "false", "no", "off"}

COORDINATION_API_BASE = os.environ.get(
    "ENCELADUS_COORDINATION_API_BASE",
    "https://enceladus.jreese.net/api/v1/coordination",
)
COMMON_INTERNAL_API_KEY = _first_nonempty_env(
    "ENCELADUS_COORDINATION_API_INTERNAL_API_KEY",
    "ENCELADUS_COORDINATION_INTERNAL_API_KEY",
    "COORDINATION_INTERNAL_API_KEY",
    "COORDINATION_INTERNAL_API_KEY_PREVIOUS",
)
COMMON_INTERNAL_API_KEYS = _collect_nonempty_env_keys(
    "ENCELADUS_COORDINATION_API_INTERNAL_API_KEY",
    "ENCELADUS_COORDINATION_INTERNAL_API_KEY",
    "ENCELADUS_COORDINATION_INTERNAL_API_KEYS",
    "COORDINATION_INTERNAL_API_KEY",
    "COORDINATION_INTERNAL_API_KEY_PREVIOUS",
    "COORDINATION_INTERNAL_API_KEYS",
)
COORDINATION_API_INTERNAL_API_KEY = os.environ.get(
    "ENCELADUS_COORDINATION_API_INTERNAL_API_KEY",
    COMMON_INTERNAL_API_KEY,
)
COORDINATION_API_INTERNAL_API_KEYS = _collect_nonempty_env_keys(
    "ENCELADUS_COORDINATION_API_INTERNAL_API_KEY",
    "ENCELADUS_COORDINATION_API_INTERNAL_API_KEYS",
)
DOCUMENT_API_BASE = os.environ.get(
    "ENCELADUS_DOCUMENT_API_BASE",
    "https://enceladus.jreese.net/api/v1/documents",
)
DOCUMENT_API_INTERNAL_API_KEY = os.environ.get(
    "ENCELADUS_DOCUMENT_API_INTERNAL_API_KEY",
    COMMON_INTERNAL_API_KEY,
)
DEPLOY_API_BASE = os.environ.get(
    "ENCELADUS_DEPLOY_API_BASE",
    "https://enceladus.jreese.net/api/v1/deploy",
)
DEPLOY_API_INTERNAL_API_KEY = os.environ.get(
    "ENCELADUS_DEPLOY_API_INTERNAL_API_KEY",
    COMMON_INTERNAL_API_KEY,
)
DEPLOY_API_INTERNAL_API_KEYS = _collect_nonempty_env_keys(
    "ENCELADUS_DEPLOY_API_INTERNAL_API_KEY",
    "ENCELADUS_DEPLOY_API_INTERNAL_API_KEYS",
)
CHANGELOG_API_BASE = os.environ.get(
    "ENCELADUS_CHANGELOG_API_BASE",
    "https://enceladus.jreese.net/api/v1/changelog",
)
TRACKER_API_BASE = os.environ.get(
    "ENCELADUS_TRACKER_API_BASE",
    "https://enceladus.jreese.net/api/v1/tracker",
)
# ENC-FTR-037: Checkout service base URL
CHECKOUT_SERVICE_API_BASE = os.environ.get(
    "CHECKOUT_SERVICE_API_BASE",
    "https://enceladus.jreese.net/api/v1/checkout",
)
# ENC-TSK-F63: Feature flags migrated from ENABLE_* env vars to AppConfig.
# appconfig_flags.flag() reads from AppConfig extension (localhost:2772) with
# env_fallback for local dev / environments without the extension layer.
# ENC-FTR-049
ENABLE_TYPED_RELATIONSHIPS = _appconfig_flag("enable_typed_relationships", env_fallback="ENABLE_TYPED_RELATIONSHIPS")
# ENC-FTR-050
ENABLE_CONTEXT_NODES = _appconfig_flag("enable_context_nodes", env_fallback="ENABLE_CONTEXT_NODES")
# ENC-FTR-052
ENABLE_LESSON_PRIMITIVE = _appconfig_flag("enable_lesson_primitive", env_fallback="ENABLE_LESSON_PRIMITIVE")
# ENC-FTR-061
ENABLE_HANDOFF_PRIMITIVE = _appconfig_flag("enable_handoff_primitive", env_fallback="ENABLE_HANDOFF_PRIMITIVE")
# ENC-FTR-076 / ENC-TSK-E08
ENABLE_COMPONENT_PROPOSAL = _appconfig_flag("enable_component_proposal", env_fallback="ENABLE_COMPONENT_PROPOSAL", default=True)
# ENC-FTR-121 / ENC-TSK-J68: Escalations — human-gated mutation override surface
# (DOC-5B888FCA43B8). Default ON: the request/read surface is inert unless
# called and carries no privileged write path (the applier is io-approval-gated).
ENABLE_ESCALATION_PRIMITIVE = _appconfig_flag("enable_escalation_primitive", env_fallback="ENABLE_ESCALATION_PRIMITIVE", default=True)
ENABLE_RECIPE_PRIMITIVE = _appconfig_flag("enable_recipe_primitive", env_fallback="ENABLE_RECIPE_PRIMITIVE", default=True)

TRACKER_API_INTERNAL_API_KEY = os.environ.get(
    "ENCELADUS_TRACKER_API_INTERNAL_API_KEY",
    COMMON_INTERNAL_API_KEY,
)
TRACKER_API_INTERNAL_API_KEYS = _collect_nonempty_env_keys(
    "ENCELADUS_TRACKER_API_INTERNAL_API_KEY",
    "ENCELADUS_TRACKER_API_INTERNAL_API_KEYS",
)
GOVERNANCE_API_BASE = os.environ.get(
    "ENCELADUS_GOVERNANCE_API_BASE",
    "https://enceladus.jreese.net/api/v1/governance",
)
GOVERNANCE_API_INTERNAL_API_KEY = os.environ.get(
    "ENCELADUS_GOVERNANCE_API_INTERNAL_API_KEY",
    COMMON_INTERNAL_API_KEY,
)
PROJECTS_API_BASE = os.environ.get(
    "ENCELADUS_PROJECTS_API_BASE",
    "https://enceladus.jreese.net/api/v1/coordination/projects",
)
PROJECTS_API_INTERNAL_API_KEY = os.environ.get(
    "ENCELADUS_PROJECTS_API_INTERNAL_API_KEY",
    COMMON_INTERNAL_API_KEY,
)
PROJECTS_API_INTERNAL_API_KEYS = _collect_nonempty_env_keys(
    "ENCELADUS_PROJECTS_API_INTERNAL_API_KEY",
    "ENCELADUS_PROJECTS_API_INTERNAL_API_KEYS",
)
GRAPH_QUERY_API_BASE = os.environ.get(
    "ENCELADUS_GRAPH_QUERY_API_BASE",
    "https://8nkzqkmxqc.execute-api.us-west-2.amazonaws.com/api/v1/tracker/graphsearch",
)
HEALTH_API_URL = os.environ.get(
    "ENCELADUS_HEALTH_API_URL",
    "https://enceladus.jreese.net/api/v1/health",
)
DEPLOY_CONFIG_BUCKET = os.environ.get("ENCELADUS_DEPLOY_CONFIG_BUCKET", "jreese-net")
DEPLOY_CONFIG_PREFIX = os.environ.get("ENCELADUS_DEPLOY_CONFIG_PREFIX", "deploy-config")
DEPLOY_CHANGE_TYPES = ("patch", "minor", "major")
DOCUMENT_ALLOWED_FILE_EXTENSIONS = (".md", ".markdown")
DOCUMENT_MAX_TITLE_LENGTH = int(os.environ.get("ENCELADUS_DOCUMENT_MAX_TITLE_LENGTH", "500"))
DOCUMENT_MAX_DESCRIPTION_LENGTH = int(
    os.environ.get("ENCELADUS_DOCUMENT_MAX_DESCRIPTION_LENGTH", "5000")
)
DOCUMENT_MAX_CONTENT_SIZE_BYTES = int(
    os.environ.get("ENCELADUS_DOCUMENT_MAX_CONTENT_BYTES", "1048576")
)
DOCUMENT_MAX_KEYWORDS = int(os.environ.get("ENCELADUS_DOCUMENT_MAX_KEYWORDS", "50"))
DOCUMENT_MAX_RELATED_ITEMS = int(
    os.environ.get("ENCELADUS_DOCUMENT_MAX_RELATED_ITEMS", "100")
)
DEPLOYMENT_TYPES = (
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
)
GITHUB_DEPLOYMENT_TYPES = {
    "github_public_static",
    "github_private_sst",
    "github_public_workers",
    "github_private_workers",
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
DEPLOY_API_COOKIE = os.environ.get("ENCELADUS_DEPLOY_COOKIE", "")
GITHUB_API_BASE = os.environ.get(
    "ENCELADUS_GITHUB_API_BASE",
    "https://enceladus.jreese.net/api/v1/github",
)
GITHUB_API_INTERNAL_API_KEY = os.environ.get(
    "ENCELADUS_GITHUB_API_INTERNAL_API_KEY",
    COMMON_INTERNAL_API_KEY,
)

# Tracker governance constants mirrored from tracker_mutation Lambda so MCP clients
# can preflight status transitions and reduce avoidable rejected writes.
TRACKER_VALID_CATEGORIES = {
    "feature": {"epic", "capability", "enhancement", "infrastructure"},
    "task": {"implementation", "investigation", "documentation", "maintenance", "validation"},
    "issue": {"bug", "debt", "risk", "security", "performance"},
}
# ENC-TSK-T66-0X: the status tables live in mcp_server/lifecycle_table.py, the one place the preflight reads and the one a
# test (test_preflight_table_t66_0x.py) holds equal to tracker_mutation, lifecycle_service and checkout_service.
from mcp_server import lifecycle_table as _lifecycle_table  # noqa: E402

TRACKER_VALID_TRANSITIONS = _lifecycle_table.VALID_TRANSITIONS
TRACKER_REVERT_TRANSITIONS = _lifecycle_table.REVERT_TRANSITIONS
TRACKER_PRIORITY_ENUM = ("P0", "P1", "P2", "P3")

# GSI names
GSI_PROJECT_TYPE = "project-type-index"

SERVER_NAME = "enceladus"
SERVER_VERSION = "1.0.0"
HTTP_USER_AGENT = os.environ.get("ENCELADUS_HTTP_USER_AGENT", f"enceladus-mcp-server/{SERVER_VERSION}")

MCP_TRANSPORT = os.environ.get("ENCELADUS_MCP_TRANSPORT", "stdio")
MCP_API_KEY = os.environ.get("ENCELADUS_MCP_API_KEY", "")
# Access token lifetime in seconds. Default 8 hours — long enough to cover a full
# work session without forcing re-auth, short enough to bound token exposure.
MCP_TOKEN_TTL = int(os.environ.get("ENCELADUS_MCP_TOKEN_TTL", "28800"))
# Refresh token lifetime — 30 days. Stateless HMAC-signed; no server storage needed.
_REFRESH_TOKEN_TTL = 30 * 24 * 3600
OAUTH_CLIENT_ID = os.environ.get("ENCELADUS_OAUTH_CLIENT_ID", "")
OAUTH_CLIENT_SECRET = os.environ.get("ENCELADUS_OAUTH_CLIENT_SECRET", "")
# ENC-TSK-U16 (ENC-ISS-971): the pre-Cognito sign-in routes are off unless this is "1" or "true".
LEGACY_OAUTH_ENABLED = os.environ.get("ENCELADUS_LEGACY_OAUTH_ENABLED", "").lower() in ("1", "true")

# Cognito-direct OAuth (ENC-FTR-045): when set, OAuth metadata points directly
# to Cognito Hosted UI and bearer tokens are validated as Cognito JWTs.
COGNITO_USER_POOL_ID = os.environ.get("ENCELADUS_COGNITO_USER_POOL_ID", "")
COGNITO_CLIENT_ID_CODE = os.environ.get("ENCELADUS_COGNITO_CLIENT_ID", "")
COGNITO_CLIENT_SECRET_CODE = os.environ.get("ENCELADUS_COGNITO_CLIENT_SECRET", "")
COGNITO_DOMAIN = os.environ.get("ENCELADUS_COGNITO_DOMAIN", "")
COGNITO_REGION = os.environ.get("ENCELADUS_COGNITO_REGION", "")


def _cognito_mode_active() -> bool:
    """Return True when Cognito-direct OAuth is configured (ENC-FTR-045)."""
    return bool(COGNITO_USER_POOL_ID and COGNITO_CLIENT_ID_CODE and COGNITO_DOMAIN)


INTERFACE_MODE_RAW = "raw"
INTERFACE_MODE_CODE = "code"
CODE_MODE_TOOL_NAMES = ("search", "coordination", "get_compact_context", "execute")
_CODE_MODE_TOOL_SET = set(CODE_MODE_TOOL_NAMES)


def _normalize_interface_mode(value: str) -> str:
    normalized = str(value or "").strip().lower()
    if normalized in {INTERFACE_MODE_RAW, INTERFACE_MODE_CODE}:
        return normalized
    return INTERFACE_MODE_RAW


INTERFACE_MODE = _normalize_interface_mode(
    os.environ.get("ENCELADUS_MCP_INTERFACE_MODE")
    or os.environ.get("COORDINATION_INTERFACE_MODE")
    or INTERFACE_MODE_RAW
)

logger = logging.getLogger(SERVER_NAME)

# ---------------------------------------------------------------------------
# io_kit_mcp_edge 0.3.0 selection (ENC-TSK-S57-C; gamma activated by ENC-TSK-S57-E, production by the
# ENC-TSK-S57 production step).
#
# The zip carries two kit editions: io-kit-mcp-edge 0.1.3 at the zip root (the pinned
# requirements.txt) and 0.3.0 under <task root>/_kit030. A base URL in _KIT030_BASES runs the 0.3.0
# edge (PRM, OPTIONS and the bearer gate only; the sign-in service owns
# /.well-known/oauth-authorization-server*, /register, /authorize, /callback and /token).
# Members: gamma (https://mcp-gamma.jreese.net, S57-E) and production (https://mcp.jreese.net, the S57
# production step, approved by io). Each relies on CloudFront routing those five paths to the sign-in
# service (S57-D): without it they reach the bearer gate. Production overlap: the old confidential
# Cognito client (ENCELADUS_COGNITO_CLIENT_ID) stays accepted by the edge and the verifier, and the host
# keeps /oauth/token (it injects that client's secret) and /oauth/register, so tools holding old
# registrations keep refreshing; both stay until the old client has been unused for 30 days. The decision
# is made from the environment only (CUSTOM_DOMAIN, the value _get_server_base_url yields), because no
# event exists at import time, and _KIT030_DIR must lead sys.path BEFORE the first
# `import io_kit_mcp_edge` in the process. Every kit import goes through _get_kit_edge_api (below),
# which re-asserts the path first.
# ---------------------------------------------------------------------------
_KIT030_BASES: frozenset = frozenset({"https://mcp-gamma.jreese.net", "https://mcp.jreese.net"})
# Public Cognito app client ids of the sign-in service, per base (not secrets).
_KIT030_SIGNIN_CLIENT_IDS: Dict[str, str] = {
    "https://mcp-gamma.jreese.net": "4r6e9pfkccv050akrcu2ihlen4",
    "https://mcp.jreese.net": "4c366av0vc1530di5a4illnap",
}
_KIT030_DIR = os.path.join(
    os.environ.get("LAMBDA_TASK_ROOT") or os.path.dirname(os.path.abspath(__file__)), "_kit030"
)


def _kit030_env_base() -> str:
    """The server's own base URL from CUSTOM_DOMAIN, normalised exactly as _get_server_base_url does."""
    custom = os.environ.get("CUSTOM_DOMAIN", "").strip().rstrip("/")
    if custom and not custom.startswith("https://"):
        custom = f"https://{custom}"
    return custom


def _kit030_selected() -> bool:
    """True only when this server's own base URL is in the allow-list (always False while it is empty)."""
    if not _KIT030_BASES:
        return False
    base = _kit030_env_base()
    return bool(base) and base in _KIT030_BASES


def _ensure_kit030_path() -> None:
    """Idempotently put _kit030 first on sys.path when selected; a no-op for every other base."""
    if _kit030_selected() and _KIT030_DIR not in sys.path[:1]:
        sys.path.insert(0, _KIT030_DIR)


def _kit030_extra_client_ids() -> List[str]:
    """Sign-in client ids the legacy verifier also accepts in 0.3.0 mode; [] otherwise."""
    if not _kit030_selected():
        return []
    cid = _KIT030_SIGNIN_CLIENT_IDS.get(_kit030_env_base())
    return [cid] if cid else []


_ensure_kit030_path()  # before any kit import; nothing above or below imports io_kit_mcp_edge at module load

# ---------------------------------------------------------------------------
# Dynamic MCP toolset context (ENC-TSK-826)
# ---------------------------------------------------------------------------

DYNAMIC_TOOLSETS_ENABLED = (
    os.environ.get("ENCELADUS_DYNAMIC_TOOLSETS_ENABLED", "true").strip().lower()
    not in {"0", "false", "no", "off"}
)
_SESSION_TOOLSET_CONTEXTS: Dict[str, Dict[str, Any]] = {}
_TOOLSET_BASE_NAMESPACES = {"projects", "tracker", "checkout", "documents", "reference", "coordination", "governance"}
_TOOLSET_CATEGORY_NAMESPACES = {
    "implementation": _TOOLSET_BASE_NAMESPACES | {"deploy", "changelog", "github"},
    "maintenance": _TOOLSET_BASE_NAMESPACES | {"deploy", "changelog", "github"},
    "validation": _TOOLSET_BASE_NAMESPACES | {"deploy", "changelog"},
    "investigation": _TOOLSET_BASE_NAMESPACES,
    "documentation": _TOOLSET_BASE_NAMESPACES,
}


def _tool_namespace(tool_name: str) -> str:
    name = str(tool_name or "").strip()
    if name.startswith("projects_"):
        return "projects"
    if name.startswith("tracker_"):
        return "tracker"
    if name in {"checkout_task", "release_task", "checkout_recover", "web_verify", "advance_task_status", "append_worklog", "validate_commit_complete"}:
        return "checkout"
    if name.startswith("documents_") or name == "check_document_policy":
        return "documents"
    if name in {"reference_search", "get_code_map", "get_issue_context", "get_architecture_excerpts"}:
        return "reference"
    if name.startswith("deploy_"):
        return "deploy"
    if name.startswith("changelog_"):
        return "changelog"
    if name.startswith("coordination_") or name.startswith("dispatch_plan_"):
        return "coordination"
    if name.startswith("governance_") or name == "connection_health":
        return "governance"
    if name.startswith("github_"):
        return "github"
    return "misc"


def _toolset_namespaces_for_category(category: str) -> set[str]:
    normalized = str(category or "").strip().lower()
    if normalized in _TOOLSET_CATEGORY_NAMESPACES:
        return set(_TOOLSET_CATEGORY_NAMESPACES[normalized])
    # Unknown categories default to full visibility to avoid accidental lockout.
    return {
        "projects",
        "tracker",
        "checkout",
        "documents",
        "reference",
        "deploy",
        "changelog",
        "coordination",
        "governance",
        "github",
        "misc",
    }


def _current_request_session() -> Any:
    try:
        return app.request_context.session
    except LookupError:
        return None


def _current_session_toolset_context(*, create: bool = False) -> tuple[Optional[str], Optional[Dict[str, Any]]]:
    session = _current_request_session()
    if session is None:
        return None, None
    key = str(id(session))
    if create:
        return key, _SESSION_TOOLSET_CONTEXTS.setdefault(key, {})
    return key, _SESSION_TOOLSET_CONTEXTS.get(key)


async def _notify_tools_list_changed_if_supported() -> bool:
    # Lambda Function URL transport is stateless today, so contextful toolset
    # notifications cannot be relied on across requests.
    if MCP_TRANSPORT == "streamable_http":
        return False

    session = _current_request_session()
    if session is None or not hasattr(session, "send_tool_list_changed"):
        return False
    try:
        await session.send_tool_list_changed()
        return True
    except Exception as exc:
        logger.info("Dynamic toolset fallback to full tool list (no tools/list_changed support): %s", exc)
        return False


def _filter_tool_list_for_session_context(tools: List[Tool]) -> List[Tool]:
    if not DYNAMIC_TOOLSETS_ENABLED:
        return tools
    _session_key, ctx = _current_session_toolset_context(create=False)
    if not ctx or not ctx.get("tool_filter_active"):
        return tools

    allowed_namespaces = set(ctx.get("allowed_namespaces") or [])
    if not allowed_namespaces:
        return tools

    filtered = [tool for tool in tools if _tool_namespace(tool.name) in allowed_namespaces]
    # Safety valve: never return an empty list due to a context mismatch.
    return filtered or tools


async def _sync_dynamic_toolset_on_checkout(record_id: str, checkout_response: Dict[str, Any]) -> None:
    if not DYNAMIC_TOOLSETS_ENABLED:
        return
    _session_key, ctx = _current_session_toolset_context(create=True)
    if ctx is None:
        return

    task_payload = checkout_response.get("task") if isinstance(checkout_response, dict) else {}
    if not isinstance(task_payload, dict):
        task_payload = {}
    category = str(task_payload.get("category") or "").strip().lower()
    project_id = str(task_payload.get("project_id") or "").strip()
    allowed_namespaces = sorted(_toolset_namespaces_for_category(category))

    changed = (
        str(ctx.get("active_task_id") or "") != str(record_id or "")
        or str(ctx.get("active_project_id") or "") != project_id
        or str(ctx.get("active_category") or "") != category
        or list(ctx.get("allowed_namespaces") or []) != allowed_namespaces
    )

    ctx.update(
        {
            "active_task_id": str(record_id or ""),
            "active_project_id": project_id,
            "active_category": category,
            "allowed_namespaces": allowed_namespaces,
        }
    )

    if not changed and ctx.get("tool_filter_active"):
        return

    notified = await _notify_tools_list_changed_if_supported()
    if notified:
        ctx["supports_list_changed"] = True
        ctx["tool_filter_active"] = True
    else:
        # Fallback mode for clients that do not support notifications.
        ctx["supports_list_changed"] = False
        ctx["tool_filter_active"] = False


async def _sync_dynamic_toolset_on_task_release(record_id: str) -> None:
    if not DYNAMIC_TOOLSETS_ENABLED:
        return
    _session_key, ctx = _current_session_toolset_context(create=False)
    if not ctx:
        return
    active_task_id = str(ctx.get("active_task_id") or "")
    if active_task_id and active_task_id != str(record_id or ""):
        return

    had_filter = bool(ctx.get("tool_filter_active"))
    ctx.clear()
    if had_filter:
        await _notify_tools_list_changed_if_supported()

# ---------------------------------------------------------------------------
# DynamoDB helpers
# ---------------------------------------------------------------------------

_ddb_client = None
_s3_client = None
_governance_catalog_cache: Dict[str, Dict[str, Any]] = {}
_governance_catalog_cached_at: float = 0.0
_governance_resource_body_cache: Dict[str, Dict[str, Any]] = {}


def _get_ddb():
    global _ddb_client
    if _ddb_client is None:
        if not _BOTO_AVAILABLE:
            raise RuntimeError("boto3 is not installed. Run: pip install boto3")
        _ddb_client = boto3.client(
            "dynamodb",
            region_name=AWS_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "adaptive"}),
        )
    return _ddb_client


def _get_s3():
    global _s3_client
    if _s3_client is None:
        if not _BOTO_AVAILABLE:
            raise RuntimeError("boto3 is not installed. Run: pip install boto3")
        _s3_client = boto3.client("s3", region_name=AWS_REGION)
    return _s3_client


def _load_content_store_cls():
    """DVP-TSK-B40: content_store.py is vendored next to this file (tools/enceladus-mcp-server, copied to the root of
    every MCP Lambda by _build.yml); the shared-layer copy and a by-path load cover the other import contexts (local
    stdio, modules loaded by path from another directory)."""
    try:
        from content_store import ContentStore
    except ImportError:
        try:
            from enceladus_shared.content_store import ContentStore
        except ImportError:
            import importlib.util

            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "content_store.py")
            spec = importlib.util.spec_from_file_location("content_store", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)  # type: ignore[union-attr]
            ContentStore = module.ContentStore
    return ContentStore


def _governance_store():
    """DVP-TSK-B40 (isolation W4i): governance/live S3 reads go through content_store's governance store.

    governance/ is ONE shared corpus held only in the PROD content bucket on both planes (unprefixed keys), so the store
    takes GOVERNANCE_CONTENT_BUCKET; S3_BUCKET (ENCELADUS_S3_BUCKET) is the legacy bucket. Without
    GOVERNANCE_CONTENT_BUCKET (local stdio, MCP Lambdas outside CloudFormation) every call is the same raw call as before;
    in coordination_api (dual, CONTENT_STORE_READ=legacy) reads stay on legacy until the flip. Built per call.
    """
    return _load_content_store_cls().governance_from_env(_get_s3(), S3_BUCKET)


def _now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now_compact() -> str:
    """Compact UTC timestamp for ID generation (YYYYMMDDTHHmmss)."""
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")


def _deser_val(v: Dict) -> Any:
    """Deserialize a single DynamoDB attribute value."""
    if "S" in v:
        return v["S"]
    if "N" in v:
        n = v["N"]
        return int(n) if "." not in n else float(n)
    if "BOOL" in v:
        return v["BOOL"]
    if "NULL" in v:
        return None
    if "L" in v:
        return [_deser_val(i) for i in v["L"]]
    if "M" in v:
        return {k: _deser_val(val) for k, val in v["M"].items()}
    if "SS" in v:
        return list(v["SS"])
    if "NS" in v:
        return [int(n) if "." not in n else float(n) for n in v["NS"]]
    return str(v)


def _deser_item(item: Dict) -> Dict[str, Any]:
    """Deserialize a full DynamoDB item."""
    return {k: _deser_val(v) for k, v in item.items()}


def _ser_s(val: str) -> Dict:
    return {"S": str(val)}


def _ser_value(val: Any) -> Dict:
    """Serialize supported Python values to DynamoDB typed format."""
    if isinstance(val, dict):
        return {"M": {str(k): _ser_value(v) for k, v in val.items()}}
    if isinstance(val, list):
        return {"L": [_ser_value(v) for v in val]}
    if isinstance(val, bool):
        return {"BOOL": val}
    if isinstance(val, (int, float)):
        return {"N": str(val)}
    if val is None:
        return {"NULL": True}
    return _ser_s(str(val))


# Record-ID to DynamoDB key mapping (mirrors tracker.py item_key logic).
# ESC/GEN mirror backend/lambda/tracker_mutation/lambda_function.py
# _ID_SEGMENT_TO_TYPE (ENC-ISS-699) so tracker.get / get_compact_context
# (mode="record") resolve an ENC-ESC-NNN or ENC-GEN-NNN id instead of
# raising "Unknown type segment". Escalations stay OUT of any generic
# record-type allow-list on the write side (see that file's ENC-FTR-121
# comment) -- this addition only affects ID parsing / key-building on the
# read path.
_ID_SEGMENT_TO_TYPE = {"TSK": "task", "ISS": "issue", "FTR": "feature", "LSN": "lesson",
                       "PLN": "plan", "GEN": "generation", "ESC": "escalation"}
_PREFIX_MAP_CACHE: Optional[Dict[str, str]] = None
_DEFAULT_STATUS_BY_TYPE = {"task": "open", "issue": "open", "feature": "planned", "lesson": "draft", "plan": "drafted"}
_RELATION_ID_FIELDS = {
    "related_task_ids",
    "related_issue_ids",
    "related_feature_ids",
}
_RELATION_FIELDS = set(_RELATION_ID_FIELDS) | {"depends_on"}
_DEPENDENCY_TYPES = ("task", "issue", "feature")
_SINGLE_CHAR_TOKEN_RE = re.compile(r"^[A-Za-z0-9,\-\s]$")
_COORDINATION_REQUEST_ID_RE = re.compile(r"^(CRQ|DSP)-[A-Z0-9-]{3,64}$", re.IGNORECASE)
_TRACKER_TYPE_SUFFIX = {"task": "TSK", "issue": "ISS", "feature": "FTR", "lesson": "LSN", "plan": "PLN"}
_TRACKER_COUNTER_PREFIX = "counter#"
_TRACKER_CREATE_MAX_ATTEMPTS = int(os.environ.get("ENCELADUS_TRACKER_CREATE_MAX_ATTEMPTS", "32"))
# Populated on every _get_prefix_map() build with any prefix that appears as
# both one project's MINT `prefix` and another project's `alias_prefixes`
# entry. Mint always wins the resolution (see _get_prefix_map docstring), but
# the collision is kept here — in addition to a logger.warning — so it stays
# programmatically detectable instead of silently resolving (ENC-TSK-O47;
# guards against re-creating the ENC-ISS-538 collision class inside the fix).
_PREFIX_COLLISIONS: Dict[str, Dict[str, str]] = {}


def _get_prefix_map(*, _refresh: bool = False) -> Dict[str, str]:
    """Build prefix -> project_id map via projects HTTP API.

    Maps each row's canonical (MINT) `prefix` AND every entry of its optional
    `alias_prefixes` list (ENC-TSK-O47) to that row's project_id, so legacy
    record IDs minted under a prefix a project has since moved off of (e.g.
    gamma's ENC-* records after ENC-TSK-O45 repoints gamma's mint prefix)
    keep resolving.

    Resolution is additive, never destructive: if a prefix is simultaneously
    one project's MINT prefix and a different project's alias, the MINT
    prefix always wins, deterministically, regardless of row iteration
    order. Such a collision is never resolved silently — it is logged and
    recorded in `_PREFIX_COLLISIONS` for callers/tests to inspect.

    On cache miss for a specific prefix, callers should retry with
    _refresh=True to pick up newly created projects (ENC-ISS-123).
    """
    global _PREFIX_MAP_CACHE
    if _PREFIX_MAP_CACHE is not None and not _refresh:
        return _PREFIX_MAP_CACHE
    resp = _projects_api_request("GET")
    projects = resp.get("projects", [])

    mint_mapping: Dict[str, str] = {}
    alias_mapping: Dict[str, str] = {}
    for proj in projects:
        pid = str(proj.get("project_id") or proj.get("name") or "").strip()
        if not pid:
            continue
        pfx = str(proj.get("prefix") or "").strip().upper()
        if pfx:
            mint_mapping[pfx] = pid
        for alias in proj.get("alias_prefixes") or []:
            alias_pfx = str(alias or "").strip().upper()
            if not alias_pfx:
                continue
            alias_mapping[alias_pfx] = pid

    # Start from aliases, then let mint prefixes overwrite — mint always
    # wins, applied last/over aliases so the outcome is independent of the
    # order projects came back from the API.
    mapping: Dict[str, str] = dict(alias_mapping)
    collisions: Dict[str, Dict[str, str]] = {}
    for pfx, mint_pid in mint_mapping.items():
        alias_pid = alias_mapping.get(pfx)
        if alias_pid is not None and alias_pid != mint_pid:
            collisions[pfx] = {"mint_project_id": mint_pid, "alias_project_id": alias_pid}
            logger.warning(
                "[PREFIX-COLLISION] prefix %r is project %r's MINT prefix but also project %r's "
                "alias_prefixes entry; MINT wins (ENC-ISS-538 collision class)",
                pfx,
                mint_pid,
                alias_pid,
            )
        mapping[pfx] = mint_pid

    _PREFIX_COLLISIONS.clear()
    _PREFIX_COLLISIONS.update(collisions)
    _PREFIX_MAP_CACHE = mapping
    return mapping


def _resolve_prefix(prefix: str) -> str:
    """Resolve a project prefix to project_id, retrying on cache miss."""
    prefix_map = _get_prefix_map()
    if prefix in prefix_map:
        return prefix_map[prefix]
    # Cache miss — re-fetch in case a new project was created (ENC-ISS-123)
    prefix_map = _get_prefix_map(_refresh=True)
    if prefix in prefix_map:
        return prefix_map[prefix]
    raise ValueError(f"Unknown project prefix {prefix!r}. Known: {sorted(prefix_map)}")


def _parse_record_id(record_id: str) -> Tuple[str, str, str]:
    """Parse 'ENC-TSK-564' or 'ENC-TSK-564-0A' into (project_id, record_type, record_id).

    Returns (project_id, record_type, normalized_record_id).
    Accepts 3-segment (base) and 4-segment (sub-task) IDs (ENC-FTR-056).
    Raises ValueError if format is invalid or prefix unknown.
    """
    record_id = record_id.strip().upper()
    parts = record_id.split("-")
    if len(parts) < 3 or len(parts) > 4:
        raise ValueError(f"Invalid record ID format: {record_id!r}. Expected PREFIX-TYPE-NNN or PREFIX-TYPE-NNN-SS")
    prefix = parts[0]
    type_seg = parts[1]
    project_id = _resolve_prefix(prefix)
    record_type = _ID_SEGMENT_TO_TYPE.get(type_seg)
    if not record_type:
        raise ValueError(f"Unknown type segment {type_seg!r} in {record_id!r}")
    return project_id, record_type, record_id


def _unwrap_tracker_envelope(resp: Dict[str, Any], record_type: str) -> Dict[str, Any]:
    """Unwrap the tracker-mutation backend's per-record-type response envelope.

    Every record type's GET response nests the record under a top-level
    "record" key -- except escalation: _handle_escalation_get (backend
    tracker_mutation lambda) nests it under "escalation" instead. Plain
    ``resp.get("record", resp)`` found no "record" key for an escalation
    response and fell through to the whole ``{"success": ..., "escalation":
    {...}}`` wrapper, leaving every field (status/title/priority/...) empty.
    See ENC-ISS-699 / ENC-TSK-P89.
    """
    if record_type == "escalation":
        return resp.get("escalation", resp)
    return resp.get("record", resp)


def _tracker_key(record_id: str) -> Dict[str, Dict]:
    """Convert a record ID like 'DVP-TSK-245' or 'DVP-TSK-245-0A' into DynamoDB key dict."""
    record_id = record_id.strip().upper()
    parts = record_id.split("-")
    if len(parts) < 3 or len(parts) > 4:
        raise ValueError(f"Invalid record ID format: {record_id!r}. Expected PREFIX-TYPE-NNN or PREFIX-TYPE-NNN-SS")
    prefix = parts[0]
    type_seg = parts[1]
    project_name = _resolve_prefix(prefix)
    record_type = _ID_SEGMENT_TO_TYPE.get(type_seg)
    if not record_type:
        raise ValueError(f"Unknown type segment {type_seg!r} in {record_id!r}")
    sk = f"{record_type}#{record_id}"
    return {"project_id": _ser_s(project_name), "record_id": _ser_s(sk)}


def _classify_related_ids(related_ids: List[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for rid in related_ids:
        rid_u = rid.strip().upper()
        parts = rid_u.split("-")
        if len(parts) < 2:
            continue
        type_seg = parts[1]
        rtype = {"TSK": "task", "ISS": "issue", "FTR": "feature"}.get(type_seg)
        if not rtype:
            continue
        field = f"related_{rtype}_ids"
        out.setdefault(field, []).append(rid_u)
    return out


def _tracker_counter_key(project_id: str, record_type: str) -> Dict[str, Dict[str, str]]:
    return {
        "project_id": _ser_s(project_id),
        "record_id": _ser_s(f"{_TRACKER_COUNTER_PREFIX}{record_type}"),
    }


_BASE36_CHARS_MCP = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _b36_to_str_mcp(v: int) -> str:
    r = []
    for _ in range(3):
        r.append(_BASE36_CHARS_MCP[v % 36])
        v //= 36
    return "".join(reversed(r))

def _str_to_b36_mcp(s: str) -> int:
    result = 0
    for ch in s:
        idx = _BASE36_CHARS_MCP.find(ch)
        if idx < 0:
            raise ValueError(f"Invalid base-36 character {ch!r}")
        result = result * 36 + idx
    return result

def _is_legacy_pattern_mcp(s: str) -> bool:
    if s.isdigit():
        return True
    if len(s) == 3 and s[0].isalpha() and s[1:].isdigit():
        num = int(s[1:])
        if 1 <= num <= 99:
            return True
    return False

_EXT_B36_TO_COUNTER_MCP: dict = {}
_EXT_COUNTER_TO_B36_MCP: list = []

def _init_ext_tables_mcp():
    idx = 0
    for v in range(46656):
        s = _b36_to_str_mcp(v)
        if not _is_legacy_pattern_mcp(s):
            _EXT_COUNTER_TO_B36_MCP.append(v)
            _EXT_B36_TO_COUNTER_MCP[v] = 3574 + idx
            idx += 1

_init_ext_tables_mcp()


def _encode_base36(n: int) -> str:
    """Encode a non-negative integer into a 3-char sequence (ENC-FTR-056)."""
    if n < 0:
        raise ValueError(f"Counter must be >= 0, got {n}")
    if n > 46655:
        raise ValueError(f"Base-36 capacity exhausted at counter {n}.")
    if n <= 999:
        return str(n).zfill(3)
    offset = n - 1000
    letter_index = offset // 99
    number = (offset % 99) + 1
    if letter_index <= 25:
        return chr(65 + letter_index) + str(number).zfill(2)
    ext_idx = n - 3574
    return _b36_to_str_mcp(_EXT_COUNTER_TO_B36_MCP[ext_idx])


def _decode_base36(s: str) -> int:
    """Decode a sequence string back into an integer (ENC-FTR-056)."""
    if not s:
        raise ValueError("Empty sequence")
    s = s.upper()
    if s.isdigit():
        return int(s)
    if len(s) == 3 and s[0].isalpha() and s[1:].isdigit():
        letter_index = ord(s[0]) - 65
        number = int(s[1:])
        if 0 <= letter_index <= 25 and 1 <= number <= 99:
            return 1000 + (letter_index * 99) + (number - 1)
    try:
        b36_val = _str_to_b36_mcp(s)
    except ValueError:
        raise ValueError(f"Invalid sequence: {s!r}")
    counter = _EXT_B36_TO_COUNTER_MCP.get(b36_val)
    if counter is not None:
        return counter
    raise ValueError(f"Invalid sequence: {s!r}")


def _record_numeric_suffix(record_id: str) -> Optional[int]:
    parts = str(record_id).strip().split("-")
    if len(parts) < 3:
        return None
    try:
        return _decode_base36(parts[2])
    except ValueError:
        return None


def _max_existing_tracker_number(ddb: Any, project_id: str, record_type: str) -> int:
    kwargs: Dict[str, Any] = {
        "TableName": TRACKER_TABLE,
        "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :rtype_prefix)",
        "ExpressionAttributeValues": {
            ":pid": _ser_s(project_id),
            ":rtype_prefix": _ser_s(f"{record_type}#"),
        },
        "ProjectionExpression": "record_id",
    }
    max_num = 0
    while True:
        query_resp = ddb.query(**kwargs)
        for item in query_resp.get("Items", []):
            sk = _deser_val(item.get("record_id", {}))
            human_id = sk.split("#", 1)[1] if "#" in sk else sk
            parsed = _record_numeric_suffix(human_id)
            if parsed is not None:
                max_num = max(max_num, parsed)
        last_key = query_resp.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return max_num


def _next_tracker_record_id(ddb: Any, project_id: str, prefix: str, record_type: str) -> str:
    type_suffix = _TRACKER_TYPE_SUFFIX.get(record_type, "TSK")
    counter_key = _tracker_counter_key(project_id, record_type)
    counter_item = ddb.get_item(
        TableName=TRACKER_TABLE,
        Key=counter_key,
        ConsistentRead=True,
    ).get("Item")

    seed_num = 0
    if not counter_item:
        seed_num = _max_existing_tracker_number(ddb, project_id, record_type)

    now = _now_z()
    update_resp = ddb.update_item(
        TableName=TRACKER_TABLE,
        Key=counter_key,
        UpdateExpression=(
            "SET next_num = if_not_exists(next_num, :seed) + :one, "
            "updated_at = :now, "
            "created_at = if_not_exists(created_at, :now), "
            "record_type = if_not_exists(record_type, :counter_type), "
            "item_id = if_not_exists(item_id, :counter_item_id)"
        ),
        ExpressionAttributeValues={
            ":seed": {"N": str(seed_num)},
            ":one": {"N": "1"},
            ":now": _ser_s(now),
            ":counter_type": _ser_s("counter"),
            ":counter_item_id": _ser_s(f"COUNTER-{record_type.upper()}"),
        },
        ReturnValues="UPDATED_NEW",
    )
    attrs = update_resp.get("Attributes", {})
    next_num_attr = attrs.get("next_num", {"N": str(seed_num + 1)})
    next_num = int(str(next_num_attr.get("N", str(seed_num + 1))))
    return f"{prefix}-{type_suffix}-{_encode_base36(next_num)}"


def _is_conditional_check_failed(exc: Exception) -> bool:
    if not isinstance(exc, ClientError):
        return False
    return str(exc.response.get("Error", {}).get("Code", "")) == "ConditionalCheckFailedException"


def _is_s3_not_found_error(exc: Exception) -> bool:
    """Return True when an S3 exception represents a missing object."""
    if isinstance(exc, ClientError):
        code = str(exc.response.get("Error", {}).get("Code", "")).strip()
        if code in {"NoSuchKey", "NotFound", "404"}:
            return True
        status = str(exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", "")).strip()
        if status == "404":
            return True

    msg = str(exc)
    return (
        "NoSuchKey" in msg
        or "NotFound" in msg
        or "404" in msg
    )


def _dedupe_preserve_order(values: List[str]) -> List[str]:
    seen: set[str] = set()
    out: List[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _looks_char_split(value: Any) -> bool:
    if not isinstance(value, list) or len(value) < 6:
        return False
    return all(
        isinstance(part, str)
        and len(part) == 1
        and bool(_SINGLE_CHAR_TOKEN_RE.match(part))
        for part in value
    )


def _try_parse_json_container(raw: str) -> Optional[Any]:
    text = raw.strip()
    if len(text) < 2:
        return None
    if not ((text[0] == "[" and text[-1] == "]") or (text[0] == "{" and text[-1] == "}")):
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _coerce_relation_id_list(value: Any, field_name: str) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        parsed = _try_parse_json_container(text)
        if parsed is not None:
            return _coerce_relation_id_list(parsed, field_name)
        return _dedupe_preserve_order(
            [token.strip().upper() for token in text.split(",") if token.strip()]
        )
    if isinstance(value, (tuple, set)):
        value = list(value)
    if isinstance(value, list):
        if _looks_char_split(value):
            return _coerce_relation_id_list("".join(value), field_name)
        out: List[str] = []
        for entry in value:
            if entry is None:
                continue
            if not isinstance(entry, str):
                raise ValueError(
                    f"{field_name} expects relation IDs as strings; got {type(entry).__name__}"
                )
            text = entry.strip()
            if not text:
                continue
            parsed = _try_parse_json_container(text)
            if parsed is not None:
                out.extend(_coerce_relation_id_list(parsed, field_name))
                continue
            out.extend(token.strip().upper() for token in text.split(",") if token.strip())
        return _dedupe_preserve_order(out)
    raise ValueError(f"{field_name} must be a string or list of strings")


def _normalize_depends_on(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        parsed = _try_parse_json_container(text)
        if parsed is not None:
            return _normalize_depends_on(parsed)
        value = _coerce_relation_id_list(text, "depends_on")

    if isinstance(value, (tuple, set)):
        value = list(value)

    if isinstance(value, list):
        if _looks_char_split(value):
            return _normalize_depends_on("".join(value))

        grouped: Dict[str, List[str]] = {rtype: [] for rtype in _DEPENDENCY_TYPES}
        unknown: List[str] = []

        for entry in value:
            if entry is None:
                continue
            if isinstance(entry, dict):
                dep_type = str(entry.get("type", "")).strip().lower()
                if dep_type not in _DEPENDENCY_TYPES:
                    raise ValueError(
                        "depends_on object entries must include type in {task, issue, feature}"
                    )
                dep_ids = _coerce_relation_id_list(entry.get("ids"), "depends_on")
                if dep_ids:
                    grouped[dep_type].extend(dep_ids)
                continue
            if isinstance(entry, (str, list, tuple, set)):
                dep_ids = _coerce_relation_id_list(entry, "depends_on")
                for rid in dep_ids:
                    parts = rid.split("-")
                    rtype = _ID_SEGMENT_TO_TYPE.get(parts[1]) if len(parts) >= 3 else None
                    if rtype:
                        grouped[rtype].append(rid)
                    else:
                        unknown.append(rid)
                continue
            raise ValueError(
                f"depends_on entries must be strings or {{type, ids}} objects; got {type(entry).__name__}"
            )

        out: List[Any] = []
        for dep_type in _DEPENDENCY_TYPES:
            dep_ids = _dedupe_preserve_order(grouped[dep_type])
            if dep_ids:
                out.append({"type": dep_type, "ids": dep_ids})
        out.extend(_dedupe_preserve_order(unknown))
        return out

    raise ValueError("depends_on must be a string, list, or object list")


def _normalize_relation_field(field: str, value: Any) -> Any:
    if field in _RELATION_ID_FIELDS:
        return _coerce_relation_id_list(value, field)
    if field == "depends_on":
        return _normalize_depends_on(value)
    return value


def _field_value_for_note(value: Any, max_len: int = 220) -> str:
    if isinstance(value, (list, dict)):
        rendered = json.dumps(value, separators=(", ", ": "))
    else:
        rendered = str(value)
    if len(rendered) <= max_len:
        return rendered
    return rendered[: max_len - 3] + "..."


def _normalize_string_list(value: Any) -> Optional[List[str]]:
    """Normalize a string/list[str] into non-empty trimmed strings."""
    if value is None:
        return []
    if isinstance(value, str):
        source = [value]
    elif isinstance(value, list):
        source = value
    else:
        return None

    out: List[str] = []
    for entry in source:
        if not isinstance(entry, str):
            return None
        stripped = entry.strip()
        if stripped:
            out.append(stripped)
    return out


def _normalize_optional_bool(value: Any, field_name: str) -> Optional[bool]:
    """Normalize optional bool-like values."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"true", "t", "1", "yes", "y", "on"}:
            return True
        if text in {"false", "f", "0", "no", "n", "off"}:
            return False
    raise ValueError(f"{field_name} must be a boolean.")


def _normalize_coordination_request_id(value: Any) -> str:
    """Normalize coordination or dispatch request identifiers."""
    if value is None:
        return ""
    text = str(value).strip().upper()
    if not text:
        return ""
    if not _COORDINATION_REQUEST_ID_RE.fullmatch(text):
        raise ValueError(
            "coordination_request_id must match CRQ-* or DSP-* "
            "with only uppercase letters, numbers, or hyphens."
        )
    return text


def _normalize_env_string_list(raw: Any) -> List[str]:
    if raw in (None, "", []):
        return []
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        parsed: Any = None
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
        if isinstance(parsed, list):
            source = parsed
        else:
            source = text.split(",")
    elif isinstance(raw, list):
        source = raw
    else:
        return []

    out: List[str] = []
    for entry in source:
        if entry is None:
            continue
        value = str(entry).strip()
        if value and value not in out:
            out.append(value)
    return out


def _configured_raw_tool_allowlist() -> Optional[set[str]]:
    raw_tools = _normalize_env_string_list(
        os.environ.get("COORDINATION_ALLOWED_RAW_TOOLS_JSON")
        or os.environ.get("COORDINATION_ALLOWED_RAW_TOOLS")
    )
    if raw_tools:
        return set(raw_tools)

    legacy_tools = [
        tool
        for tool in _normalize_env_string_list(
            os.environ.get("COORDINATION_ALLOWED_TOOLS_JSON")
            or os.environ.get("COORDINATION_ALLOWED_TOOLS")
        )
        if tool not in _CODE_MODE_TOOL_SET
    ]
    if legacy_tools:
        return set(legacy_tools)
    return None


def _raw_tool_allowed(tool_name: str) -> bool:
    allowlist = _configured_raw_tool_allowlist()
    if allowlist is None:
        return True
    return str(tool_name or "").strip() in allowlist


def _tool_content_to_plain(content: list[TextContent]) -> Any:
    texts = [item.text for item in content if hasattr(item, "text")]
    if not texts:
        return None
    if len(texts) == 1:
        text = texts[0]
        if isinstance(text, str):
            stripped = text.strip()
            if stripped.startswith("{") or stripped.startswith("["):
                try:
                    return json.loads(stripped)
                except json.JSONDecodeError:
                    pass
        return text

    parsed_items: List[Any] = []
    for text in texts:
        if isinstance(text, str):
            stripped = text.strip()
            if stripped.startswith("{") or stripped.startswith("["):
                try:
                    parsed_items.append(json.loads(stripped))
                    continue
                except json.JSONDecodeError:
                    pass
        parsed_items.append(text)
    return parsed_items


async def _invoke_raw_tool(
    name: str,
    arguments: Dict[str, Any],
    *,
    require_allowlist: bool = True,
) -> Dict[str, Any]:
    tool_name = str(name or "").strip()
    if not tool_name:
        raise ValueError("tool name is required")
    if tool_name in _CODE_MODE_TOOL_SET:
        raise ValueError(f"Meta tool '{tool_name}' cannot be invoked as a raw tool")
    if require_allowlist and not _raw_tool_allowed(tool_name):
        raise PermissionError(f"Raw tool '{tool_name}' is outside the current session boundary")

    def _lookup() -> Any:
        found = _TOOL_HANDLERS.get(tool_name)
        if found is None:
            raise ValueError(f"Unknown raw tool '{tool_name}'")
        return found

    # ENC-TSK-S26-0A: every execute step (and any direct write tool) emits one [WRITE-AUDIT] line.
    step_index = _EXECUTE_STEP_INDEX.get()
    if step_index is not None or tool_name in WRITE_AUDIT_TOOLS:
        content = await _run_handler_with_write_audit(
            tool_name, arguments or {}, step_index=step_index, handler_lookup=_lookup,
        )
    else:
        content = await _lookup()(arguments or {})
    status = _tool_result_status(content)
    return {
        "tool": tool_name,
        "arguments": arguments or {},
        "content": content,
        "payload": _tool_content_to_plain(content),
        "status": status,
        "error_code": "" if status == "success" else _tool_error_code(content),
    }


def _meta_tool_success(
    tool_name: str,
    *,
    action: str = "",
    result: Any = None,
    mode: str = "",
    steps: Optional[List[Dict[str, Any]]] = None,
    underlying_calls: Optional[List[Dict[str, Any]]] = None,
    warnings: Optional[List[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    dry_run: bool = False,
    partial: bool = False,
) -> list[TextContent]:
    payload: Dict[str, Any] = {
        "success": True,
        "interface_mode": INTERFACE_MODE,
        "tool": tool_name,
    }
    if action:
        payload["action"] = action
    if mode:
        payload["mode"] = mode
    if result is not None:
        payload["result"] = result
    if steps is not None:
        payload["step_results"] = steps
    payload["dry_run"] = bool(dry_run)
    payload["partial"] = bool(partial)
    payload["underlying_calls"] = underlying_calls or []
    if metadata:
        payload["metadata"] = metadata
    if warnings:
        payload["warnings"] = warnings
    return _result_text(payload)


def _meta_tool_error(
    tool_name: str,
    *,
    code: str,
    message: str,
    action: str = "",
    mode: str = "",
    underlying_calls: Optional[List[Dict[str, Any]]] = None,
    details: Optional[Dict[str, Any]] = None,
) -> list[TextContent]:
    payload = _error_payload(code=code, message=message, details=details)
    payload["interface_mode"] = INTERFACE_MODE
    payload["tool"] = tool_name
    if action:
        payload["action"] = action
    if mode:
        payload["mode"] = mode
    payload["underlying_calls"] = underlying_calls or []
    return _result_text(payload)


def _result_text(data: Any) -> list:
    """Format a result as TextContent for MCP tool response."""
    if isinstance(data, str):
        return [TextContent(type="text", text=data)]
    return [TextContent(type="text", text=json.dumps(data, default=str))]


def _paginate(items: list, page_size: int, cursor: str | None, key_fn) -> tuple:
    """Client-side cursor pagination helper (ENC-TSK-820).

    Returns (page_items, next_cursor_or_None, total_count).
    key_fn(item) -> str  must produce a unique, deterministic sort key per item.
    cursor is a base64-encoded key value; items with key <= cursor are skipped.
    """
    total = len(items)
    page_size = max(1, min(page_size, 100))

    if cursor:
        try:
            decoded = base64.urlsafe_b64decode(cursor.encode()).decode()
        except Exception:
            decoded = ""
        # Skip past the cursor position
        start_idx = 0
        for i, item in enumerate(items):
            if key_fn(item) == decoded:
                start_idx = i + 1
                break
        items = items[start_idx:]

    page = items[:page_size]
    next_cursor = None
    if len(items) > page_size:
        last_key = key_fn(page[-1])
        next_cursor = base64.urlsafe_b64encode(last_key.encode()).decode()

    return page, next_cursor, total


def _error_payload(
    code: str,
    message: str,
    retryable: bool = False,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "success": False,
        "error": {
            "code": code,
            "message": message,
            "retryable": retryable,
            "details": details or {},
        },
    }


def _error_result(msg: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=f"ERROR: {msg}")], isError=True)


def _tool_input_hash(arguments: Dict[str, Any]) -> str:
    payload = json.dumps(arguments or {}, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _tool_result_status(content: list[TextContent]) -> str:
    if not content:
        return "error"
    text = content[0].text if hasattr(content[0], "text") else ""
    if isinstance(text, str) and text.startswith("ERROR:"):
        return "error"
    try:
        parsed = json.loads(text) if isinstance(text, str) else {}
        if isinstance(parsed, dict) and parsed.get("error"):
            return "error"
    except Exception:
        pass
    return "success"


def _tool_error_code(content: list[TextContent]) -> str:
    if not content:
        return "tool_error"
    text = content[0].text if hasattr(content[0], "text") else ""
    raw = str(text or "")
    normalized = raw.lower()
    if "governance_stale" in normalized:
        return "governance_stale"
    if "missing governance_hash" in normalized:
        return "governance_hash_missing"
    if "not found" in normalized:
        return "record_not_found"
    if "unknown tool" in normalized:
        return "unknown_tool"
    return "tool_error"


# -------------------------------------------------------------------
# ENC-TSK-S26-0A: write-path audit lines ([WRITE-AUDIT]), correlation_id (EMF removed by ENC-TSK-T75-0C)
# -------------------------------------------------------------------
WRITE_AUDIT_PREFIX = "[WRITE-AUDIT]"
CORRELATION_HEADER = "X-Correlation-Id"
# inbound client header -> audit-line field (BRD DOC-E32D0ED08473 s7.2)
CLIENT_AUDIT_HEADERS = {
    "x-enc-t-client-start": "t_client_start",
    "x-enc-client-session-reused": "client_session_reused",
    "x-enc-client-session-init-ms": "client_session_init_ms",
    "x-enc-client-tls-new": "client_tls_new",
    "x-enc-client-serialize-ms": "client_serialize_ms",
    "x-enc-surface": "surface",
}
# Write-capable tool handlers audited when called directly (execute steps are always audited).
WRITE_AUDIT_TOOLS = frozenset({
    "tracker_create", "tracker_set", "documents_put", "documents_patch",
    "checkout_task", "release_task", "advance_task_status", "append_worklog",
    "checkout_recover",  # ENC-TSK-T66-0P
    "github_pr_open", "github_pr_merge", "github_pr_update_branch",  # ENC-TSK-T66-0C
    "github_commit_create",  # ENC-TSK-T66-0O
    "github_run_rerun", "github_run_start", "github_run_dispatch",  # ENC-TSK-T66-0R
    "github_pr_update", "github_pr_close", "github_pr_reopen",  # ENC-TSK-T66-0Q
    "github_pr_ready", "github_pr_label",  # ENC-TSK-U07
    "github_train_board", "github_train_leave", "github_train_seat",  # ENC-TSK-V53
    "github_train_depart", "github_train_drop", "github_train_merge",
})
_RECORD_ID_ARGS = ("record_id", "task_id", "issue_id", "feature_id", "plan_id", "document_id", "id")

_cold_start_pending = True  # flipped by the first Lambda invocation in this container
_REQUEST_CTX: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar(
    "enc_write_audit_request_ctx", default=None
)  # mutable per-invocation dict (shared with child tasks)
_CALL_STATE: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar(
    "enc_write_audit_call_state", default=None
)  # mutable per-tool-call dict (governance + invoke timings)


def _begin_request_context(context: Any = None) -> Dict[str, Any]:
    """Called at Lambda entry: captures aws_request_id and consumes the cold-start flag."""
    global _cold_start_pending
    cold = _cold_start_pending
    _cold_start_pending = False
    rid = str(getattr(context, "aws_request_id", "") or "") or str(uuid.uuid4())
    ctx: Dict[str, Any] = {
        "request_id": rid,
        "correlation_id": "",
        "client": {},
        "cold_start": cold,
        "init_ms": int((time.perf_counter() - _MODULE_T0) * 1000) if cold else 0,
    }
    _REQUEST_CTX.set(ctx)
    return ctx


def _absorb_request_headers(headers: Optional[Dict[str, Any]]) -> None:
    """Once inbound headers are known: correlation_id (accepted or minted) + client passthrough fields."""
    ctx = _REQUEST_CTX.get()
    if ctx is None:
        ctx = _begin_request_context(None)
    lowered = {str(k).lower(): v for k, v in (headers or {}).items()}
    ctx["correlation_id"] = str(lowered.get(CORRELATION_HEADER.lower()) or "").strip() or str(uuid.uuid4())
    for header, field in CLIENT_AUDIT_HEADERS.items():
        if lowered.get(header) not in (None, ""):
            ctx["client"][field] = lowered[header]


def _current_correlation_id() -> str:
    ctx = _REQUEST_CTX.get()
    if ctx is None:
        ctx = _begin_request_context(None)
    if not ctx.get("correlation_id"):
        ctx["correlation_id"] = str(uuid.uuid4())
    return str(ctx["correlation_id"])


def _with_correlation(
    headers: Dict[str, str], payload: Optional[Dict[str, Any]], method: str
) -> Optional[Dict[str, Any]]:
    """Set X-Correlation-Id on outbound headers (in place); return payload carrying correlation_id for POST/PUT/PATCH."""
    cid = _current_correlation_id()
    headers[CORRELATION_HEADER] = cid
    if isinstance(payload, dict) and method.upper() in ("POST", "PUT", "PATCH") and "correlation_id" not in payload:
        return {**payload, "correlation_id": cid}
    return payload


def _note_invoke(ms: float) -> None:
    """Accumulate urlopen round-trip time into the active tool call's t_invoke_ms."""
    state = _CALL_STATE.get()
    if state is not None:
        state["t_invoke_ms"] = state.get("t_invoke_ms", 0.0) + ms


def _note_invoke_mode(mode: str) -> None:
    """ENC-TSK-S28-0F: record how the active tool call reached a write tool Lambda (direct | http | direct_fallback).

    direct_fallback outranks everything (it is the signal ops alarm on); otherwise the first write wins.
    """
    state = _CALL_STATE.get()
    if state is None:
        return
    if mode == "direct_fallback" or not state.get("invoke_mode"):
        state["invoke_mode"] = mode


def _write_audit_note(fields: Dict[str, Any]) -> None:
    """Emit a bare `[WRITE-AUDIT] {json}` line (no EMF): used for direct-invoke fallback events."""
    in_lambda = bool(os.environ.get("AWS_LAMBDA_FUNCTION_NAME") or os.environ.get("ENCELADUS_WRITE_AUDIT_STDOUT"))
    stream = sys.stdout if in_lambda else sys.stderr
    try:
        print(f"{WRITE_AUDIT_PREFIX} {json.dumps(fields, sort_keys=True, default=str)}", file=stream, flush=True)
    except Exception:  # audit must never break a write
        logger.debug("write-audit note emit failed", exc_info=True)


def _write_audit_line(fields: Dict[str, Any]) -> None:
    """Emit one `[WRITE-AUDIT] {json}` line (no EMF envelope since ENC-TSK-T75-0C).

    stdout in Lambda (CloudWatch); stderr elsewhere so the stdio MCP transport is never corrupted.
    """
    in_lambda = bool(os.environ.get("AWS_LAMBDA_FUNCTION_NAME") or os.environ.get("ENCELADUS_WRITE_AUDIT_STDOUT"))
    stream = sys.stdout if in_lambda else sys.stderr
    try:
        print(f"{WRITE_AUDIT_PREFIX} {json.dumps(fields, sort_keys=True, default=str)}", file=stream, flush=True)
        # ENC-TSK-T75-0C (E-B4): the Enceladus/WritePath EMF series (server_total_ms, cold_start; dimension tool)
        # is no longer emitted -- no alarm or dashboard read it and gamma wrote into production's series.
        # server_total_ms and cold_start stay fields of the line above.
    except Exception:  # audit must never break a write
        logger.debug("write-audit emit failed", exc_info=True)


def _audit_attempt_outcome(content: Any) -> str:
    """success | rejected (governance/validation refusal) | error (ENC-TSK-S26-0A; query pack S26-0D reads `success`)."""
    try:
        if _tool_result_status(content) == "success":
            return "success"
        code = _tool_error_code(content)
        text = str(getattr(content[0], "text", "") if content else "").lower()
        if code in ("governance_stale", "governance_hash_missing", "record_not_found") or any(
            m in text for m in ("http 400", "http 403", "http 404", "http 409", "http 412", "http 422", "rejected")
        ):
            return "rejected"
    except Exception:
        pass
    return "error"


def _build_write_audit_fields(
    name: str, args: Dict[str, Any], step_index: Optional[int], *,
    server_total_ms: int, t_route_ms: int, state: Dict[str, Any],
) -> Dict[str, Any]:
    ctx = _REQUEST_CTX.get() or _begin_request_context(None)
    record_id = next((str(args[k]) for k in _RECORD_ID_ARGS if args.get(k)), None)
    idem = next((str(args[k]) for k in ("idempotency_key", "Idempotency-Key", "idempotencyKey") if args.get(k)), None)
    gov_in = str(args.get("governance_hash") or "")
    fields: Dict[str, Any] = {
        "correlation_id": _current_correlation_id(),
        "request_id": ctx["request_id"],
        "session_id": args.get("active_agent_session_id") or None,
        "tool": name,
        "project_id": args.get("project_id") or None,
        "record_id": record_id,
        "idempotency_key": idem,
        "execute_step_index": step_index,
        "surface": "mcp_server",
        "attempt_outcome": state.get("attempt_outcome", "error"),
        "success": state.get("attempt_outcome", "error") == "success",
        "dry_run": bool(args.get("dry_run")),
        "server_total_ms": server_total_ms,
        "cold_start": bool(ctx.get("cold_start")),
        "init_ms": int(ctx.get("init_ms") or 0),
        "invoke_mode": state.get("invoke_mode", "none"),  # ENC-TSK-S28-0F: direct | http | direct_fallback | none
        "hops": 1 if state.get("invoke_mode", "none") in ("direct", "none") else 2,
        "t_route_ms": t_route_ms,
        "t_governance_ms": int(state.get("t_governance_ms", 0)),
        "governance_cache_hit": state.get("governance_cache_hit"),
        "governance_hash_in": gov_in[:16] or None,
        "governance_hash_verified": bool(state.get("governance_hash_verified", False)),
        "t_invoke_ms": int(state.get("t_invoke_ms", 0)),
        "memory_mb": os.environ.get("AWS_LAMBDA_FUNCTION_MEMORY_SIZE"),
        "runtime": sys.version.split()[0],
        "arch": platform.machine(),
        "function_version": os.environ.get("AWS_LAMBDA_FUNCTION_VERSION"),
    }
    fields.update(ctx.get("client") or {})  # client "surface" header overrides the default when sent
    return fields


async def _run_handler_with_write_audit(
    name: str, args: Dict[str, Any], *, step_index: Optional[int], handler_lookup: Any,
) -> Any:
    """Look up and await a tool handler, emitting one write-audit line. handler_lookup() returns the handler or raises."""
    state: Dict[str, Any] = {}
    token = _CALL_STATE.set(state)
    started = time.perf_counter()
    t_route_ms = 0
    try:
        handler = handler_lookup()
        t_route_ms = int((time.perf_counter() - started) * 1000)
        result = await handler(args)
        state["attempt_outcome"] = _audit_attempt_outcome(result)
        return result
    except BaseException:
        state.setdefault("attempt_outcome", "error")
        raise
    finally:
        _CALL_STATE.reset(token)
        try:
            _write_audit_line(_build_write_audit_fields(
                name, args, step_index,
                server_total_ms=int((time.perf_counter() - started) * 1000),
                t_route_ms=t_route_ms, state=state,
            ))
        except Exception:
            logger.debug("write-audit build failed", exc_info=True)


def _audit_tool_invocation(
    name: str,
    arguments: Dict[str, Any],
    status: str,
    *,
    latency_ms: int = 0,
    error_code: str = "",
) -> None:
    request_id = str(arguments.get("coordination_request_id") or arguments.get("request_id") or "")
    invocation_id = str(arguments.get("invocation_id") or f"mcpi-{uuid.uuid4().hex[:20]}")
    caller_identity = str(arguments.get("caller_identity") or "unknown")
    payload = {
        "invocation_id": invocation_id,
        "caller_identity": caller_identity,
        "request_id": request_id,
        "dispatch_id": str(arguments.get("dispatch_id") or ""),
        "tool_name": name,
        "input_hash": _tool_input_hash(arguments),
        "result_status": status,
        "latency_ms": int(max(0, latency_ms)),
        "error_code": str(error_code or ""),
        "timestamp": _now_z(),
    }
    logger.info("[AUDIT] %s", json.dumps(payload, sort_keys=True))


_governance_hash_api_cache: Optional[str] = None
_governance_hash_api_cache_at: float = 0.0
_GOVERNANCE_HASH_API_TTL = 60.0  # seconds


def _get_canonical_governance_hash_ddb() -> str:
    """Read governance_hash from the canonical governance-version DDB record (ENC-TSK-I27).

    Uses GOVERNANCE_VERSION_TABLE env var (default: "governance-version"). Bypasses HTTP
    entirely — valid even when coordination API is unreachable.
    """
    ddb = _get_ddb()
    resp = ddb.get_item(
        TableName=GOVERNANCE_VERSION_TABLE,
        Key={"version_id": {"S": GOVERNANCE_VERSION_RECORD_ID}},
        ConsistentRead=True,
    )
    item = resp.get("Item", {})
    h = str((item.get("governance_hash") or {}).get("S", "")).strip()
    if not h:
        raise RuntimeError(
            f"Canonical governance-version record missing or empty "
            f"(table={GOVERNANCE_VERSION_TABLE}, key={GOVERNANCE_VERSION_RECORD_ID})"
        )
    return h


def _get_governance_hash_via_api() -> str:
    """Fetch governance hash from HTTP API with short TTL cache.

    Resolution order (ENC-TSK-I29):
      1) governance API /hash (canonical DDB-backed after I29 coordination_api cutover)
      2) health API governance_hash (auth-safe HTTP fallback)
      3) canonical governance-version DDB direct read (bypasses HTTP entirely)
      4) local computation from S3 catalog (last resort; no docstore path)
    """
    global _governance_hash_api_cache, _governance_hash_api_cache_at
    now = time.time()
    if _governance_hash_api_cache and (now - _governance_hash_api_cache_at) < _GOVERNANCE_HASH_API_TTL:
        return _governance_hash_api_cache

    def _cache_and_return(value: str) -> str:
        nonlocal now
        global _governance_hash_api_cache, _governance_hash_api_cache_at
        _governance_hash_api_cache = value
        _governance_hash_api_cache_at = now
        return value

    try:
        resp = _governance_api_request("GET", "/hash")
        h = str(resp.get("governance_hash") or "").strip()
        if h:
            return _cache_and_return(h)
    except Exception:
        pass

    # Fallback for auth-gated environments where /hash cannot be called directly.
    try:
        health = _health_api_request()
        h = str(health.get("governance_hash") or "").strip()
        if h:
            return _cache_and_return(h)
    except Exception:
        pass

    # Canonical DDB direct read — bypasses HTTP auth and coordination API dependency.
    try:
        h = _get_canonical_governance_hash_ddb()
        if h:
            return _cache_and_return(h)
    except Exception:
        pass

    # Final fallback: local S3 catalog computation (no docstore path).
    return _compute_governance_hash()


def _cache_governance_hash(value: str) -> None:
    global _governance_hash_api_cache, _governance_hash_api_cache_at
    _governance_hash_api_cache = value
    _governance_hash_api_cache_at = time.time()
    _gov_cache_store(value)


# ENC-TSK-S28-0C: verified-hash cache. {hash, loaded_at}; only ever populated from the canonical record, the
# governance-update response, or (fallback) the legacy resolver. Validation stays strict: a hash is accepted only if
# it equals the cached hash AND the entry is younger than GOVERNANCE_PROBE_TTL_S, else the source is re-read.
_GOV_CACHE: Dict[str, Any] = {"hash": "", "loaded_at": 0.0}


def _gov_cache_store(value: str) -> None:
    _GOV_CACHE["hash"] = value
    _GOV_CACHE["loaded_at"] = time.time()


def _gov_cache_fresh() -> bool:
    return bool(_GOV_CACHE["hash"]) and (time.time() - float(_GOV_CACHE["loaded_at"])) < GOVERNANCE_PROBE_TTL_S


def _gov_cache_would_hit(provided: str) -> bool:
    return _gov_cache_fresh() and provided == _GOV_CACHE["hash"]


def _gov_refetch_verified() -> str:
    """One authoritative read: canonical version record, else the legacy resolver chain (cache bypassed)."""
    global _governance_hash_api_cache, _governance_hash_api_cache_at
    try:
        h = _get_canonical_governance_hash_ddb()
        if h:
            _governance_hash_api_cache, _governance_hash_api_cache_at = h, time.time()
            _gov_cache_store(h)
            return h
    except Exception:
        pass
    # Fallback: whatever _get_governance_hash_via_api falls back to today. Drop its 60 s cache first so a rotation
    # cannot be masked by a stale legacy entry.
    _governance_hash_api_cache, _governance_hash_api_cache_at = None, 0.0
    h = _get_governance_hash_via_api()
    _gov_cache_store(h)
    return h


def _gov_cache_preload() -> None:
    if not GOVERNANCE_CACHE_PRELOAD:
        return
    try:
        _gov_cache_store(_get_canonical_governance_hash_ddb())
    except Exception:
        pass  # cold cache; first validation fetches


def _current_governance_hash_for_validation(provided: str) -> str:
    """Resolve the current governance hash for validation (ENC-TSK-S28-0C).

    Hit: provided == cached hash and entry younger than GOVERNANCE_PROBE_TTL_S -> no network call.
    Otherwise (mismatch, cold, or TTL probe due): exactly one re-read of the canonical record (legacy resolver on
    failure), cache updated; the caller rejects if the provided hash still differs.
    """
    if _gov_cache_would_hit(provided):
        return _GOV_CACHE["hash"]
    current = _gov_refetch_verified()
    return current


_gov_cache_preload()


def _execute_governance_probe(max_age_s: float) -> str:
    """ENC-TSK-S29-0A (ruling D4): current governance hash for the per-step execute re-check.

    Composed on the S28-0C in-process cache (``_GOV_CACHE``, keyed by hash, TTL GOVERNANCE_PROBE_TTL_S): a cached
    value that is fresh AND was loaded no earlier than ``max_age_s`` ago (i.e. at or after the batch started) is
    served with zero network hops; otherwise exactly one authoritative re-read of the canonical
    governance-version-current record goes through ``_gov_refetch_verified`` (which repopulates the cache), after
    which the remaining steps of the batch hit the cache. Never performs an uncached API read per step.
    Disabled (returns "") by ENCELADUS_EXECUTE_GOVERNANCE_PROBE=off, which execute treats as "no probe".
    """
    if os.environ.get("ENCELADUS_EXECUTE_GOVERNANCE_PROBE", "on").strip().lower() in ("off", "0", "false", "no"):
        return ""
    cached = str(_GOV_CACHE["hash"] or "")
    age = time.time() - float(_GOV_CACHE["loaded_at"])
    if cached and _gov_cache_fresh() and age <= max(max_age_s, 0.0):
        state = _CALL_STATE.get()
        if state is not None:
            state["governance_cache_hit"] = True
        return cached
    started = time.perf_counter()
    try:
        return _gov_refetch_verified()
    finally:
        state = _CALL_STATE.get()
        if state is not None:
            state["t_governance_ms"] = state.get("t_governance_ms", 0) + (time.perf_counter() - started) * 1000


def _timed_governance_validation(provided: str) -> str:
    """_current_governance_hash_for_validation + write-audit timing (t_governance_ms, cache hit)."""
    state = _CALL_STATE.get()
    cache_hit = _gov_cache_would_hit(provided)
    started = time.perf_counter()
    try:
        current = _current_governance_hash_for_validation(provided)
    finally:
        if state is not None:
            state["t_governance_ms"] = state.get("t_governance_ms", 0) + (time.perf_counter() - started) * 1000
            state["governance_cache_hit"] = bool(cache_hit)
    if state is not None:
        state["governance_hash_verified"] = provided == current
    return current


def _require_governance_hash(args: dict) -> Optional[str]:
    provided = str(args.get("governance_hash") or "").strip()
    if not provided:
        return "Missing governance_hash for write-capable MCP tool call"
    current = _timed_governance_validation(provided)
    if provided != current:
        return "GOVERNANCE_STALE: provided governance_hash does not match current governance bundle"
    return None


def _require_governance_hash_envelope(args: dict) -> Optional[Dict[str, Any]]:
    provided = str(args.get("governance_hash") or "").strip()
    if not provided:
        return _error_payload(
            "PERMISSION_DENIED",
            "Missing governance_hash for write-capable MCP tool call",
            retryable=False,
        )
    current = _timed_governance_validation(provided)
    if provided != current:
        fresh_local = _compute_governance_hash(force_refresh=True)
        return _error_payload(
            "GOVERNANCE_STALE",
            "provided governance_hash does not match current governance bundle",
            retryable=True,
            details={
                "provided": provided,
                "current": current,
                "fresh_local": fresh_local,
            },
        )
    return None


def _build_write_source(args: dict) -> Dict[str, Any]:
    """Build a structured write_source map for DynamoDB attribution.

    Stamps every MCP server write with channel + optional provider context,
    enabling downstream anomaly detection (ENC-ISS-009 Phase 0B).
    """
    return {
        "M": {
            "channel": _ser_s("mcp_server"),
            "provider": _ser_s(str(args.get("provider") or "")),
            "dispatch_id": _ser_s(str(args.get("dispatch_id") or "")),
            "coordination_request_id": _ser_s(
                str(args.get("coordination_request_id") or "")
            ),
            "timestamp": _ser_s(_now_z()),
        }
    }


def _write_source_note_suffix(args: dict) -> str:
    """Build an optional suffix for last_update_note with provider context."""
    provider = str(args.get("provider") or "")
    dispatch_id = str(args.get("dispatch_id") or "")
    parts = []
    if provider:
        parts.append(f"provider={provider}")
    if dispatch_id:
        parts.append(f"dispatch={dispatch_id}")
    return f" [{', '.join(parts)}]" if parts else ""


def _validate_session_ownership(
    existing_item: Dict[str, Any],
    args: dict,
    record_id: str,
) -> Optional[Dict[str, Any]]:
    """Validate caller has session ownership for writes to checked-out records.

    ENC-ISS-009 Phase 3A: When a task has active_agent_session=true, only the
    agent identified by active_agent_session_id may write to it. The caller
    identity is matched against both ``provider`` and ``dispatch_id`` args —
    dispatched sessions check out via dispatch_id, so either field matching
    the owning agent is sufficient.

    Returns an error payload if validation fails, None if the write is allowed.
    """
    item_data = _deser_item(existing_item)
    if not item_data.get("active_agent_session"):
        return None  # Not checked out — any caller can write

    owning_agent = str(item_data.get("active_agent_session_id") or "").strip()
    caller_provider = str(args.get("provider") or "").strip()
    caller_dispatch = str(args.get("dispatch_id") or "").strip()

    if not caller_provider and not caller_dispatch:
        return _error_payload(
            "SESSION_WRITE_REJECTED",
            f"Record '{record_id}' is checked out by agent '{owning_agent}'. "
            "You must provide your agent identity via the 'provider' or "
            "'dispatch_id' parameter to write to a checked-out record.",
        )

    # Match on either provider or dispatch_id
    if caller_provider == owning_agent or caller_dispatch == owning_agent:
        return None  # Caller matches session owner — write allowed

    caller_label = caller_provider or caller_dispatch
    return _error_payload(
        "SESSION_WRITE_REJECTED",
        f"Record '{record_id}' is checked out by agent '{owning_agent}', "
        f"but caller identifies as '{caller_label}'. Only the owning agent "
        "may write to a checked-out record.",
        retryable=True,
    )


def _error_code_from_http_status(status_code: int) -> str:
    if status_code == 404:
        return "NOT_FOUND"
    if status_code == 409:
        return "CONFLICT"
    if status_code == 429:
        return "RATE_LIMITED"
    if status_code == 408:
        return "TIMEOUT"
    if status_code in (401, 403):
        return "PERMISSION_DENIED"
    if 400 <= status_code < 500:
        return "INVALID_INPUT"
    if status_code >= 500:
        return "UPSTREAM_ERROR"
    return "UPSTREAM_ERROR"


# ENC-TSK-T66-0V: key rotation is only for a key the service did not accept.
# Every service of this family answers an unknown or missing key with 401 (checkout _is_authenticated,
# tracker/document/deploy/project/coordination _authenticate). A 403 means one of three things: the key was
# accepted but its scope is too narrow (another key may hold the scope, so that one still rotates), a gateway
# refusal with no typed body (rotates, as before), or the service's own typed refusal after it accepted the key
# (SCI_REQUIRED, a Cognito-only guard, ...). The last is final: trying another key cannot change it.
_KEY_SCOPE_REFUSAL = "internal key scope is insufficient"


def _refusal_envelope(body: Any) -> Dict[str, Any]:
    if isinstance(body, dict):
        envelope = body.get("error_envelope")
        if isinstance(envelope, dict):
            return envelope
        error = body.get("error")
        if isinstance(error, dict):
            return error
    return {}


def _refusal_text(body: Any) -> str:
    envelope = _refusal_envelope(body)
    text = envelope.get("message")
    if not text and isinstance(body, dict):
        text = body.get("error") if isinstance(body.get("error"), str) else body.get("message")
    return str(text or "").lower()


def _refusal_is_typed(body: Any) -> bool:
    """True when the service itself named the refusal (a code in its envelope, or an SCI failure mode)."""
    if _refusal_envelope(body).get("code"):
        return True
    return isinstance(body, dict) and bool(body.get("sci_failure_mode"))


def _key_not_accepted(status: int, body: Any) -> bool:
    """True when the next key is worth trying; False when this answer is the service's own and final."""
    if status == 401:
        return True
    if status != 403:
        return False
    if _KEY_SCOPE_REFUSAL in _refusal_text(body):
        return True
    return not _refusal_is_typed(body)


def _refusal_rank(status: int, body: Any) -> int:
    if status == 403 and _refusal_is_typed(body):
        return 2
    if status == 403:
        return 1
    return 0


def _best_refusal(refusals: List[Tuple[Any, ...]]) -> Tuple[Any, ...]:
    """The most informative of the refusals (status, body, ...): a typed one over a bare 403 over a 401.
    A tie keeps the earliest, so a keyed answer is never replaced by the keyless one."""
    best = refusals[0]
    for item in refusals[1:]:
        if _refusal_rank(item[0], item[1]) > _refusal_rank(best[0], best[1]):
            best = item
    return best


def _parse_refusal_text(text: str) -> Dict[str, Any]:
    try:
        parsed = json.loads(text) if text else {}
    except (ValueError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


_SCI_NEXT_STEPS = [
    "Call again with your own sci: the Session Claim ID that coordination agent.claim returned to this session.",
    "If you have no sci, register and claim a session (coordination agent.register, then agent.claim), then repeat the call with the sci it returns.",
    "The call is missing something this agent holds, so it is not an authority block: do not escalate it.",
]


def _with_sci_next_steps(envelope: Dict[str, Any]) -> Dict[str, Any]:
    """An SCI refusal is the agent's to fix: replace the generic advice (which can say to go to io)."""
    details = envelope.get("details") if isinstance(envelope.get("details"), dict) else {}
    if str(envelope.get("code") or "").upper() != "SCI_REQUIRED" and not details.get("sci_failure_mode"):
        return envelope
    fixed = dict(envelope)
    fixed["failure_classification"] = "deterministic-governance"
    fixed["recommended_next_actions"] = list(_SCI_NEXT_STEPS)
    return fixed



def _normalize_legacy_error_payload(
    response_body: Any,
    status_code: int,
    default_code: Optional[str] = None,
) -> Dict[str, Any]:
    if isinstance(response_body, dict):
        envelope = response_body.get("error_envelope")
        if isinstance(envelope, dict):
            code = str(envelope.get("code") or default_code or _error_code_from_http_status(status_code)).strip().upper()
            message = str(
                envelope.get("message")
                or response_body.get("error")
                or f"Request failed with status {status_code}"
            )
            retryable = bool(
                envelope.get(
                    "retryable",
                    code in {"TIMEOUT", "UPSTREAM_ERROR", "RATE_LIMITED"},
                )
            )
            details = envelope.get("details")
            if not isinstance(details, dict):
                details = {}
            merged_details = dict(details)
            for key, value in response_body.items():
                if key in {"success", "error", "error_envelope"}:
                    continue
                merged_details.setdefault(key, value)
            # ENC-TSK-H50 (ENC-ISS-142 gate #2): preserve any additional structured
            # fields the upstream service attached to its error_envelope — notably the
            # checkout-service escalation fields failure_classification and
            # recommended_next_actions (ENC-TSK-H49) — instead of flattening to the
            # canonical four keys. Start from the incoming envelope so unknown/future
            # keys survive the MCP boundary, then overlay the normalized fields.
            normalized_envelope = dict(envelope)
            normalized_envelope.update(
                {
                    "code": code,
                    "message": message,
                    "retryable": retryable,
                    "details": merged_details,
                }
            )
            normalized_envelope = _with_sci_next_steps(normalized_envelope)
            return {
                "success": False,
                "error": message,
                "error_envelope": normalized_envelope,
                **merged_details,
            }
        existing = response_body.get("error")
        if isinstance(existing, dict) and {"code", "message", "retryable"}.issubset(existing.keys()):
            return response_body
        if isinstance(existing, str):
            code = default_code or _error_code_from_http_status(status_code)
            return {
                "success": False,
                "error": existing,
                "error_envelope": {
                    "code": code,
                    "message": existing,
                    "retryable": code in {"TIMEOUT", "UPSTREAM_ERROR", "RATE_LIMITED"},
                    "details": {},
                },
            }
    code = default_code or _error_code_from_http_status(status_code)
    message = (
        response_body if isinstance(response_body, str)
        else f"Request failed with status {status_code}"
    )
    return {
        "success": False,
        "error": message,
        "error_envelope": {
            "code": code,
            "message": message,
            "retryable": code in {"TIMEOUT", "UPSTREAM_ERROR", "RATE_LIMITED"},
            "details": {},
        },
    }


def _deploy_api_request(
    method: str,
    path: str,
    payload: Optional[Dict[str, Any]] = None,
    query: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    base = DEPLOY_API_BASE.rstrip("/")
    route = path if path.startswith("/") else f"/{path}"
    url = f"{base}{route}"
    if query:
        encoded_qs = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        if encoded_qs:
            url = f"{url}?{encoded_qs}"
    headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    if DEPLOY_API_COOKIE:
        headers["Cookie"] = DEPLOY_API_COOKIE
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    else:
        body = None

    # Try configured deploy key first, then fallback candidates to survive auth-key drift/rotation.
    key_candidates: List[str] = []
    for candidate in (
        DEPLOY_API_INTERNAL_API_KEY,
        *DEPLOY_API_INTERNAL_API_KEYS,
        *COMMON_INTERNAL_API_KEYS,
    ):
        key = str(candidate or "").strip()
        if key and key not in key_candidates:
            key_candidates.append(key)
    if not key_candidates:
        key_candidates.append("")

    refusals: List[Tuple[int, Dict[str, Any]]] = []
    for idx, key in enumerate(key_candidates):
        attempt_headers = dict(headers)
        if key:
            attempt_headers["X-Coordination-Internal-Key"] = key
        req = urllib.request.Request(url=url, method=method.upper(), headers=attempt_headers, data=body)
        try:
            with urllib.request.urlopen(req, timeout=20, context=_SSL_CTX) as resp:
                text = resp.read().decode("utf-8")
                return json.loads(text) if text else {"success": True}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
            try:
                parsed = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                parsed = {"error": raw or str(exc)}
            if _key_not_accepted(exc.code, parsed):
                refusals.append((exc.code, parsed))
                if idx < len(key_candidates) - 1:
                    continue
                status, parsed = _best_refusal(refusals)
                return _normalize_legacy_error_payload(parsed, status)
            return _normalize_legacy_error_payload(parsed, exc.code)
        except urllib.error.URLError as exc:
            return _error_payload("UPSTREAM_ERROR", f"Deployment API unreachable: {exc}", retryable=True)
        except Exception as exc:  # pragma: no cover - defensive fallback
            return _error_payload("INTERNAL_ERROR", f"Deployment API request failed: {exc}", retryable=False)

    return _error_payload("PERMISSION_DENIED", "Authentication required", retryable=False)


def _changelog_api_request(
    method: str,
    path: str,
    query: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """HTTP client for the changelog API — mirrors _deploy_api_request."""
    base = CHANGELOG_API_BASE.rstrip("/")
    route = path if path.startswith("/") else f"/{path}"
    url = f"{base}{route}"
    if query:
        encoded_qs = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        if encoded_qs:
            url = f"{url}?{encoded_qs}"
    headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    if DEPLOY_API_COOKIE:
        headers["Cookie"] = DEPLOY_API_COOKIE

    key_candidates: List[str] = []
    for candidate in (
        DEPLOY_API_INTERNAL_API_KEY,
        *DEPLOY_API_INTERNAL_API_KEYS,
        *COMMON_INTERNAL_API_KEYS,
    ):
        key = str(candidate or "").strip()
        if key and key not in key_candidates:
            key_candidates.append(key)
    if not key_candidates:
        key_candidates.append("")

    refusals: List[Tuple[int, Dict[str, Any]]] = []
    for idx, key in enumerate(key_candidates):
        attempt_headers = dict(headers)
        if key:
            attempt_headers["X-Coordination-Internal-Key"] = key
        req = urllib.request.Request(url=url, method=method.upper(), headers=attempt_headers, data=None)
        try:
            with urllib.request.urlopen(req, timeout=20, context=_SSL_CTX) as resp:
                text = resp.read().decode("utf-8")
                return json.loads(text) if text else {"success": True}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
            try:
                parsed = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                parsed = {"error": raw or str(exc)}
            if _key_not_accepted(exc.code, parsed):
                refusals.append((exc.code, parsed))
                if idx < len(key_candidates) - 1:
                    continue
                status, parsed = _best_refusal(refusals)
                return _normalize_legacy_error_payload(parsed, status)
            return _normalize_legacy_error_payload(parsed, exc.code)
        except urllib.error.URLError as exc:
            return _error_payload("UPSTREAM_ERROR", f"Changelog API unreachable: {exc}", retryable=True)
        except Exception as exc:  # pragma: no cover - defensive fallback
            return _error_payload("INTERNAL_ERROR", f"Changelog API request failed: {exc}", retryable=False)

    return _error_payload("PERMISSION_DENIED", "Authentication required", retryable=False)


def _github_api_request(
    method: str,
    path: str,
    payload: Optional[Dict[str, Any]] = None,
    timeout: float = 20,
) -> Dict[str, Any]:
    """HTTP request to the GitHub integration API."""
    base = GITHUB_API_BASE.rstrip("/")
    route = path if path.startswith("/") else f"/{path}"
    url = f"{base}{route}"
    headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    if GITHUB_API_INTERNAL_API_KEY:
        headers["X-Coordination-Internal-Key"] = GITHUB_API_INTERNAL_API_KEY
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    else:
        body = None
    req = urllib.request.Request(url=url, method=method.upper(), headers=headers, data=body)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            text = resp.read().decode("utf-8")
            return json.loads(text) if text else {"success": True}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"error": raw or str(exc)}
        return _normalize_legacy_error_payload(parsed, exc.code)
    except urllib.error.URLError as exc:
        return _error_payload("UPSTREAM_ERROR", f"GitHub API unreachable: {exc}", retryable=True)
    except Exception as exc:
        return _error_payload("INTERNAL_ERROR", f"GitHub API request failed: {exc}", retryable=False)


def _is_authentication_required_error(payload: Dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False

    code = ""
    message = ""
    error_obj = payload.get("error")
    if isinstance(error_obj, dict):
        code = str(error_obj.get("code") or "").strip().upper()
        message = str(error_obj.get("message") or "")
    elif isinstance(error_obj, str):
        message = error_obj

    envelope = payload.get("error_envelope")
    if isinstance(envelope, dict):
        if not code:
            code = str(envelope.get("code") or "").strip().upper()
        if not message:
            message = str(envelope.get("message") or "")

    return code == "PERMISSION_DENIED" and "authentication required" in message.lower()


def _deploy_state_get_direct(project_id: str) -> Dict[str, Any]:
    key = f"{DEPLOY_CONFIG_PREFIX}/{project_id}/state.json"
    try:
        s3 = _get_s3()
        resp = s3.get_object(Bucket=DEPLOY_CONFIG_BUCKET, Key=key)
        payload = json.loads(resp["Body"].read().decode("utf-8"))
        if not isinstance(payload, dict):
            payload = {}
        return {"success": True, "project_id": project_id, **payload}
    except ClientError as exc:
        code = (exc.response or {}).get("Error", {}).get("Code", "")
        if code in {"NoSuchKey", "404", "NotFound"}:
            return {
                "success": True,
                "project_id": project_id,
                "state": "ACTIVE",
                "updated_at": None,
                "updated_by": "default",
                "reason": None,
            }
        return _error_payload(
            "UPSTREAM_ERROR",
            f"Failed to read deployment state directly: {exc}",
            retryable=True,
        )
    except Exception as exc:
        return _error_payload(
            "INTERNAL_ERROR",
            f"Failed to read deployment state directly: {exc}",
            retryable=False,
        )


def _deploy_history_direct(project_id: str, limit: int = 10) -> Dict[str, Any]:
    ddb = _get_ddb()
    results: List[Dict[str, Any]] = []
    kwargs: Dict[str, Any] = {
        "TableName": DEPLOY_TABLE,
        "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :prefix)",
        "ExpressionAttributeValues": {
            ":pid": _ser_s(project_id),
            ":prefix": _ser_s("deploy#"),
        },
        "ScanIndexForward": False,
    }
    try:
        while True:
            resp = ddb.query(**kwargs)
            results.extend([_deser_item(item) for item in resp.get("Items", [])])
            if len(results) >= limit or "LastEvaluatedKey" not in resp:
                break
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
    except Exception as exc:
        return _error_payload(
            "UPSTREAM_ERROR",
            f"Failed to read deployment history directly: {exc}",
            retryable=True,
        )
    results.sort(key=lambda r: r.get("deployed_at", ""), reverse=True)
    return {"success": True, "project_id": project_id, "deployments": results[:limit]}


# -------------------------------------------------------------------
# ENC-TSK-S28-0F (BRD DOC-E32D0ED08473 ruling D3): direct qualified invoke of the write tool Lambdas
# -------------------------------------------------------------------
# The MCP Lambda reaches tracker_mutation / document_api / checkout_service over CloudFront + API Gateway.
# In `direct` mode a mutating call instead synthesizes the API Gateway v2 HTTP event those handlers already
# parse and invokes `<function>:live` (the QUALIFIED alias: never $LATEST, never unqualified) synchronously.
# The handlers authenticate the internal key and validate governance_hash themselves; a direct invoke is
# never treated as pre-validated.
WRITE_TOOL_INVOKE_QUALIFIER = "live"
_DIRECT_INVOKE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_TOOL_FUNCTION_DEFAULTS = {
    "tracker": ("TRACKER_TOOL_FUNCTION", "devops-tracker-mutation-api"),
    "document": ("DOCUMENT_TOOL_FUNCTION", "devops-document-api"),
    "checkout": ("CHECKOUT_TOOL_FUNCTION", "enceladus-checkout-service"),
}
# Invoke errors that mean "the invoke never reached the function" (the write did not run): safe to retry once over
# HTTP. FunctionError is NOT here: the function ran, so retrying could apply a write twice.
_TOOL_INVOKE_FALLBACK_CODES = frozenset({
    "ResourceNotFoundException", "AccessDeniedException", "TooManyRequestsException", "ThrottlingException",
    "EC2ThrottledException", "ServiceException",
})
_lambda_client = None


class _ToolInvokeUnavailable(Exception):
    """The direct Lambda invoke could not deliver/complete the request; caller falls back to HTTP once."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def _is_gamma_environment() -> bool:
    suffix = (os.environ.get("ENVIRONMENT_SUFFIX") or os.environ.get("ENV_SUFFIX") or "").strip().lower()
    if suffix:
        return suffix.lstrip("-") == "gamma"
    return os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "").strip().lower().endswith("-gamma")


def _write_tool_invoke_mode() -> str:
    """`direct` | `http`. Env WRITE_TOOL_INVOKE_MODE wins; default gamma -> direct, prod/local -> http (P103-R5 pattern)."""
    explicit = os.environ.get("WRITE_TOOL_INVOKE_MODE", "").strip().lower()
    if explicit in ("direct", "http"):
        return explicit
    return "direct" if _is_gamma_environment() else "http"


def _tool_function_name(kind: str) -> str:
    env_name, default = _TOOL_FUNCTION_DEFAULTS[kind]
    configured = os.environ.get(env_name, "").strip()
    return configured or f"{default}{'-gamma' if _is_gamma_environment() else ''}"


def _get_lambda_client():
    """Module-level Lambda client (built at init when direct mode is on; lazy otherwise)."""
    global _lambda_client
    if _lambda_client is None:
        if not _BOTO_AVAILABLE:
            raise RuntimeError("boto3 is not installed. Run: pip install boto3")
        _lambda_client = boto3.client(
            "lambda",
            region_name=AWS_REGION,
            # No SDK retries: a retried synchronous invoke of a write could apply it twice.
            config=Config(retries={"max_attempts": 1, "mode": "standard"}, connect_timeout=3, read_timeout=25),
        )
    return _lambda_client


def _build_tool_event(
    method: str,
    path: str,
    body: Optional[Dict[str, Any]],
    headers: Dict[str, str],
    query: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Synthesize the API Gateway v2 (payload 2.0) event the tool Lambdas parse."""
    qs = urllib.parse.urlencode({k: v for k, v in (query or {}).items() if v is not None})
    event_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items() if v is not None}
    event_headers.setdefault("x-correlation-id", _current_correlation_id())
    ctx = _REQUEST_CTX.get() or {}
    for header, field in CLIENT_AUDIT_HEADERS.items():  # X-Enc-* passthrough
        value = (ctx.get("client") or {}).get(field)
        if value not in (None, ""):
            event_headers.setdefault(header, str(value))
    method = method.upper()
    event: Dict[str, Any] = {
        "version": "2.0",
        "routeKey": "$default",
        "rawPath": path,
        "rawQueryString": qs,
        "headers": event_headers,
        "requestContext": {
            "http": {
                "method": method,
                "path": path,
                "protocol": "HTTP/1.1",
                "sourceIp": "127.0.0.1",
                "userAgent": event_headers.get("user-agent", HTTP_USER_AGENT),
            },
            "routeKey": "$default",
            "stage": "$default",
            "requestId": event_headers["x-correlation-id"],
        },
        "isBase64Encoded": False,
    }
    if qs:
        event["queryStringParameters"] = dict(urllib.parse.parse_qsl(qs, keep_blank_values=True))
    if body is not None:
        event["body"] = json.dumps(body)
    return event


def _invoke_tool_lambda_raw(function_name: str, event: Dict[str, Any]) -> Tuple[int, str]:
    """Synchronous RequestResponse invoke of `<function_name>:live`; returns (statusCode, body text)."""
    qualified = function_name if function_name.endswith(f":{WRITE_TOOL_INVOKE_QUALIFIER}") else (
        f"{function_name}:{WRITE_TOOL_INVOKE_QUALIFIER}"
    )
    try:
        resp = _get_lambda_client().invoke(
            FunctionName=qualified,
            InvocationType="RequestResponse",
            Payload=json.dumps(event).encode("utf-8"),
        )
    except Exception as exc:
        if _BOTO_AVAILABLE and isinstance(exc, ClientError):
            code = str((exc.response or {}).get("Error", {}).get("Code", ""))
            if code in _TOOL_INVOKE_FALLBACK_CODES:
                raise _ToolInvokeUnavailable(code, str(exc)) from exc
        name = type(exc).__name__
        # Request provably not delivered (connect-level) -> safe to retry over HTTP; a read timeout is ambiguous.
        if name in ("EndpointConnectionError", "ConnectTimeoutError", "NoCredentialsError", "RuntimeError"):
            raise _ToolInvokeUnavailable(name, str(exc)) from exc
        raise
    payload_stream = resp.get("Payload")
    raw = payload_stream.read() if hasattr(payload_stream, "read") else (payload_stream or b"")
    if resp.get("FunctionError"):
        # The function RAN and failed: never fall back (a write could run twice). Surface the tool's own
        # error envelope as-is when it produced one; otherwise wrap Lambda's {errorType, errorMessage}.
        try:
            err = json.loads(raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw)
        except (ValueError, UnicodeDecodeError):
            err = {}
        if isinstance(err, dict) and isinstance(err.get("error_envelope"), dict):
            return 500, json.dumps(err)
        message = f"{(err or {}).get('errorType', 'FunctionError')}: {(err or {}).get('errorMessage', 'tool Lambda failed')}"
        return 500, json.dumps({
            "success": False, "error": message,
            "error_envelope": {"code": "INTERNAL_ERROR", "message": message, "retryable": False,
                               "details": {"function_error": str(resp.get("FunctionError"))}},
        })
    try:
        out = json.loads(raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise _ToolInvokeUnavailable("InvalidResponse", str(exc)) from exc
    if not isinstance(out, dict) or "statusCode" not in out:
        raise _ToolInvokeUnavailable("InvalidResponse", "tool Lambda response has no statusCode")
    text = out.get("body") or ""
    if out.get("isBase64Encoded") and text:
        text = base64.b64decode(text).decode("utf-8")
    if not isinstance(text, str):
        text = json.dumps(text)
    return int(out["statusCode"]), text


def _translate_tool_response(status: int, text: str) -> Dict[str, Any]:
    """Map {statusCode, body} to exactly what the HTTP helpers return today."""
    if status < 300:
        try:
            return json.loads(text) if text else {"success": True}
        except Exception as exc:  # parity with the HTTP helpers' generic fallback
            return _error_payload("INTERNAL_ERROR", f"Tool Lambda response was not JSON: {exc}", retryable=False)
    try:
        parsed = json.loads(text) if text else {}
    except json.JSONDecodeError:
        parsed = {"error": text or f"HTTP {status}"}
    return _normalize_legacy_error_payload(parsed, status)


def _invoke_tool_lambda(
    function_name: str,
    method: str,
    path: str,
    body: Optional[Dict[str, Any]],
    headers: Dict[str, str],
    query: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Direct invoke of `<function_name>:live`; returns what the HTTP helper would. Raises _ToolInvokeUnavailable."""
    status, text = _invoke_tool_lambda_raw(function_name, _build_tool_event(method, path, body, headers, query))
    return _translate_tool_response(status, text)


def _try_direct_tool_call(
    kind: str,
    method: str,
    base: str,
    route: str,
    payload: Optional[Dict[str, Any]],
    query: Optional[Dict[str, Any]],
    headers: Dict[str, str],
    key_candidates: List[str],
) -> Optional[Dict[str, Any]]:
    """Return the direct-invoke result, or None when the caller should use HTTP (mode off, read, or fallback)."""
    if method.upper() not in _DIRECT_INVOKE_METHODS:
        return None  # reads keep the HTTP path; only the write path goes direct
    if _write_tool_invoke_mode() != "direct":
        _note_invoke_mode("http")
        return None
    function_name = _tool_function_name(kind)
    path = f"{urllib.parse.urlparse(base).path.rstrip('/')}{route}"
    _t_invoke = time.perf_counter()
    try:
        keys = key_candidates or [""]
        refusals: List[Tuple[int, Dict[str, Any], str]] = []
        for idx, key in enumerate(keys):
            attempt_headers = dict(headers)
            if key:
                attempt_headers["X-Coordination-Internal-Key"] = key
            event = _build_tool_event(method, path, payload, attempt_headers, query)
            status, text = _invoke_tool_lambda_raw(function_name, event)
            # ENC-TSK-T66-0V: only an answer that says the key was not accepted rotates; the service ran
            # nothing for it, so the next key cannot repeat a write. Its own typed refusal is final.
            if status in (401, 403):
                body = _parse_refusal_text(text)
                if _key_not_accepted(status, body):
                    refusals.append((status, body, text))
                    if key and idx < len(keys) - 1:
                        continue
                    status, _body, text = _best_refusal(refusals)
            _note_invoke_mode("direct")
            return _translate_tool_response(status, text)
    except _ToolInvokeUnavailable as exc:
        _note_invoke_mode("direct_fallback")
        _write_audit_note({
            "audit_kind": "invoke_fallback",
            "invoke_mode": "direct_fallback",
            "attempt_outcome": "error",  # S26-0D counters exclude audit_kind invoke_fallback lines
            "success": False,
            "correlation_id": _current_correlation_id(),
            "tool_function": f"{function_name}:{WRITE_TOOL_INVOKE_QUALIFIER}",
            "method": method.upper(),
            "path": path,
            "fallback_reason": exc.reason,
            "fallback_detail": exc.detail[:300],
            "surface": "mcp_server",
        })
        return None
    except Exception as exc:  # ambiguous outcome (e.g. read timeout): do NOT retry a write over HTTP
        _note_invoke_mode("direct")
        return _error_payload("UPSTREAM_ERROR", f"Tool Lambda invoke failed: {exc}", retryable=True)
    finally:
        _note_invoke((time.perf_counter() - _t_invoke) * 1000)
    return None


if _write_tool_invoke_mode() == "direct" and _BOTO_AVAILABLE:
    try:
        _get_lambda_client()  # build at init (SnapStart-captured) so the first write does not pay client setup
    except Exception:  # pragma: no cover - never break import
        pass


def _document_api_request(
    method: str,
    path: str = "",
    payload: Optional[Dict[str, Any]] = None,
    query: Optional[Dict[str, Any]] = None,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    base = DOCUMENT_API_BASE.rstrip("/")
    route = path if path.startswith("/") else (f"/{path}" if path else "")
    url = f"{base}{route}"
    if query:
        encoded_qs = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        if encoded_qs:
            url = f"{url}?{encoded_qs}"

    headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    if DOCUMENT_API_INTERNAL_API_KEY:
        headers["X-Coordination-Internal-Key"] = DOCUMENT_API_INTERNAL_API_KEY
    # ENC-TSK-P73: allows callers (e.g. documents_patch_section) to set the
    # If-Match precondition header from a body-supplied if_match value.
    if extra_headers:
        for key, value in extra_headers.items():
            if value:
                headers[key] = str(value)
    payload = _with_correlation(headers, payload, method)  # ENC-TSK-S26-0A
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    else:
        body = None

    # ENC-TSK-S28-0F: direct qualified (:live) invoke on the write path; None -> HTTP below.
    direct = _try_direct_tool_call(
        "document", method, DOCUMENT_API_BASE, route, payload, query,
        {k: v for k, v in headers.items() if k != "X-Coordination-Internal-Key"},
        [DOCUMENT_API_INTERNAL_API_KEY or ""],
    )
    if direct is not None:
        return direct

    req = urllib.request.Request(url=url, method=method.upper(), headers=headers, data=body)
    _t_invoke = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=20, context=_SSL_CTX) as resp:
            text = resp.read().decode("utf-8")
            return json.loads(text) if text else {"success": True}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"error": raw or str(exc)}
        return _normalize_legacy_error_payload(parsed, exc.code)
    except urllib.error.URLError as exc:
        return _error_payload("UPSTREAM_ERROR", f"Document API unreachable: {exc}", retryable=True)
    except Exception as exc:  # pragma: no cover - defensive fallback
        return _error_payload("INTERNAL_ERROR", f"Document API request failed: {exc}", retryable=False)
    finally:
        _note_invoke((time.perf_counter() - _t_invoke) * 1000)


def _tracker_api_request(
    method: str,
    path: str = "",
    payload: Optional[Dict[str, Any]] = None,
    query: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """HTTP request to the tracker CRUD API (Phase 2a)."""
    base = TRACKER_API_BASE.rstrip("/")
    route = path if path.startswith("/") else (f"/{path}" if path else "")
    url = f"{base}{route}"
    if query:
        encoded_qs = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        if encoded_qs:
            url = f"{url}?{encoded_qs}"
    headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    payload = _with_correlation(headers, payload, method)  # ENC-TSK-S26-0A
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    else:
        body = None

    key_candidates: List[str] = []
    for candidate in (
        TRACKER_API_INTERNAL_API_KEY,
        *TRACKER_API_INTERNAL_API_KEYS,
        *COMMON_INTERNAL_API_KEYS,
    ):
        key = str(candidate or "").strip()
        if key and key not in key_candidates:
            key_candidates.append(key)
    if not key_candidates:
        key_candidates.append("")

    # ENC-TSK-S28-0F: direct qualified (:live) invoke on the write path; None -> HTTP below.
    direct = _try_direct_tool_call("tracker", method, TRACKER_API_BASE, route, payload, query, headers, key_candidates)
    if direct is not None:
        return direct

    refusals: List[Tuple[int, Dict[str, Any]]] = []
    for idx, key in enumerate(key_candidates):
        attempt_headers = dict(headers)
        if key:
            attempt_headers["X-Coordination-Internal-Key"] = key
        req = urllib.request.Request(url=url, method=method.upper(), headers=attempt_headers, data=body)
        _t_invoke = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=20, context=_SSL_CTX) as resp:
                text = resp.read().decode("utf-8")
                return json.loads(text) if text else {"success": True}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
            try:
                parsed = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                parsed = {"error": raw or str(exc)}
            if _key_not_accepted(exc.code, parsed):
                refusals.append((exc.code, parsed))
                if idx < len(key_candidates) - 1:
                    continue
                status, parsed = _best_refusal(refusals)
                return _normalize_legacy_error_payload(parsed, status)
            return _normalize_legacy_error_payload(parsed, exc.code)
        except urllib.error.URLError as exc:
            return _error_payload("UPSTREAM_ERROR", f"Tracker API unreachable: {exc}", retryable=True)
        except Exception as exc:
            return _error_payload("INTERNAL_ERROR", f"Tracker API request failed: {exc}", retryable=False)
        finally:
            _note_invoke((time.perf_counter() - _t_invoke) * 1000)

    return _error_payload("PERMISSION_DENIED", "Authentication required", retryable=False)


def _checkout_key_candidates() -> List[str]:
    """The checkout service's keys in order, each once; the keyless attempt is always the last."""
    keys: List[str] = []
    for candidate in (TRACKER_API_INTERNAL_API_KEY, *TRACKER_API_INTERNAL_API_KEYS, *COMMON_INTERNAL_API_KEYS):
        key = str(candidate or "").strip()
        if key and key not in keys:
            keys.append(key)
    keys.append("")
    return keys


def _checkout_api_request(
    method: str,
    path: str = "",
    payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """HTTP request to the checkout service API (ENC-FTR-037)."""
    base = CHECKOUT_SERVICE_API_BASE.rstrip("/")
    route = path if path.startswith("/") else (f"/{path}" if path else "")
    url = f"{base}{route}"
    headers: Dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    payload = _with_correlation(headers, payload, method)  # ENC-TSK-S26-0A
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body: Optional[bytes] = json.dumps(payload).encode("utf-8")
    else:
        body = None

    # ENC-TSK-S28-0F: direct qualified (:live) invoke on the write path; None -> HTTP below.
    direct = _try_direct_tool_call(
        "checkout", method, CHECKOUT_SERVICE_API_BASE, route, payload, None, headers,
        _checkout_key_candidates(),
    )
    if direct is not None:
        return direct

    checkout_keys = _checkout_key_candidates()
    refusals: List[Tuple[int, Dict[str, Any]]] = []
    for idx, key in enumerate(checkout_keys):
        attempt_headers = dict(headers)
        if key:
            attempt_headers["X-Coordination-Internal-Key"] = key
        req = urllib.request.Request(url=url, method=method.upper(), headers=attempt_headers, data=body)
        _t_invoke = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=20, context=_SSL_CTX) as resp:
                text = resp.read().decode("utf-8")
                return json.loads(text) if text else {"success": True}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
            try:
                parsed = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                parsed = {"error": raw or str(exc)}
            if _key_not_accepted(exc.code, parsed):
                refusals.append((exc.code, parsed))
                if idx < len(checkout_keys) - 1:
                    continue
                status, parsed = _best_refusal(refusals)
                return _normalize_legacy_error_payload(parsed, status)
            return _normalize_legacy_error_payload(parsed, exc.code)
        except urllib.error.URLError as exc:
            return _error_payload("UPSTREAM_ERROR", f"Checkout service unreachable: {exc}", retryable=True)
        except Exception as exc:
            return _error_payload("INTERNAL_ERROR", f"Checkout API request failed: {exc}", retryable=False)
        finally:
            _note_invoke((time.perf_counter() - _t_invoke) * 1000)

    return _error_payload("PERMISSION_DENIED", "Authentication required", retryable=False)


def _governance_api_request(
    method: str,
    path: str = "",
    payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """HTTP request to the governance API (Phase 2b)."""
    base = GOVERNANCE_API_BASE.rstrip("/")
    route = path if path.startswith("/") else (f"/{path}" if path else "")
    url = f"{base}{route}"
    headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    if GOVERNANCE_API_INTERNAL_API_KEY:
        headers["X-Coordination-Internal-Key"] = GOVERNANCE_API_INTERNAL_API_KEY
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    else:
        body = None
    req = urllib.request.Request(url=url, method=method.upper(), headers=headers, data=body)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_SSL_CTX) as resp:
            text = resp.read().decode("utf-8")
            return json.loads(text) if text else {"success": True}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"error": raw or str(exc)}
        return _normalize_legacy_error_payload(parsed, exc.code)
    except urllib.error.URLError as exc:
        return _error_payload("UPSTREAM_ERROR", f"Governance API unreachable: {exc}", retryable=True)
    except Exception as exc:
        return _error_payload("INTERNAL_ERROR", f"Governance API request failed: {exc}", retryable=False)


def _projects_api_request(
    method: str,
    path: str = "",
    query: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """HTTP request to the projects API (Phase 2b, read-only)."""
    base = PROJECTS_API_BASE.rstrip("/")
    route = path if path.startswith("/") else (f"/{path}" if path else "")
    url = f"{base}{route}"
    if query:
        encoded_qs = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        if encoded_qs:
            url = f"{url}?{encoded_qs}"
    headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    key_candidates: List[str] = []
    for candidate in (
        PROJECTS_API_INTERNAL_API_KEY,
        *PROJECTS_API_INTERNAL_API_KEYS,
        *COMMON_INTERNAL_API_KEYS,
    ):
        key = str(candidate or "").strip()
        if key and key not in key_candidates:
            key_candidates.append(key)
    if not key_candidates:
        key_candidates.append("")

    refusals: List[Tuple[int, Dict[str, Any]]] = []
    for idx, key in enumerate(key_candidates):
        attempt_headers = dict(headers)
        if key:
            attempt_headers["X-Coordination-Internal-Key"] = key
        req = urllib.request.Request(url=url, method=method.upper(), headers=attempt_headers)
        try:
            with urllib.request.urlopen(req, timeout=10, context=_SSL_CTX) as resp:
                text = resp.read().decode("utf-8")
                return json.loads(text) if text else {"success": True}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
            try:
                parsed = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                parsed = {"error": raw or str(exc)}
            if _key_not_accepted(exc.code, parsed):
                refusals.append((exc.code, parsed))
                if idx < len(key_candidates) - 1:
                    continue
                status, parsed = _best_refusal(refusals)
                return _normalize_legacy_error_payload(parsed, status)
            return _normalize_legacy_error_payload(parsed, exc.code)
        except urllib.error.URLError as exc:
            return _error_payload("UPSTREAM_ERROR", f"Projects API unreachable: {exc}", retryable=True)
        except Exception as exc:
            return _error_payload("INTERNAL_ERROR", f"Projects API request failed: {exc}", retryable=False)

    return _error_payload("PERMISSION_DENIED", "Authentication required", retryable=False)


def _coordination_api_request(
    method: str,
    path: str = "",
    payload: Optional[Dict[str, Any]] = None,
    query: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """HTTP request to the coordination API."""
    base = COORDINATION_API_BASE.rstrip("/")
    route = path if path.startswith("/") else (f"/{path}" if path else "")
    url = f"{base}{route}"
    if query:
        encoded_qs = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        if encoded_qs:
            url = f"{url}?{encoded_qs}"

    headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    else:
        body = None

    key_candidates: List[str] = []
    for candidate in (
        COORDINATION_API_INTERNAL_API_KEY,
        *COORDINATION_API_INTERNAL_API_KEYS,
        *COMMON_INTERNAL_API_KEYS,
    ):
        key = str(candidate or "").strip()
        if key and key not in key_candidates:
            key_candidates.append(key)
    if not key_candidates:
        key_candidates.append("")

    refusals: List[Tuple[int, Dict[str, Any]]] = []
    for idx, key in enumerate(key_candidates):
        attempt_headers = dict(headers)
        if key:
            attempt_headers["X-Coordination-Internal-Key"] = key
        req = urllib.request.Request(url=url, method=method.upper(), headers=attempt_headers, data=body)
        try:
            with urllib.request.urlopen(req, timeout=20, context=_SSL_CTX) as resp:
                text = resp.read().decode("utf-8")
                return json.loads(text) if text else {"success": True}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
            try:
                parsed = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                parsed = {"error": raw or str(exc)}
            if _key_not_accepted(exc.code, parsed):
                refusals.append((exc.code, parsed))
                if idx < len(key_candidates) - 1:
                    continue
                status, parsed = _best_refusal(refusals)
                return _normalize_legacy_error_payload(parsed, status)
            return _normalize_legacy_error_payload(parsed, exc.code)
        except urllib.error.URLError as exc:
            return _error_payload("UPSTREAM_ERROR", f"Coordination API unreachable: {exc}", retryable=True)
        except Exception as exc:
            return _error_payload("INTERNAL_ERROR", f"Coordination API request failed: {exc}", retryable=False)

    return _error_payload("PERMISSION_DENIED", "Authentication required", retryable=False)


def _health_api_request() -> Dict[str, Any]:
    """HTTP request to the health API (Phase 2b)."""
    headers = {"Accept": "application/json", "User-Agent": HTTP_USER_AGENT}
    req = urllib.request.Request(url=HEALTH_API_URL, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10, context=_SSL_CTX) as resp:
            text = resp.read().decode("utf-8")
            return json.loads(text) if text else {}
    except Exception as exc:
        return {"error": str(exc), "dynamodb": "unknown", "s3": "unknown"}


def _is_allowed_document_file_name(file_name: str) -> bool:
    name = str(file_name or "").strip()
    if not name:
        return False
    if "/" in name or "\\" in name:
        return False
    lowered = name.lower()
    return any(lowered.endswith(ext) for ext in DOCUMENT_ALLOWED_FILE_EXTENSIONS)


def _normalize_document_string_list(
    value: Any,
    *,
    field_name: str,
    max_items: int,
    lower: bool = False,
) -> tuple[Optional[List[str]], Optional[Dict[str, Any]]]:
    if value is None:
        return [], None
    if not isinstance(value, list):
        return None, _error_payload(
            "INVALID_INPUT",
            f"Field '{field_name}' must be an array of strings.",
            retryable=False,
        )
    normalized: List[str] = []
    for raw in value[:max_items]:
        token = str(raw).strip()
        if not token:
            continue
        normalized.append(token.lower() if lower else token)
    return normalized, None


def _project_exists(project_id: str) -> tuple[bool, Optional[Dict[str, Any]]]:
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": _ser_s(project_id)},
            ProjectionExpression="project_id",
        )
    except Exception as exc:
        return False, _error_payload(
            "UPSTREAM_ERROR",
            f"Project lookup failed: {exc}",
            retryable=True,
        )
    return bool(resp.get("Item")), None


def _document_put_direct(payload: Dict[str, Any]) -> Dict[str, Any]:
    project_id = str(payload.get("project_id") or "").strip()
    title = str(payload.get("title") or "").strip()
    content = payload.get("content")

    if not project_id:
        return _error_payload("INVALID_INPUT", "Field 'project_id' is required.", retryable=False)
    if not title:
        return _error_payload("INVALID_INPUT", "Field 'title' is required.", retryable=False)
    if len(title) > DOCUMENT_MAX_TITLE_LENGTH:
        return _error_payload(
            "INVALID_INPUT",
            f"Title exceeds {DOCUMENT_MAX_TITLE_LENGTH} characters.",
            retryable=False,
        )
    if content is None or not isinstance(content, str) or not content:
        return _error_payload(
            "INVALID_INPUT",
            "Field 'content' is required (document body).",
            retryable=False,
        )
    content_bytes = content.encode("utf-8")
    if len(content_bytes) > DOCUMENT_MAX_CONTENT_SIZE_BYTES:
        return _error_payload(
            "INVALID_INPUT",
            f"Content exceeds {DOCUMENT_MAX_CONTENT_SIZE_BYTES} bytes.",
            retryable=False,
        )

    project_ok, project_error = _project_exists(project_id)
    if project_error:
        return project_error
    if not project_ok:
        return _error_payload(
            "NOT_FOUND",
            f"Project '{project_id}' is not registered.",
            retryable=False,
        )

    description = str(payload.get("description") or "").strip()[:DOCUMENT_MAX_DESCRIPTION_LENGTH]
    file_name = str(payload.get("file_name") or "").strip()
    if file_name and not _is_allowed_document_file_name(file_name):
        return _error_payload(
            "INVALID_INPUT",
            "file_name must end with .md or .markdown and include no path separators.",
            retryable=False,
        )

    related_items, rel_error = _normalize_document_string_list(
        payload.get("related_items"),
        field_name="related_items",
        max_items=DOCUMENT_MAX_RELATED_ITEMS,
        lower=False,
    )
    if rel_error:
        return rel_error
    keywords, kw_error = _normalize_document_string_list(
        payload.get("keywords"),
        field_name="keywords",
        max_items=DOCUMENT_MAX_KEYWORDS,
        lower=True,
    )
    if kw_error:
        return kw_error

    document_id = f"DOC-{uuid.uuid4().hex[:12].upper()}"
    now = _now_z()
    s3_key = f"{S3_DOCUMENTS_PREFIX}/{project_id}/{document_id}.md"
    content_hash = hashlib.sha256(content_bytes).hexdigest()

    s3 = _get_s3()
    try:
        s3.put_object(
            Bucket=S3_BUCKET,
            Key=s3_key,
            Body=content_bytes,
            ContentType="text/markdown; charset=utf-8",
        )
    except Exception as exc:
        return _error_payload(
            "UPSTREAM_ERROR",
            f"Failed to store document content: {exc}",
            retryable=True,
        )

    item = {
        "document_id": _ser_s(document_id),
        "project_id": _ser_s(project_id),
        "title": _ser_s(title),
        "description": _ser_s(description),
        "file_name": _ser_s(file_name or f"{document_id}.md"),
        "s3_bucket": _ser_s(S3_BUCKET),
        "s3_key": _ser_s(s3_key),
        "content_type": _ser_s("text/markdown"),
        "content_hash": _ser_s(content_hash),
        "size_bytes": {"N": str(len(content_bytes))},
        "related_items": _ser_value(related_items or []),
        "keywords": _ser_value(keywords or []),
        "created_by": _ser_s("mcp-server-direct-fallback"),
        "created_at": _ser_s(now),
        "updated_at": _ser_s(now),
        "status": _ser_s("active"),
        "version": {"N": "1"},
    }

    ddb = _get_ddb()
    try:
        ddb.put_item(
            TableName=DOCUMENTS_TABLE,
            Item=item,
            ConditionExpression="attribute_not_exists(document_id)",
        )
    except Exception as exc:
        try:
            s3.delete_object(Bucket=S3_BUCKET, Key=s3_key)
        except Exception:
            pass
        return _error_payload(
            "UPSTREAM_ERROR",
            f"Failed to save document metadata: {exc}",
            retryable=True,
        )

    return {
        "success": True,
        "document_id": document_id,
        "s3_location": f"s3://{S3_BUCKET}/{s3_key}",
        "content_hash": content_hash,
        "size_bytes": len(content_bytes),
        "created_at": now,
        "write_mode": "direct_fallback",
    }


def _document_patch_direct(document_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    doc_id = str(document_id or "").strip()
    if not doc_id:
        return _error_payload("INVALID_INPUT", "document_id is required", retryable=False)

    ddb = _get_ddb()
    try:
        existing_resp = ddb.get_item(
            TableName=DOCUMENTS_TABLE,
            Key={"document_id": _ser_s(doc_id)},
            ConsistentRead=True,
        )
    except Exception as exc:
        return _error_payload("UPSTREAM_ERROR", f"Database read failed: {exc}", retryable=True)
    existing_item = existing_resp.get("Item")
    if not existing_item:
        return _error_payload("NOT_FOUND", f"Document not found: {doc_id}", retryable=False)

    existing = _deser_item(existing_item)
    project_id = str(existing.get("project_id") or "").strip()
    if not project_id:
        return _error_payload(
            "UPSTREAM_ERROR",
            f"Document '{doc_id}' has no project_id metadata.",
            retryable=False,
        )

    now = _now_z()
    current_version = int(existing.get("version") or 0)
    expr_parts = ["updated_at = :ts", "#ver = if_not_exists(#ver, :zero) + :one"]
    attr_names: Dict[str, str] = {"#ver": "version"}
    attr_values: Dict[str, Any] = {
        ":ts": _ser_s(now),
        ":one": {"N": "1"},
        ":zero": {"N": "0"},
    }

    if "title" in payload:
        title = str(payload.get("title") or "").strip()
        if not title:
            return _error_payload(
                "INVALID_INPUT",
                f"Title must be 1-{DOCUMENT_MAX_TITLE_LENGTH} characters.",
                retryable=False,
            )
        if len(title) > DOCUMENT_MAX_TITLE_LENGTH:
            return _error_payload(
                "INVALID_INPUT",
                f"Title must be 1-{DOCUMENT_MAX_TITLE_LENGTH} characters.",
                retryable=False,
            )
        expr_parts.append("title = :title")
        attr_values[":title"] = _ser_s(title)

    if "description" in payload:
        expr_parts.append("description = :desc")
        attr_values[":desc"] = _ser_s(
            str(payload.get("description") or "").strip()[:DOCUMENT_MAX_DESCRIPTION_LENGTH]
        )

    if "related_items" in payload:
        related_items, rel_error = _normalize_document_string_list(
            payload.get("related_items"),
            field_name="related_items",
            max_items=DOCUMENT_MAX_RELATED_ITEMS,
            lower=False,
        )
        if rel_error:
            return rel_error
        expr_parts.append("related_items = :ri")
        attr_values[":ri"] = _ser_value(related_items or [])

    if "keywords" in payload:
        keywords, kw_error = _normalize_document_string_list(
            payload.get("keywords"),
            field_name="keywords",
            max_items=DOCUMENT_MAX_KEYWORDS,
            lower=True,
        )
        if kw_error:
            return kw_error
        expr_parts.append("keywords = :kw")
        attr_values[":kw"] = _ser_value(keywords or [])

    if "status" in payload:
        status = str(payload.get("status") or "").strip().lower()
        if status not in {"active", "archived"}:
            return _error_payload(
                "INVALID_INPUT",
                "Status must be 'active' or 'archived'.",
                retryable=False,
            )
        expr_parts.append("#status = :status")
        attr_names["#status"] = "status"
        attr_values[":status"] = _ser_s(status)

    if "file_name" in payload:
        file_name = str(payload.get("file_name") or "").strip()
        if not _is_allowed_document_file_name(file_name):
            return _error_payload(
                "INVALID_INPUT",
                "file_name must end with .md or .markdown and include no path separators.",
                retryable=False,
            )
        expr_parts.append("file_name = :file_name")
        attr_values[":file_name"] = _ser_s(file_name)

    if "content" in payload:
        content = payload.get("content")
        if content is None or not isinstance(content, str) or not content:
            return _error_payload(
                "INVALID_INPUT",
                "Field 'content' must be a non-empty string.",
                retryable=False,
            )
        content_bytes = content.encode("utf-8")
        if len(content_bytes) > DOCUMENT_MAX_CONTENT_SIZE_BYTES:
            return _error_payload(
                "INVALID_INPUT",
                f"Content must be 1-{DOCUMENT_MAX_CONTENT_SIZE_BYTES} bytes.",
                retryable=False,
            )
        s3_key = str(existing.get("s3_key") or f"{S3_DOCUMENTS_PREFIX}/{project_id}/{doc_id}.md")
        content_hash = hashlib.sha256(content_bytes).hexdigest()
        try:
            _get_s3().put_object(
                Bucket=S3_BUCKET,
                Key=s3_key,
                Body=content_bytes,
                ContentType="text/markdown; charset=utf-8",
            )
        except Exception as exc:
            return _error_payload(
                "UPSTREAM_ERROR",
                f"Failed to update document content: {exc}",
                retryable=True,
            )
        expr_parts.extend(["content_hash = :hash", "size_bytes = :size", "s3_key = :s3k"])
        attr_values[":hash"] = _ser_s(content_hash)
        attr_values[":size"] = {"N": str(len(content_bytes))}
        attr_values[":s3k"] = _ser_s(s3_key)

    update_expr = "SET " + ", ".join(expr_parts)
    try:
        ddb.update_item(
            TableName=DOCUMENTS_TABLE,
            Key={"document_id": _ser_s(doc_id)},
            UpdateExpression=update_expr,
            ExpressionAttributeNames=attr_names,
            ExpressionAttributeValues=attr_values,
        )
    except Exception as exc:
        return _error_payload("UPSTREAM_ERROR", f"Database write failed: {exc}", retryable=True)

    return {
        "success": True,
        "document_id": doc_id,
        "updated_at": now,
        "version": current_version + 1,
        "write_mode": "direct_fallback",
    }


# ---------------------------------------------------------------------------
# Governance hash computation
# ---------------------------------------------------------------------------


def _governance_uri_from_file_name(file_name: str) -> Optional[str]:
    name = str(file_name or "").strip()
    if not name:
        return None
    # ENC-TSK-I30: the legacy nested key ``agents/agents.md`` is an alias of the
    # canonical top-level ``agents.md`` — both resolve to ``governance://agents.md``
    # so the content-hash input (``_governance_catalog_from_s3``) and the resource
    # read path (``read_resource``) never bind ``governance://agents.md`` to divergent
    # bytes, and no phantom ``governance://agents/agents.md`` URI is created.
    if name in ("agents.md", "agents/agents.md"):
        return "governance://agents.md"
    if name.startswith("agents/"):
        return f"governance://{name}"
    if name == "governance_data_dictionary.json":
        return "governance://governance_data_dictionary.json"
    return None


def _governance_canonical_rel_for_uri(uri_text: str) -> Optional[str]:
    """ENC-TSK-I30: the single canonical S3 rel-path for a governance URI.

    Used to deterministically resolve governance catalog collisions — notably the
    top-level ``agents.md`` versus the legacy ``agents/agents.md`` alias — so that
    ``_governance_catalog_from_s3`` and ``read_resource`` resolve the identical
    canonical key for ``governance://agents.md`` (no last-writer-wins dedup mask).
    """
    uri = str(uri_text or "").strip()
    if uri == "governance://agents.md":
        return "agents.md"
    if uri.startswith("governance://"):
        return uri.replace("governance://", "", 1)
    return None


def _governance_catalog_from_s3() -> Dict[str, Dict[str, Any]]:
    """Build governance catalog from deterministic S3 prefix (ENC-TSK-474).

    Lists objects under ``S3_GOVERNANCE_PREFIX`` and derives governance URIs
    from S3 key structure.

    Important: this catalog path avoids fetching object bodies to keep
    resources/list and resources/read bootstrap latency low. Content hashes are
    computed lazily in ``_compute_governance_hash`` when needed.
    """
    try:
        prefix = S3_GOVERNANCE_PREFIX.rstrip("/") + "/"
        objects = _governance_store().list_objects(prefix)  # DVP-TSK-B40: legacy-form keys + LastModified
    except Exception as exc:
        logger.warning("S3 governance listing failed: %s", exc)
        return {}

    catalog: Dict[str, Dict[str, Any]] = {}
    for obj in objects:
        s3_key = obj["Key"]
        rel_path = s3_key[len(prefix):]
        if not rel_path or rel_path.endswith("/"):
            continue

        uri = _governance_uri_from_file_name(rel_path)
        if not uri:
            continue

        last_modified = obj.get("LastModified")
        updated_at = last_modified.isoformat() if hasattr(last_modified, "isoformat") else str(last_modified or "")

        # ENC-TSK-I30: deterministic canonical-key precedence. Multiple S3 keys can
        # resolve to one governance URI (the top-level ``agents.md`` and the legacy
        # ``agents/agents.md`` alias both map to ``governance://agents.md``). Resolve
        # to the canonical key instead of last-writer-wins so the hash input matches
        # the bytes ``read_resource`` serves, independent of S3 listing order.
        existing = catalog.get(uri)
        if existing is not None:
            canonical_rel = _governance_canonical_rel_for_uri(uri)
            existing_rel = str(existing.get("file_name") or "")
            incoming_is_canonical = rel_path == canonical_rel and existing_rel != canonical_rel
            if not incoming_is_canonical:
                if existing_rel != rel_path:
                    logger.warning(
                        "[GOV-I30] governance URI %s resolved from multiple S3 keys "
                        "(keeping %s, ignoring %s)",
                        uri, existing_rel, rel_path,
                    )
                continue
            logger.warning(
                "[GOV-I30] governance URI %s resolved from multiple S3 keys "
                "(replacing %s with canonical %s)",
                uri, existing_rel, rel_path,
            )

        catalog[uri] = {
            "file_name": rel_path,
            "s3_bucket": S3_BUCKET,
            "s3_key": s3_key,
            "content_hash": "",
            "updated_at": updated_at,
        }

    return catalog


def _governance_catalog_from_docstore() -> Dict[str, Dict[str, Any]]:
    """Legacy: build governance catalog from docstore DynamoDB scan.

    Falls back to querying all documents in ``GOVERNANCE_PROJECT_ID`` and
    filtering by ``GOVERNANCE_KEYWORD``.  Retained for backwards compatibility
    before governance files are migrated to the deterministic S3 prefix.
    """
    try:
        ddb = _get_ddb()
        items: List[Dict[str, Any]] = []
        resp = ddb.query(
            TableName=DOCUMENTS_TABLE,
            IndexName="project-updated-index",
            KeyConditionExpression="project_id = :pid",
            ExpressionAttributeValues={":pid": _ser_s(GOVERNANCE_PROJECT_ID)},
            ScanIndexForward=False,
        )
        items.extend(resp.get("Items", []))
        while resp.get("LastEvaluatedKey"):
            resp = ddb.query(
                TableName=DOCUMENTS_TABLE,
                IndexName="project-updated-index",
                KeyConditionExpression="project_id = :pid",
                ExpressionAttributeValues={":pid": _ser_s(GOVERNANCE_PROJECT_ID)},
                ScanIndexForward=False,
                ExclusiveStartKey=resp["LastEvaluatedKey"],
            )
            items.extend(resp.get("Items", []))
    except Exception as exc:
        logger.warning("governance catalog docstore query failed: %s", exc)
        return {}

    catalog: Dict[str, Dict[str, Any]] = {}
    for raw in items:
        doc = _deser_item(raw)
        if str(doc.get("status") or "").lower() != "active":
            continue

        file_name = str(doc.get("file_name") or "").strip()
        uri = _governance_uri_from_file_name(file_name)
        if not uri:
            continue

        keywords = [str(k).strip().lower() for k in doc.get("keywords") or [] if str(k).strip()]
        if GOVERNANCE_KEYWORD and GOVERNANCE_KEYWORD.lower() not in keywords:
            continue

        existing = catalog.get(uri)
        if existing and str(existing.get("updated_at") or "") >= str(doc.get("updated_at") or ""):
            continue

        catalog[uri] = {
            "document_id": doc.get("document_id"),
            "project_id": doc.get("project_id"),
            "title": doc.get("title"),
            "file_name": file_name,
            "s3_bucket": doc.get("s3_bucket") or S3_BUCKET,
            "s3_key": doc.get("s3_key"),
            "content_hash": doc.get("content_hash"),
            "updated_at": doc.get("updated_at"),
        }

    return catalog


def _governance_catalog(force_refresh: bool = False) -> Dict[str, Dict[str, Any]]:
    """Build governance catalog with two-tier resolution (ENC-TSK-474).

    Primary: deterministic S3 prefix (``governance/live/``).
    Fallback: legacy docstore DynamoDB scan (``GOVERNANCE_PROJECT_ID``).
    """
    global _governance_catalog_cache, _governance_catalog_cached_at

    now = time.time()
    if (
        not force_refresh
        and _governance_catalog_cache
        and (now - _governance_catalog_cached_at) < GOVERNANCE_CATALOG_TTL_SECONDS
    ):
        return _governance_catalog_cache

    catalog = _governance_catalog_from_s3()

    if not catalog:
        logger.warning(
            "No governance files at s3://%s/%s/ — falling back to docstore scan. "
            "Migrate governance files to the deterministic S3 path.",
            S3_BUCKET,
            S3_GOVERNANCE_PREFIX,
        )
        catalog = _governance_catalog_from_docstore()

    _governance_catalog_cache = catalog
    _governance_catalog_cached_at = now
    return catalog


def _governance_s3_keys_from_uri(uri_text: str) -> List[str]:
    uri = str(uri_text or "").strip()
    if uri == "governance://agents.md":
        prefix = S3_GOVERNANCE_PREFIX.rstrip("/")
        # ENC-TSK-I30: canonical key FIRST. ``read_resource`` returns the first key
        # that exists, so the top-level ``agents.md`` must precede the legacy
        # ``agents/agents.md`` alias. This is the same canonical key that
        # ``_governance_catalog_from_s3`` binds to ``governance://agents.md``, so the
        # bytes served by ``governance.get('agents.md')`` equal the bytes the content
        # hash folds in (no dedup mask).
        return [
            f"{prefix}/agents.md",
            f"{prefix}/agents/agents.md",
        ]
    if uri.startswith("governance://agents/"):
        rel = uri.replace("governance://", "", 1)
        return [f"{S3_GOVERNANCE_PREFIX.rstrip('/')}/{rel}"]
    return []


def _read_governance_text_cached(
    *,
    uri: str,
    bucket: str,
    key: str,
    force_refresh: bool = False,
) -> str:
    now = time.time()
    if not force_refresh:
        cached = _governance_resource_body_cache.get(uri)
        if cached and (now - float(cached.get("cached_at") or 0.0)) < GOVERNANCE_RESOURCE_BODY_TTL_SECONDS:
            return str(cached.get("text") or "")

    if bucket == S3_BUCKET and key.startswith(S3_GOVERNANCE_PREFIX.rstrip("/") + "/"):
        resp = _governance_store().get_object(key)  # DVP-TSK-B40: governance/live via the governance store
    else:  # docstore-fallback entries (agent-documents/ keys in their own bucket) stay raw
        resp = _get_s3().get_object(Bucket=bucket, Key=key)
    text = resp["Body"].read().decode("utf-8")
    _governance_resource_body_cache[uri] = {
        "cached_at": now,
        "bucket": bucket,
        "key": key,
        "text": text,
    }
    return text


def _compute_governance_hash(force_refresh: bool = False) -> str:
    """SHA-256 of governance resources resolved from docstore catalog."""
    catalog = _governance_catalog(force_refresh=force_refresh)
    h = hashlib.sha256()

    if not catalog:
        h.update(b"enceladus-governance-docstore-empty")
        return h.hexdigest()

    for uri in sorted(catalog.keys()):
        meta = catalog[uri]
        content_hash = str(meta.get("content_hash") or "").strip()
        if not content_hash:
            s3_key = str(meta.get("s3_key") or "").strip()
            if not s3_key:
                continue
            try:
                text = _read_governance_text_cached(
                    uri=uri,
                    bucket=str(meta.get("s3_bucket") or S3_BUCKET),
                    key=s3_key,
                    force_refresh=force_refresh,
                )
                content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
            except Exception:
                continue

        h.update(uri.encode("utf-8"))
        h.update(b"\n")
        h.update(content_hash.encode("utf-8"))
        h.update(b"\n")

    return h.hexdigest()


def _default_document_storage_policy() -> Dict[str, Any]:
    """Fallback policy when governance-policies table is unavailable."""
    return {
        "policy_id": DOCUMENT_STORAGE_POLICY_ID,
        "status": "active",
        "enforcement_mode": COMPLIANCE_ENFORCEMENT_DEFAULT or "enforce",
        "allowed_targets": ["docstore_api", "governance_s3", "mcp_validator", "bedrock_action"],
        "forbidden_path_prefixes": ["/", "~/", "../", "./", "\\\\", "C:\\"],
    }


def _load_document_storage_policy(policy_id: str = DOCUMENT_STORAGE_POLICY_ID) -> Dict[str, Any]:
    fallback = _default_document_storage_policy()
    fallback["policy_source"] = "default"
    fallback["policy_id"] = policy_id or DOCUMENT_STORAGE_POLICY_ID
    try:
        resp = _get_ddb().get_item(
            TableName=GOVERNANCE_POLICIES_TABLE,
            Key={"policy_id": _ser_s(fallback["policy_id"])},
            ConsistentRead=True,
        )
        item = resp.get("Item")
        if not item:
            return fallback
        loaded = _deser_item(item)
        if not isinstance(loaded, dict):
            return fallback
        loaded.setdefault("policy_id", fallback["policy_id"])
        loaded.setdefault("status", "active")
        loaded.setdefault("enforcement_mode", COMPLIANCE_ENFORCEMENT_DEFAULT or "enforce")
        loaded.setdefault("allowed_targets", fallback["allowed_targets"])
        loaded["policy_source"] = "dynamodb"
        return loaded
    except Exception as exc:
        logger.warning(
            "[POLICY] Failed to load policy '%s' from %s: %s",
            fallback["policy_id"],
            GOVERNANCE_POLICIES_TABLE,
            exc,
        )
        return fallback


def _looks_like_local_path(path_value: str) -> bool:
    text = str(path_value or "").strip()
    if not text:
        return False
    lowered = text.lower()
    if lowered.startswith(("/", "~/", "../", "./", "\\\\")):
        return True
    return bool(re.match(r"^[a-z]:[\\/]", lowered))


def _evaluate_document_policy(
    *,
    operation: str,
    storage_target: str,
    args: Dict[str, Any],
    policy_id: str = DOCUMENT_STORAGE_POLICY_ID,
) -> Dict[str, Any]:
    policy = _load_document_storage_policy(policy_id)
    allowed_targets_raw = policy.get("allowed_targets")
    if isinstance(allowed_targets_raw, list):
        allowed_targets = {
            str(entry).strip().lower()
            for entry in allowed_targets_raw
            if str(entry).strip()
        }
    else:
        allowed_targets = set()
    if not allowed_targets:
        allowed_targets = {"docstore_api", "governance_s3", "mcp_validator", "bedrock_action"}

    operation_name = str(operation or "").strip().lower() or "unknown_operation"
    target_name = str(storage_target or "").strip().lower() or "unknown_target"
    policy_status = str(policy.get("status") or "active").strip().lower()
    enforcement_mode = str(policy.get("enforcement_mode") or COMPLIANCE_ENFORCEMENT_DEFAULT or "enforce").strip().lower()

    reasons: List[str] = []

    if policy_status != "active":
        reasons.append(f"policy status={policy_status} (enforcement skipped)")
    if target_name not in allowed_targets:
        reasons.append(f"storage_target '{target_name}' is not allowlisted")

    suspicious_fields: Dict[str, str] = {}
    for field in ("file_name", "path", "output_path", "local_path", "target_path", "destination"):
        if field not in args:
            continue
        raw = str(args.get(field) or "").strip()
        if not raw:
            continue
        if _looks_like_local_path(raw):
            suspicious_fields[field] = raw

    if suspicious_fields:
        fields = ", ".join(f"{key}={value}" for key, value in suspicious_fields.items())
        reasons.append(f"local filesystem path detected ({fields})")

    if operation_name.startswith("documents_"):
        file_name = str(args.get("file_name") or "").strip()
        if file_name and ("/" in file_name or "\\" in file_name):
            reasons.append("documents_* file_name must be basename only (no path segments)")

    should_enforce = policy_status == "active" and enforcement_mode == "enforce"
    denied = should_enforce and bool(reasons)
    decision = "denied" if denied else "allowed"

    return {
        "success": True,
        "policy_id": str(policy.get("policy_id") or policy_id or DOCUMENT_STORAGE_POLICY_ID),
        "policy_source": str(policy.get("policy_source") or "unknown"),
        "policy_status": policy_status,
        "enforcement_mode": enforcement_mode,
        "operation": operation_name,
        "storage_target": target_name,
        "allowed_targets": sorted(allowed_targets),
        "decision": decision,
        "allowed": not denied,
        "reasons": reasons,
        "checked_at": _now_z(),
    }


def _record_compliance_event(
    *,
    evaluation: Dict[str, Any],
    args: Dict[str, Any],
) -> None:
    event_id = f"CMP-{uuid.uuid4().hex[:20].upper()}"
    now = _now_z()
    epoch = int(time.time())
    details = {
        "operation": evaluation.get("operation"),
        "storage_target": evaluation.get("storage_target"),
        "decision": evaluation.get("decision"),
        "reasons": evaluation.get("reasons"),
        "policy_source": evaluation.get("policy_source"),
        "policy_status": evaluation.get("policy_status"),
        "enforcement_mode": evaluation.get("enforcement_mode"),
    }

    item = {
        "violation_id": _ser_s(event_id),
        "policy_id": _ser_s(str(evaluation.get("policy_id") or DOCUMENT_STORAGE_POLICY_ID)),
        "event_epoch": {"N": str(epoch)},
        "event_time": _ser_s(now),
        "result": _ser_s(str(evaluation.get("decision") or "unknown")),
        "provider": _ser_s(str(args.get("provider") or "unknown")),
        "project_id": _ser_s(str(args.get("project_id") or GOVERNANCE_PROJECT_ID or "")),
        "coordination_request_id": _ser_s(str(args.get("coordination_request_id") or args.get("request_id") or "")),
        "dispatch_id": _ser_s(str(args.get("dispatch_id") or "")),
        "details": _ser_value(details),
        "created_at": _ser_s(now),
    }
    try:
        _get_ddb().put_item(TableName=AGENT_COMPLIANCE_TABLE, Item=item)
    except Exception as exc:
        logger.warning("[POLICY] Failed to persist compliance event %s: %s", event_id, exc)


def _enforce_document_storage_policy(
    *,
    operation: str,
    storage_target: str,
    args: Dict[str, Any],
    policy_id: str = DOCUMENT_STORAGE_POLICY_ID,
) -> Optional[Dict[str, Any]]:
    evaluation = _evaluate_document_policy(
        operation=operation,
        storage_target=storage_target,
        args=args,
        policy_id=policy_id,
    )
    _record_compliance_event(evaluation=evaluation, args=args)
    if evaluation.get("allowed") is True:
        return None
    return _error_payload(
        "POLICY_DENIED",
        "; ".join(str(reason) for reason in evaluation.get("reasons") or []) or "document policy denied",
        retryable=False,
        details=evaluation,
    )


# ===================================================================
# MCP SERVER DEFINITION
# ===================================================================

def _load_server_instructions() -> Optional[str]:
    """Instruction text sent to every client in the initialize result (ENC-TSK-T63-0A).

    Single source: tool_defer_loading.ENCELADUS_MCP_SERVER_INSTRUCTIONS, shipped beside
    server.py. A missing sibling must not stop the server from starting, so a failure is
    logged and the server starts with no instructions (the pre-T63-0A behaviour).
    """
    try:
        from tool_defer_loading import ENCELADUS_MCP_SERVER_INSTRUCTIONS
    except Exception as exc:  # pragma: no cover - packaging fault, reported not hidden
        logger.warning("MCP server instructions unavailable: %s", exc)
        return None
    text = str(ENCELADUS_MCP_SERVER_INSTRUCTIONS or "").strip()
    return text or None


app = Server(SERVER_NAME, instructions=_load_server_instructions())


# -------------------------------------------------------------------
# RESOURCES — governance + project reference (read-only)
# -------------------------------------------------------------------


@app.list_resources()
async def list_resources() -> list[Resource]:
    resources = []
    seen_uris: set[str] = set()

    # Governance files (authoritative source: S3 governance/live/, fallback: docstore)
    for uri, meta in sorted(_governance_catalog().items()):
        seen_uris.add(uri)
        file_name = str(meta.get("file_name") or "")
        mime_type = "application/json" if file_name.endswith(".json") else "text/markdown"
        label = "agents.md — Global governance directives" if uri == "governance://agents.md" else file_name
        resources.append(
            Resource(
                uri=uri,
                name=label,
                mimeType=mime_type,
            )
        )

    # Ensure agents.md is always discoverable, even when catalog resolution is empty.
    if "governance://agents.md" not in seen_uris:
        resources.insert(
            0,
            Resource(
                uri="governance://agents.md",
                name="agents.md — Global governance directives",
                mimeType="text/markdown",
            ),
        )

    return resources


@app.list_resource_templates()
async def list_resource_templates() -> list[ResourceTemplate]:
    return [
        ResourceTemplate(
            uriTemplate="projects://reference/{project_id}",
            name="Project reference document",
            description="Fetch the latest project reference markdown from S3.",
            mimeType="text/markdown",
        ),
    ]


@app.read_resource()
async def read_resource(uri: str) -> str:
    uri_text = str(uri or "").strip()

    # governance://... from deterministic S3 path (fallback: docstore)
    if uri_text.startswith("governance://"):
        direct_err = ""
        for direct_key in _governance_s3_keys_from_uri(uri_text):
            try:
                return _read_governance_text_cached(
                    uri=uri_text,
                    bucket=S3_BUCKET,
                    key=direct_key,
                )
            except Exception as exc:
                direct_err = str(exc)

        catalog = _governance_catalog()
        meta = catalog.get(uri_text)
        if not meta:
            if direct_err:
                return f"# Failed to fetch governance resource {uri_text} from deterministic S3 path: {direct_err}"
            return f"# Governance resource not found: {uri_text}"
        s3_key = str(meta.get("s3_key") or "").strip()
        if not s3_key:
            return f"# Governance resource missing s3_key: {uri_text}"
        try:
            return _read_governance_text_cached(
                uri=uri_text,
                bucket=str(meta.get("s3_bucket") or S3_BUCKET),
                key=s3_key,
            )
        except Exception as exc:
            return f"# Failed to fetch governance resource {uri_text}: {exc}"

    # projects://reference/{project_id} (ENC-ISS-108: reads from document store)
    if uri_text.startswith("projects://reference/"):
        project_id = uri_text.replace("projects://reference/", "")
        content, _source_info, error = _fetch_reference_content(project_id)
        if content:
            return content
        error_msg = error.get("message", "not found") if error else "not found"
        return f"# Failed to fetch reference for {project_id}: {error_msg}"

    return f"# Unknown resource URI: {uri_text}"


# -------------------------------------------------------------------
# TOOLS — governed write/read operations
# -------------------------------------------------------------------


def _code_mode_tool_catalog() -> list[Tool]:
    return [
        Tool(
            name="search",
            description=(
                "Compact read-only discovery surface over governed Enceladus resources. "
                "Use action + arguments to access project, tracker, document, deploy, changelog, "
                "governance, reference, source code (code.repos, code.tree, code.search, code.get), "
                "pull requests and CI (github.pr.status, github.pr.list, github.ci.failure, github.deploy.status), "
                "Actions runs (github.run.list, github.run.jobs, github.deploy.lambda for a Lambda deploy's evidence) "
                "and health lookups. "
                "action=actions.schemas lists action schemas and annotations; the full list is large, so pass "
                "names (an array of action names) or via (search, execute or coordination) to ask for fewer."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "description": (
                            "Read action identifier such as projects.list, tracker.get, "
                            "tracker.graphsearch, tracker.sheaf_cohomology, documents.search, "
                            "deploy.history, changelog.version, governance.dictionary, "
                            "reference.search, code.get, github.pr.status, or system.connection_health."
                        ),
                    },
                    "arguments": {
                        "type": "object",
                        "description": "Arguments forwarded to the governed underlying read tool.",
                    },
                },
                "required": ["action"],
            },
        ),
        Tool(
            name="coordination",
            description=(
                "Compact coordination/orchestration surface for capabilities, request inspection, "
                "dispatch-plan generation, managed-session auth helpers, and agent identity actions "
                "(ENC-FTR-117 / ENC-TSK-I38)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "description": (
                            "Coordination action identifier. Orchestration: capabilities.get, "
                            "request.get, dispatch_plan.generate, dispatch_plan.dry_run, "
                            "auth.cognito_session. Agent identity (ENC-TSK-I38): agent.register, "
                            "agent.claim, agent.list, agent.retire, "
                            "agent.checkout_release_backfill, agent.type.list, agent.type.register."
                        ),
                    },
                    "arguments": {
                        "type": "object",
                        "description": "Arguments forwarded to the governed coordination helper.",
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": (
                            "If true on a write action, return a ResolvedCall v1 under resolved_call and "
                            "dispatch nothing (DVP-TSK-892). Ignored for read-only actions."
                        ),
                    },
                    "idempotency_key": {
                        "type": "string",
                        "description": "Idempotency-Key echoed in the ResolvedCall of a dry run.",
                    },
                    "schema_hash": {
                        "type": "string",
                        "description": "Optional schemaHash from a prior dry run; a mismatch returns an RFC 9457 409.",
                    },
                },
                "required": ["action"],
            },
        ),
        Tool(
            name="get_compact_context",
            description=(
                "Budgeted composite context assembly that reuses existing issue-context, codemap, "
                "architecture, document, governance, and project helpers while preserving raw codemap payloads. "
                "ENC-TSK-B92: when `query` or `anchor_record_id` is supplied the response additionally "
                "includes a `hybrid_retrieval` section containing records ranked by Reciprocal Rank Fusion "
                "over three signals (vector cosine via HNSW, graph Personalized PageRank / Cypher fallback, "
                "keyword title/intent/description match). Backward-compatible: callers who do not pass "
                "`query`/`anchor_record_id` receive the legacy context shape unchanged."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "description": "Context mode: record, issue, task, feature, project, document, or topic.",
                    },
                    "record_id": {
                        "type": "string",
                        "description": "Tracker record ID for record-oriented modes.",
                    },
                    "project_id": {
                        "type": "string",
                        "description": "Project ID for project/topic modes and codemap lookups.",
                    },
                    "document_id": {
                        "type": "string",
                        "description": "Document ID for document mode.",
                    },
                    "domain": {
                        "type": "string",
                        "description": "Optional codemap domain filter using the existing get_code_map payload semantics.",
                    },
                    "domains": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional architecture or topic domains.",
                    },
                    "max_tokens": {
                        "type": "integer",
                        "description": "Token budget forwarded to existing composite helpers where supported.",
                    },
                    "history_limit": {
                        "type": "integer",
                        "description": "History limit forwarded to record context helpers.",
                    },
                    "query": {
                        "type": "string",
                        "description": "Topic or reference search query. When supplied, enables the hybrid retrieval vector + keyword signals (ENC-TSK-B92).",
                    },
                    "anchor_record_id": {
                        "type": "string",
                        "description": "Optional record_id used as the graph anchor for Personalized PageRank / fallback edge-walk scoring in hybrid retrieval. Defaults to `record_id` for record modes. (ENC-TSK-B92)",
                    },
                    "top_n": {
                        "type": "integer",
                        "description": "Hybrid retrieval top-N result count (default 20, max 50). Applied after RRF fusion and FSRS-6 T3 Lesson filtering. (ENC-TSK-B92)",
                    },
                    "include_below_threshold": {
                        "type": "boolean",
                        "description": "If true, includes Lessons with FSRS-6 stability < T3 (0.7) in hybrid retrieval results. Default false suppresses below-threshold Lessons per B62 scope item #4. (ENC-TSK-B92)",
                    },
                    "record_type": {
                        "type": "string",
                        "description": "Optional record-type filter (task/issue/feature/plan/lesson/document) applied to hybrid retrieval. (ENC-TSK-B92)",
                    },
                    "include_code_map": {
                        "type": "boolean",
                        "description": "If true (default), include the existing get_code_map payload under code_map.",
                    },
                    "include_governance": {
                        "type": "boolean",
                        "description": "If true, include governance dictionary slices when available.",
                    },
                    "include_related_documents": {
                        "type": "boolean",
                        "description": "If true, include related document summaries when available.",
                    },
                    "include_hybrid_retrieval": {
                        "type": "boolean",
                        "description": "If true (default when query/anchor_record_id is set), include three-signal hybrid retrieval results under hybrid_retrieval. Set false to disable. (ENC-TSK-B92)",
                    },
                },
            },
        ),
        Tool(
            name="execute",
            description=(
                "Governed workflow runner for ordered mutation or lifecycle steps. "
                "Each step resolves through existing MCP/HTTP handlers and returns per-step status "
                "with resolved underlying calls. Top-level dry_run short-circuits every step; "
                "step-level dry_run (or arguments.dry_run) short-circuits that step only. A dry step "
                "never invokes the underlying tool and returns a ResolvedCall. Failures carry "
                "RFC 9457 problem details (errors[].pointer). All steps are validated before the first "
                "write. Steps may carry id and depends_on: a declared graph runs on a pool of eight "
                "with per-step timings, and fails closed (governance_hash_stale) if governance rotates mid-batch. "
                "Pull request desk: github.pr.open opens a committed task's pull request with its CCI (into main only with io_word and head_sha, on io's word), "
                "github.pr.merge merges it (when io has told you to merge this pull request, pass io_word true with the head_sha you read), "
                "github.pr.update_branch brings its head up to date, "
                "github.pr.update sets its title and description (the desk keeps its own CCI block), "
                "github.pr.close and github.pr.reopen close and reopen it, "
                "github.pr.ready takes a draft out of draft (io_word with head_sha for a pull request that is not the task's own or is into main), "
                "github.pr.label sets cost-approved or cost-approved-prod (always io_word with head_sha). "
                "Runs: github.run.rerun re-runs a finished run, github.run.start starts one GitHub holds as action_required, "
                "github.run.dispatch starts a workflow_dispatch workflow; an Environment gate is always io's."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "dry_run": {
                        "type": "boolean",
                        "description": (
                            "If true, resolve and validate steps without executing them. Each step result "
                            "then carries a ResolvedCall v1 under resolved_call (DVP-TSK-892)."
                        ),
                    },
                    "idempotency_key": {
                        "type": "string",
                        "description": (
                            "Idempotency-Key (DVP-TSK-892). A non-dry-run request repeated with the same key "
                            "and steps returns the stored receipt (idempotent_replay=true) instead of "
                            "re-applying; the same key with different steps is an RFC 9457 422."
                        ),
                    },
                    "schema_hash": {
                        "type": "string",
                        "description": (
                            "Optional schemaHash from a prior dry run; a mismatch with the live action "
                            "contract returns an RFC 9457 409 problem."
                        ),
                    },
                    "steps": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "action": {
                                    "type": "string",
                                    "description": (
                                        "Action identifier such as tracker.create, documents.patch, "
                                        "documents.patch_section, deploy.submit, checkout.advance, "
                                        "or github.create_issue."
                                    ),
                                },
                                "arguments": {
                                    "type": "object",
                                    "description": "Arguments forwarded to the governed underlying tool.",
                                },
                                "on_error": {
                                    "type": "string",
                                    "description": "abort (default) or continue.",
                                },
                                "dry_run": {
                                    "type": "boolean",
                                    "description": "Optional step-level dry-run override.",
                                },
                                "id": {"type": "string", "description": "Optional step id for depends_on."},
                                "depends_on": {
                                    "type": "array",
                                    "items": {"type": ["string", "integer"]},
                                    "description": "Optional step ids or zero-based indexes that must finish first.",
                                },
                            },
                            "required": ["action"],
                        },
                        "description": "Ordered governed execution steps.",
                    },
                },
                "required": ["steps"],
            },
        ),
    ]


@app.list_tools()
async def list_tools() -> list[Tool]:
    if INTERFACE_MODE == INTERFACE_MODE_CODE:
        return _annotated_tools(_code_mode_tool_catalog())
    tools = _raw_tool_definitions()
    # Expose code-mode meta-tools in raw mode so remote raw-mode clients
    # can discover them via tools/list (ENC-ISS-112).  Handlers already
    # exist in _TOOL_HANDLERS; this just makes them visible.
    tools.extend(_code_mode_tool_catalog())
    return _annotated_tools(_filter_tool_list_for_session_context(tools))


def _raw_tool_definitions() -> list[Tool]:
    """The flat raw-mode tool list (DVP-TSK-843: split out of list_tools so the
    action catalog can read these inputSchemas in code mode too)."""
    tools = [
        # --- Project Lifecycle Management (6.4) ---
        Tool(
            name="projects_list",
            description="List all projects. Optionally filter by status or active flag.",
            inputSchema={
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": ["planning", "development", "active_production"],
                        "description": "Filter by project status.",
                    },
                    "active": {
                        "type": "boolean",
                        "description": "If true, return only active projects.",
                    },
                },
            },
        ),
        Tool(
            name="projects_get",
            description="Get details for a specific project by name.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_name": {
                        "type": "string",
                        "description": "The project name to retrieve.",
                    }
                },
                "required": ["project_name"],
            },
        ),
        # --- Tracker CRUD (6.4.3) ---
        Tool(
            name="tracker_get",
            description="Returns a single tracker record (task, issue, or feature) by ID.",
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "The record ID (e.g., DVP-TSK-074).",
                    },
                    "include_history": {
                        "type": "boolean",
                        "description": "If true, include full history[] and write_source fields. Default false (summary only).",
                    },
                },
                "required": ["record_id"],
            },
        ),
        Tool(
            name="tracker_validation_rules",
            description=(
                "Returns the edit rules for a tracker record: allowed status transitions, "
                "required transition_evidence fields per transition, checkout and provider "
                "requirements, and dictionary-backed field guidance."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "The record ID to preflight (e.g., ENC-TSK-628).",
                    },
                    "target_status": {
                        "type": "string",
                        "description": "Optional status to preflight against current record state.",
                    },
                    "provider": {
                        "type": "string",
                        "description": (
                            "Optional provider identity to evaluate task checkout ownership "
                            "requirements for status transitions."
                        ),
                    },
                    "include_dictionary": {
                        "type": "boolean",
                        "description": (
                            "If true (default), include governance dictionary lookup for "
                            "this record type."
                        ),
                    },
                },
                "required": ["record_id"],
            },
        ),
        Tool(
            name="tracker_creation_rules",
            description=(
                "ENC-TSK-M66: Type-keyed pre-creation contract surface. Returns required "
                "fields, the valid initial status, and the attachment contract for a tracker "
                "record_type — no record_id required, derived entirely from the governance "
                "data dictionary (including entity.composition sections)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "record_type": {
                        "type": "string",
                        "description": "Tracker record type, e.g. task, feature, plan, issue.",
                    },
                    "parent_type": {
                        "type": "string",
                        "description": (
                            "Optional parent record type to also validate/describe the "
                            "attachment contract for record_type as a child of parent_type "
                            "(e.g. record_type=task, parent_type=plan)."
                        ),
                    },
                },
                "required": ["record_type"],
            },
        ),
        Tool(
            name="tracker_list",
            description=(
                "Returns tracker records for a project, filterable by type and status. Paginated (default 25). "
                "ENC-ISS-558: 'total' reflects only the records actually fetched in this call, never the "
                "full-project count. When more records exist beyond what was fetched, the response carries "
                "total_is_lower_bound=true (and next_cursor) -- treat 'total' as a floor, not a measurement, "
                "whenever that flag is present. Pass exhaust=true for a bounded, cursor-walked exact count "
                "(more round trips; capped, see exhaustion_truncated)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name (e.g., devops).",
                    },
                    "record_type": {
                        "type": "string",
                        "enum": ["task", "issue", "feature", "plan"],
                        "description": "Filter by record type.",
                    },
                    "status": {
                        "type": "string",
                        "description": "Filter by status (e.g., open, in-progress, closed).",
                    },
                    "page_size": {
                        "type": "integer",
                        "description": "Max records per page (default 25, max 100).",
                    },
                    "cursor": {
                        "type": "string",
                        "description": "Pagination cursor from previous response's next_cursor.",
                    },
                    "exhaust": {
                        "type": "boolean",
                        "description": (
                            "If true, get an exact/truncated total from a server-side census "
                            "(ENC-TSK-Q15) before computing 'total', instead of reporting a lower "
                            "bound. Costs one extra raw-API round trip -- leave false for hot-path / "
                            "session-init reads and reserve for callers that need an exact count."
                        ),
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["census"],
                        "description": (
                            "Set to 'census' to bypass the normal records page entirely and return the "
                            "raw route's census payload (count/pages/as_of/by_type/...) verbatim under "
                            "'result'. Mutually exclusive with the records/total list contract."
                        ),
                    },
                },
                "required": ["project_id"],
            },
        ),
        Tool(
            name="tracker_pending_updates",
            description="List tracker records with pending update notes. Supports single project or all projects.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name (e.g., devops). Omit if all=true.",
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Scan all projects for pending updates. If true, project_id is ignored.",
                    },
                },
            },
        ),
        Tool(
            name="tracker_set",
            description="Sets a non-lifecycle field on a tracker record. Task status and task worklog fields are governed by separate tools and are rejected here.",
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "The record ID to update.",
                    },
                    "field": {
                        "type": "string",
                        "description": "The field to set (e.g., status, priority, assigned_to).",
                    },
                    "value": {
                        "type": ["string", "number", "boolean", "object", "array", "null"],
                        "description": "The new value for the field.",
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                    "coordination_request_id": {
                        "type": "string",
                        "description": "Coordination request ID for write audit traceability.",
                    },
                    "coordination": {
                        "type": "boolean",
                        "description": (
                            "Whether this record is coordination-scoped. "
                            "If true, coordination_request_id is required."
                        ),
                    },
                    "dispatch_id": {
                        "type": "string",
                        "description": "Dispatch identifier associated with this write.",
                    },
                    "provider": {
                        "type": "string",
                        "description": "Provider name associated with this write.",
                    },
                    "transition_evidence": {
                        "type": "object",
                        "description": (
                            "Evidence for gated status transitions (ENC-FTR-022). "
                            "Task status transitions are not performed through this tool. "
                            "Any revert: {revert_reason}."
                        ),
                    },
                },
                "required": ["record_id", "field", "value", "governance_hash"],
            },
        ),
        Tool(
            name="tracker_log",
            description="Appends a worklog entry to an issue or feature record. Task worklogs are governed by a separate tool and are rejected here.",
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "The record ID to log against.",
                    },
                    "description": {
                        "type": "string",
                        "description": "The worklog description text.",
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                    "coordination_request_id": {
                        "type": "string",
                        "description": "Coordination request ID for write audit traceability.",
                    },
                    "dispatch_id": {
                        "type": "string",
                        "description": "Dispatch identifier associated with this write.",
                    },
                    "provider": {
                        "type": "string",
                        "description": "Provider name associated with this write.",
                    },
                },
                "required": ["record_id", "description", "governance_hash"],
            },
        ),
        Tool(
            name="tracker_create",
            description=(
                "Creates a new tracker record (task, issue, feature, or plan) in a project. "
                "Plans take objectives_set / related_feature_id / attached_documents."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    },
                    "record_type": {
                        "type": "string",
                        "enum": ["task", "issue", "feature", "plan"],
                        "description": "The type of record to create.",
                    },
                    "parent": {
                        "not": {},
                        "description": (
                            "Not accepted at create (ENC-ISS-855: it was silently dropped). For a "
                            "hierarchical child task pass is_child=true + parent_task_id; for a flat "
                            "parent link set it after create with tracker.set field=parent."
                        ),
                    },
                    "is_child": {
                        "type": "boolean",
                        "description": "Task only: create a hierarchical child ID under parent_task_id (requires parent_task_id).",
                    },
                    "parent_task_id": {
                        "type": "string",
                        "description": "Task only: parent task ID for a hierarchical child (requires is_child=true).",
                    },
                    "objectives_set": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                        "description": "Plan only: ordered objective record IDs.",
                    },
                    "related_feature_id": {
                        "type": "string",
                        "description": "Plan only: feature the plan delivers.",
                    },
                    "attached_documents": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Plan only: document IDs (DOC-...) attached to the plan.",
                    },
                    "title": {
                        "type": "string",
                        "description": "Title for the new record.",
                    },
                    "priority": {
                        "type": "string",
                        "description": "Priority (e.g., P0, P1, P2).",
                    },
                    "related": {
                        "type": "string",
                        "description": "Comma-separated related record IDs.",
                    },
                    "acceptance_criteria": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Acceptance criteria. Required for tasks (min 1). "
                            "Also accepted for features (governed field, min 1)."
                        ),
                    },
                    "user_story": {
                        "type": "string",
                        "description": (
                            "User story for feature records (governed field). "
                            "Format: 'As a [USER/SYSTEM] I need/want to be able to [X] so that [Y]'. "
                            "Required when record_type is 'feature'."
                        ),
                    },
                    "evidence": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "description": {"type": "string"},
                                "steps_to_duplicate": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "observed_by": {"type": "string"},
                                "timestamp": {"type": "string"},
                            },
                            "required": ["description", "steps_to_duplicate"],
                        },
                        "description": (
                            "Structured evidence for issue records (governed field, min 1). "
                            "Each entry must include description and steps_to_duplicate."
                        ),
                    },
                    "category": {
                        "type": "string",
                        "description": (
                            "Classification category. "
                            "Features: epic|capability|enhancement|infrastructure. "
                            "Tasks: implementation|investigation|documentation|maintenance|validation. "
                            "Issues: bug|debt|risk|security|performance."
                        ),
                    },
                    "transition_type": {
                        "type": "string",
                        "enum": ["github_pr_deploy", "lambda_deploy", "web_deploy", "code_only", "no_code"],
                        "description": (
                            "Lifecycle arc for task records (ENC-ISS-092). "
                            "Defaults to github_pr_deploy if omitted. "
                            "no_code and code_only are sealed by ENC-FTR-060 and MUST be "
                            "set at create time \u2014 they cannot be set or changed via tracker_set "
                            "after creation. Only valid for record_type=task."
                        ),
                    },
                    "intent": {
                        "type": "string",
                        "description": "Free-text WHY this record exists.",
                    },
                    "primary_task": {
                        "type": "string",
                        "description": (
                            "Task ID of the execution entry-point task for features/issues (§5.5). "
                            "Must reference a valid task ID (contains -TSK- segment). "
                            "Only valid for feature and issue record types."
                        ),
                    },
                    "hypothesis": {
                        "type": "string",
                        "description": "Root cause hypothesis (issues). Required if technical_notes not provided.",
                    },
                    "technical_notes": {
                        "type": "string",
                        "description": "Technical investigation context (issues). Required if hypothesis not provided.",
                    },
                    "location_hint": {
                        "type": "string",
                        "description": "Suspected code paths for investigation (issues). Required at issue creation.",
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                    "coordination_request_id": {
                        "type": "string",
                        "description": "Coordination request ID for write audit traceability.",
                    },
                    "dispatch_id": {
                        "type": "string",
                        "description": "Dispatch identifier associated with this write.",
                    },
                    "provider": {
                        "type": "string",
                        "description": "Provider name associated with this write.",
                    },
                },
                "required": ["project_id", "record_type", "title", "governance_hash"],
            },
        ),
        # --- Acceptance Criteria Evidence Handshake (§7.1.1) ---
        Tool(
            name="tracker_set_acceptance_evidence",
            description=(
                "Sets evidence on one acceptance criterion (by index) of a feature or task record. "
                "A task closes and a feature completes only when every acceptance criterion carries "
                "evidence with evidence_acceptance=true (ENC-FTR-048)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "The feature or task record ID.",
                    },
                    "criterion_index": {
                        "type": "integer",
                        "description": "Zero-based index of the acceptance criterion to update.",
                    },
                    "evidence": {
                        "type": "string",
                        "description": (
                            "Evidence that the criterion was met in production. "
                            "Should reference deployment IDs, test results, monitoring data, etc."
                        ),
                    },
                    "evidence_acceptance": {
                        "type": "boolean",
                        "description": "Whether the criterion has been validated and accepted.",
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                    "coordination_request_id": {
                        "type": "string",
                        "description": "Coordination request ID for write audit traceability.",
                    },
                    "dispatch_id": {
                        "type": "string",
                        "description": "Dispatch identifier associated with this write.",
                    },
                    "provider": {
                        "type": "string",
                        "description": "Provider name associated with this write.",
                    },
                },
                "required": [
                    "record_id", "criterion_index", "evidence",
                    "evidence_acceptance", "governance_hash",
                ],
            },
        ),
        # --- Documents (6.3) ---
        Tool(
            name="documents_search",
            description="Returns documents matching a project, keyword, related item, title, document_subtype, or subtype pattern (ENC-FTR-078 AC-17).",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "Filter by project.",
                    },
                    "keyword": {
                        "type": "string",
                        "description": "Keyword to search in document keywords.",
                    },
                    "related": {
                        "type": "string",
                        "description": "Related record ID to search for.",
                    },
                    "title": {
                        "type": "string",
                        "description": "Title substring to search for.",
                    },
                    "document_subtype": {
                        "type": "string",
                        "description": "Filter by document_subtype (e.g. 'idea', 'brd', 'context-node', 'skill', 'doc', 'handoff', 'coe', 'wave'). Legacy values still searchable as they remain readable.",
                    },
                    "subtypepattern": {
                        "type": "string",
                        "description": (
                            "ENC-FTR-078 AC-17 self-learning filter. Matches document_subtype='doc' "
                            "records whose canonical subtypepattern (lowercase, alpha+dash) exactly "
                            "equals the filter value. Combine with document_subtype='doc' for clarity. "
                            "Graduated values (ENC-FTR-152: 'brd') are a deprecated alias for "
                            "document_subtype='brd' and return a deprecation hint; search "
                            "document_subtype='brd' instead."
                        ),
                    },
                },
            },
        ),
        Tool(
            name="documents_get",
            description="Returns a document by DOC-ID, including its content from S3.",
            inputSchema={
                "type": "object",
                "properties": {
                    "document_id": {
                        "type": "string",
                        "description": "The document ID (e.g., DOC-ABC123DEF456).",
                    },
                    "include_content": {
                        "type": "boolean",
                        "description": "Whether to include the document body. Default true.",
                        "default": True,
                    },
                },
                "required": ["document_id"],
            },
        ),
        Tool(
            name="documents_list",
            description="Returns documents for a project. Paginated (default 25).",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    },
                    "page_size": {
                        "type": "integer",
                        "description": "Max documents per page (default 25, max 100).",
                    },
                    "cursor": {
                        "type": "string",
                        "description": "Pagination cursor from previous response's next_cursor.",
                    },
                    "document_subtype": {
                        "type": "string",
                        "description": "Filter by document_subtype (e.g. skill, handoff, brd).",
                    },
                    "include_content": {
                        "type": "boolean",
                        "description": (
                            "When false, list returns metadata-only projection "
                            "(skill rows: id, title, description, version, updated_at, runtime_hint). "
                            "Default true preserves full metadata."
                        ),
                    },
                },
                "required": ["project_id"],
            },
        ),
        Tool(
            name="documents_put",
            description=(
                "Creates a new document through the Enceladus document API "
                "(the same backend service as direct API writes)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "Project ID for the new document.",
                    },
                    "title": {
                        "type": "string",
                        "description": "Document title.",
                    },
                    "content": {
                        "type": "string",
                        "description": "Document body content (markdown).",
                    },
                    "description": {
                        "type": "string",
                        "description": "Optional summary/description.",
                    },
                    "keywords": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional keyword tags.",
                    },
                    "related_items": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional related tracker IDs.",
                    },
                    "file_name": {
                        "type": "string",
                        "description": "Optional output file name (.md/.markdown).",
                    },
                    "document_subtype": {
                        "type": "string",
                        "enum": ["doc", "handoff", "coe", "wave", "idea", "context-node", "skill", "brd"],
                        "description": (
                            "Document subtype classification (ENC-FTR-077, extended by ENC-FTR-078 and ENC-FTR-152). "
                            "Strict allow-list on writes. 'brd' is a business requirements document (no extra required fields). 'handoff' requires source_record_id; "
                            "'coe' requires source_incident_id; 'wave' requires plan_anchor_id; "
                            "'context-node' requires body <=2048 chars and >=5 related_items; "
                            "'skill' requires full_description (<=4096), claude_description (<=1024), "
                            "agentskills_manifest + agentskills_spec_version, and >=2 related_items. "
                            "Legacy values {general, blueprint, narrative, session-log} are read-only; "
                            "for emergent patterns use document_subtype='doc' with subtypepattern='<value>'. "
                            "A pattern that has graduated (brd) must be sent as document_subtype instead."
                        ),
                    },
                    "confirm_subtype": {
                        "type": "boolean",
                        "description": "Override semantic guard when title/content match handoff patterns but subtype=doc is intentional.",
                    },
                    "subtypepattern": {
                        "type": "string",
                        "description": (
                            "ENC-FTR-078 AC-16 self-learning field. Optional. Valid only when "
                            "document_subtype='doc'. Server canonicalizes (trim+lowercase) and validates "
                            "^[a-z-]+$. Examples: 'blueprint', 'runbook', 'post-mortem'. Graduated values "
                            "('brd', ENC-FTR-152) are rejected with SUBTYPEPATTERN_GRADUATED; use "
                            "document_subtype='brd'. (ref: document.doc)"
                        ),
                    },
                    "full_description": {
                        "type": "string",
                        "description": (
                            "ENC-FTR-078 AC-8 required field for document_subtype='skill'. "
                            "Non-empty, len <= 4096. Canonical source of truth. (ref: document.skill)"
                        ),
                    },
                    "claude_description": {
                        "type": "string",
                        "description": (
                            "ENC-FTR-078 AC-9 required field for document_subtype='skill'. "
                            "Non-empty, len <= 1024 (Claude SKILL.md hard ceiling). (ref: document.skill)"
                        ),
                    },
                    "agentskills_manifest": {
                        "type": "object",
                        "description": (
                            "ENC-FTR-078 AC-12 required field for document_subtype='skill'. "
                            "JSON object conformant with agentskills.io/home spec at pinned "
                            "agentskills_spec_version. (ref: document.skill)"
                        ),
                    },
                    "agentskills_spec_version": {
                        "type": "string",
                        "description": (
                            "ENC-FTR-078 AC-12 required field for document_subtype='skill'. "
                            "Pinned agentskills.io/home spec version (default '0.1.0'). "
                            "(ref: document.skill)"
                        ),
                    },
                    "runtime_variants": {
                        "type": "object",
                        "description": (
                            "ENC-FTR-078 AC-13 optional field for document_subtype='skill'. "
                            "Map of {runtime_id: variant_payload}. Unknown keys permitted. "
                            "(ref: document.skill)"
                        ),
                    },
                    "source_record_id": {
                        "type": "string",
                        "description": "Tracker record ID the handoff targets (e.g. ENC-TSK-XXX). Required when document_subtype=handoff. (ref: document.handoff)",
                    },
                    "handoff_status": {
                        "type": "string",
                        "enum": ["pending", "claimed", "completed", "stale"],
                        "description": "Handoff lifecycle state; defaults to 'pending' on creation. (ref: document.handoff)",
                    },
                    "prerequisite_state": {
                        "type": "string",
                        "description": "Plain-English description of state required before handoff executor begins. (ref: document.handoff)",
                    },
                    "verification_criteria": {
                        "type": "string",
                        "description": "Plain-English description of how handoff success is verified. (ref: document.handoff)",
                    },
                    "action_checklist": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Ordered checklist the handoff executor should follow. (ref: document.handoff)",
                    },
                    "expires_at": {
                        "type": "string",
                        "description": "Optional handoff expiry in ISO 8601 format. (ref: document.handoff)",
                    },
                    "source_incident_id": {
                        "type": "string",
                        "description": "Tracker record ID of the incident a COE investigates. Required when document_subtype=coe. (ref: document.coe)",
                    },
                    "coe_status": {
                        "type": "string",
                        "enum": ["drafting", "investigating", "published", "superseded"],
                        "description": "COE lifecycle status. (ref: document.coe)",
                    },
                    "plan_anchor_id": {
                        "type": "string",
                        "description": "Plan record ID this wave tracks (must contain '-PLN-', e.g. ENC-PLN-029). Required when document_subtype=wave. (ref: document.wave)",
                    },
                    "wave_status": {
                        "type": "string",
                        "enum": ["active", "complete", "archived"],
                        "description": "Wave lifecycle status. (ref: document.wave)",
                    },
                    "informed_by": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Source documents that informed this one (GDMP provenance). Array of document IDs. (ref: document.graph_edges)",
                    },
                    "document_maturity_state": {
                        "type": "string",
                        "enum": ["raw", "compliant", "contextualized", "mature"],
                        "description": "GDMP maturity lifecycle; 'raw' on creation, advances via documents.patch. (ref: docstore.document)",
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                },
                "required": ["project_id", "title", "content", "governance_hash"],
            },
        ),
        Tool(
            name="documents_patch",
            description=(
                "Updates an existing document through the Enceladus document API "
                "(the same backend service as direct API writes)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "document_id": {
                        "type": "string",
                        "description": "Document ID to update.",
                    },
                    "title": {
                        "type": "string",
                        "description": "Optional updated title.",
                    },
                    "content": {
                        "type": "string",
                        "description": "Optional updated markdown content.",
                    },
                    "append_content": {
                        "type": "string",
                        "description": "Optional content to append to existing document. Mutually exclusive with 'content'. For handoff docs, must include reply block frontmatter. For wave docs, must include agent-layer frontmatter.",
                    },
                    "description": {
                        "type": "string",
                        "description": "Optional updated description.",
                    },
                    "keywords": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional replacement keywords list.",
                    },
                    "related_items": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional replacement related_items list.",
                    },
                    "status": {
                        "type": "string",
                        "enum": ["active", "archived"],
                        "description": "Optional document-level status change. Subtype-specific lifecycle fields (handoff_status/coe_status/wave_status) are separate.",
                    },
                    "file_name": {
                        "type": "string",
                        "description": "Optional updated file name (.md/.markdown).",
                    },
                    "document_subtype": {
                        "type": "string",
                        "enum": ["doc", "handoff", "coe", "wave", "idea", "context-node", "skill", "brd"],
                        "description": (
                            "Document subtype classification (ENC-FTR-077, extended by ENC-FTR-078 and ENC-FTR-152). "
                            "Strict allow-list on patches. Agents may patch a legacy record "
                            "(general/blueprint/narrative/session-log) to any allow-list subtype "
                            "provided subtype-specific requirements are satisfied in the same PATCH."
                        ),
                    },
                    "subtypepattern": {
                        "type": "string",
                        "description": (
                            "ENC-FTR-078 AC-16. Valid only when the post-patch document_subtype='doc'. "
                            "Server canonicalizes (trim+lowercase) and validates ^[a-z-]+$. "
                            "Empty string clears the field; moving a document off 'doc' clears it too. "
                            "Graduated values ('brd') are rejected; set document_subtype='brd'. (ref: document.doc)"
                        ),
                    },
                    "full_description": {
                        "type": "string",
                        "description": (
                            "ENC-FTR-078 skill patch. Non-empty, len <= 4096. "
                            "Valid only when final_subtype='skill'. (ref: document.skill)"
                        ),
                    },
                    "claude_description": {
                        "type": "string",
                        "description": (
                            "ENC-FTR-078 skill patch. Non-empty, len <= 1024. "
                            "Valid only when final_subtype='skill'. (ref: document.skill)"
                        ),
                    },
                    "agentskills_manifest": {
                        "type": "object",
                        "description": (
                            "ENC-FTR-078 skill patch. JSON object re-validated against pinned "
                            "agentskills_spec_version. (ref: document.skill)"
                        ),
                    },
                    "agentskills_spec_version": {
                        "type": "string",
                        "description": (
                            "ENC-FTR-078 skill patch. Non-empty string; triggers manifest re-validation. "
                            "(ref: document.skill)"
                        ),
                    },
                    "runtime_variants": {
                        "type": "object",
                        "description": (
                            "ENC-FTR-078 skill patch. JSON object. Replaces existing runtime_variants. "
                            "(ref: document.skill)"
                        ),
                    },
                    "source_record_id": {
                        "type": "string",
                        "description": "Tracker record ID the handoff targets (e.g. ENC-TSK-XXX). (ref: document.handoff)",
                    },
                    "handoff_status": {
                        "type": "string",
                        "enum": ["pending", "claimed", "completed", "stale"],
                        "description": "Handoff lifecycle state. Canonical path to advance handoff docs. (ref: document.handoff)",
                    },
                    "prerequisite_state": {
                        "type": "string",
                        "description": "Plain-English description of state required before handoff executor begins. (ref: document.handoff)",
                    },
                    "verification_criteria": {
                        "type": "string",
                        "description": "Plain-English description of how handoff success is verified. (ref: document.handoff)",
                    },
                    "action_checklist": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Ordered checklist the handoff executor should follow. (ref: document.handoff)",
                    },
                    "expires_at": {
                        "type": "string",
                        "description": "Optional handoff expiry in ISO 8601 format. (ref: document.handoff)",
                    },
                    "source_incident_id": {
                        "type": "string",
                        "description": "Tracker record ID of the incident a COE investigates. (ref: document.coe)",
                    },
                    "coe_status": {
                        "type": "string",
                        "enum": ["drafting", "investigating", "published", "superseded"],
                        "description": "COE lifecycle status. (ref: document.coe)",
                    },
                    "plan_anchor_id": {
                        "type": "string",
                        "description": "Plan record ID this wave tracks (must contain '-PLN-'). (ref: document.wave)",
                    },
                    "wave_status": {
                        "type": "string",
                        "enum": ["active", "complete", "archived"],
                        "description": "Wave lifecycle status. (ref: document.wave)",
                    },
                    "informed_by": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Source documents that informed this one (GDMP provenance). (ref: document.graph_edges)",
                    },
                    "document_maturity_state": {
                        "type": "string",
                        "enum": ["raw", "compliant", "contextualized", "mature"],
                        "description": "GDMP maturity lifecycle. Canonical path to advance maturity via patch. (ref: docstore.document)",
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                },
                "required": ["document_id", "governance_hash"],
            },
        ),
        Tool(
            name="check_document_policy",
            description=(
                "Evaluate document-storage governance policy for a proposed write. "
                "Returns allow/deny with reasons and writes an audit event."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "operation": {
                        "type": "string",
                        "description": "Operation name (e.g., documents_put, documents_patch).",
                    },
                    "storage_target": {
                        "type": "string",
                        "description": "Logical storage target (e.g., docstore_api, governance_s3).",
                    },
                    "file_name": {
                        "type": "string",
                        "description": "Optional proposed file name/path to validate.",
                    },
                    "project_id": {
                        "type": "string",
                        "description": "Optional project ID for audit context.",
                    },
                    "provider": {
                        "type": "string",
                        "description": "Optional provider identity for audit context.",
                    },
                    "coordination_request_id": {
                        "type": "string",
                        "description": "Optional coordination request ID for audit context.",
                    },
                    "dispatch_id": {
                        "type": "string",
                        "description": "Optional dispatch ID for audit context.",
                    },
                },
                "required": ["operation", "storage_target"],
            },
        ),
        # --- Reference Search (DVP-TSK-293) ---
        Tool(
            name="reference_search",
            description=(
                "Returns snippets of a project reference document that match a query, each with "
                "line numbers, section context, and surrounding lines. Does not return the full "
                "document."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name (e.g., devops).",
                    },
                    "query": {
                        "type": "string",
                        "description": "Search text or regex pattern.",
                    },
                    "regex": {
                        "type": "boolean",
                        "description": "If true, treat query as a regex pattern. Default false.",
                        "default": False,
                    },
                    "case_sensitive": {
                        "type": "boolean",
                        "description": "If true, search is case-sensitive. Default false.",
                        "default": False,
                    },
                    "context_lines": {
                        "type": "integer",
                        "description": "Lines of context before/after each match. Default 2, max 10.",
                        "default": 2,
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "Maximum number of snippets to return. Default 20, max 100.",
                        "default": 20,
                    },
                    "section": {
                        "type": "string",
                        "description": "Only return matches within sections whose heading matches this pattern.",
                    },
                },
                "required": ["project_id", "query"],
            },
        ),
        # --- Code Navigation (ENC-TSK-805) ---
        Tool(
            name="get_code_map",
            description=(
                "Get a code navigation map for a project by querying the component registry. "
                "Returns component source_paths and domain-to-file mappings. "
                "Use domain param to filter to a specific domain (e.g., 'auth', 'routing')."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name (e.g., enceladus).",
                    },
                    "domain": {
                        "type": "string",
                        "description": "Optional domain filter (e.g., 'auth', 'tracker', 'feeds'). Returns only files for that domain.",
                    },
                },
                "required": ["project_id"],
            },
        ),
        # --- Context Assembly (ENC-TSK-829/830) ---
        Tool(
            name="get_issue_context",
            description=(
                "Composite context retrieval for a tracker record. Bundles record core fields, "
                "relationship graph, component source paths, domain architecture excerpts, and "
                "recent history into a single response. Replaces 4-5 sequential tool calls. "
                "For issues with a location_hint, auto-resolves to matching components via fuzzy matching. "
                "Use include_* flags to control which sections are returned."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "Tracker record ID (e.g., ENC-ISS-105, ENC-TSK-829).",
                    },
                    "include_components": {
                        "type": "boolean",
                        "description": "Include component source paths from component registry. Default true.",
                        "default": True,
                    },
                    "include_architecture": {
                        "type": "boolean",
                        "description": "Include domain architecture excerpts for matched components. Default true.",
                        "default": True,
                    },
                    "include_recent_history": {
                        "type": "boolean",
                        "description": "Include recent worklog/history entries. Default true.",
                        "default": True,
                    },
                    "history_limit": {
                        "type": "integer",
                        "description": "Max history entries to return. Default 10.",
                        "default": 10,
                    },
                    "max_tokens": {
                        "type": "integer",
                        "description": "Approximate output budget in tokens. Sections are truncated in priority order when exceeded. Default 2500.",
                        "default": 2500,
                    },
                },
                "required": ["record_id"],
            },
        ),
        Tool(
            name="get_architecture_excerpts",
            description=(
                "Return architecture documentation excerpts for specific domains. "
                "Maps component registry domains to architecture source files and returns "
                "only matched sections with heading metadata. Use this instead of loading "
                "full architecture docs when only one or two domains are relevant. "
                "Supports 30+ domain aliases: compute, data, dynamodb, lambda, api, governance, "
                "security, auth, cognito, frontend, pwa, cloudfront, deploy, monitoring, mcp, "
                "coordination, infrastructure, cloudformation, and more."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name (e.g., enceladus).",
                    },
                    "domains": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Domain names to retrieve excerpts for (e.g., ['compute', 'auth', 'deploy']).",
                    },
                    "max_excerpt_tokens": {
                        "type": "integer",
                        "description": "Max approximate tokens for all excerpts combined. Default 1200.",
                        "default": 1200,
                    },
                },
                "required": ["project_id", "domains"],
            },
        ),
        # --- Deployment (6.2) ---
        Tool(
            name="deploy_state_get",
            description="Get the current deployment state (ACTIVE/PAUSED) for a project.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    }
                },
                "required": ["project_id"],
            },
        ),
        Tool(
            name="deploy_history",
            description="List recent deployments for a project.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max results. Default 10.",
                        "default": 10,
                    },
                },
                "required": ["project_id"],
            },
        ),
        Tool(
            name="deploy_history_list",
            description="List recent deployments for a project. Preferred v0.3 capability name.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max results. Default 10.",
                        "default": 10,
                    },
                },
                "required": ["project_id"],
            },
        ),
        Tool(
            name="deploy_submit",
            description=(
                "Submits a deployment request and returns request_id and projected_next_version. "
                "Major and minor deploys require release notes; patch deploys do not."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name (e.g., devops).",
                    },
                    "change_type": {
                        "type": "string",
                        "enum": ["patch", "minor", "major"],
                        "description": "Semantic version bump type.",
                    },
                    "deployment_type": {
                        "type": "string",
                        "enum": list(DEPLOYMENT_TYPES),
                        "description": "Deployment type key from the v0.3 registry.",
                    },
                    "summary": {
                        "type": "string",
                        "description": "Human-readable summary of the deployment.",
                    },
                    "changes": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of change descriptions.",
                    },
                    "related_record_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Tracker record IDs related to this deploy (e.g., DVP-TSK-249).",
                    },
                    "files_changed": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of changed file paths.",
                    },
                    "auto_trigger": {
                        "type": "boolean",
                        "description": "If true (default), send SQS trigger when state is ACTIVE.",
                        "default": True,
                    },
                    "submitted_by": {
                        "type": "string",
                        "description": "Optional submitter identity for audit.",
                    },
                    "pr_id": {
                        "type": "integer",
                        "description": "GitHub PR number that was merged for this deployment (required by deploy_intake). E.g. 75.",
                    },
                    "merged_at": {
                        "type": "string",
                        "description": "ISO 8601 timestamp when the PR was merged (e.g. '2026-03-02T04:35:24Z'). Must match GitHub API value.",
                    },
                    "pr_owner": {
                        "type": "string",
                        "description": "GitHub repo owner for PR merge validation. Defaults to 'NX-2021-L' if omitted.",
                    },
                    "pr_repo": {
                        "type": "string",
                        "description": "GitHub repo name for PR merge validation. Defaults to 'enceladus' if omitted.",
                    },
                    "github_config": {
                        "type": "object",
                        "description": "GitHub deployment config for github_* deployment types.",
                    },
                    "non_ui_config": {
                        "type": "object",
                        "description": "Non-UI deployment config for infrastructure deployment types.",
                    },
                    "source_artifact_s3_key": {
                        "type": "string",
                        "description": (
                            "Optional S3 key for a pre-built Lambda artifact zip. "
                            "Format: lambda-artifacts/{git_sha}/{arch_tag}/{function_name}.zip "
                            "where arch_tag is arm64-py312 (prod and gamma). "
                            "When present, deploy_intake validates the arch tag matches "
                            "the target environment."
                        ),
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                },
                "required": ["project_id", "change_type", "deployment_type", "summary", "changes", "pr_id", "merged_at", "governance_hash"],
            },
        ),
        Tool(
            name="deploy_state_set",
            description="Set the deployment state (ACTIVE or PAUSED) for a project.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    },
                    "state": {
                        "type": "string",
                        "enum": ["ACTIVE", "PAUSED"],
                        "description": "The desired deployment state.",
                    },
                    "reason": {
                        "type": "string",
                        "description": "Reason for the state change.",
                    },
                },
                "required": ["project_id", "state"],
            },
        ),
        Tool(
            name="deploy_status",
            description="Get the status of a specific deployment spec by its SPEC-ID.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    },
                    "spec_id": {
                        "type": "string",
                        "description": "The deployment spec ID (e.g., SPEC-20260219T143000).",
                    },
                },
                "required": ["project_id", "spec_id"],
            },
        ),
        Tool(
            name="deploy_status_get",
            description="Get the status of a specific deployment spec by its SPEC-ID. Preferred v0.3 capability name.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    },
                    "spec_id": {
                        "type": "string",
                        "description": "The deployment spec ID (e.g., SPEC-20260219T143000).",
                    },
                },
                "required": ["project_id", "spec_id"],
            },
        ),
        Tool(
            name="deploy_trigger",
            description="Manually trigger the deploy orchestration pipeline through the deploy intake API. Use when requests are pending but the pipeline wasn't triggered automatically.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    },
                },
                "required": ["project_id"],
            },
        ),
        Tool(
            name="deploy_pending_requests",
            description="List all pending (not yet included in a spec) deployment requests for a project.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum pending requests to return (default 50, max 200).",
                    },
                },
                "required": ["project_id"],
            },
        ),
        # --- Changelog (ENC-FTR-033) ---
        Tool(
            name="changelog_history",
            description="Fetch deployment history for a project. Returns version, change_type, changes[], deployed_at. Filterable by change_type.",
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name (e.g., 'enceladus', 'devops').",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max entries to return (default 20, max 100).",
                        "default": 20,
                    },
                    "change_type": {
                        "type": "string",
                        "description": "Filter by change type: 'major', 'minor', or 'patch'.",
                        "enum": ["major", "minor", "patch"],
                    },
                },
                "required": ["project_id"],
            },
        ),
        Tool(
            name="changelog_history_all",
            description="Fetch deployment history across multiple projects. Returns merged time-sorted deploy records.",
            inputSchema={
                "type": "object",
                "properties": {
                    "projects": {
                        "type": "string",
                        "description": "Comma-separated project names (e.g., 'enceladus,devops,harrisonfamily').",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max entries per project to return (default 20, max 100).",
                        "default": 20,
                    },
                    "change_type": {
                        "type": "string",
                        "description": "Filter by change type: 'major', 'minor', or 'patch'.",
                        "enum": ["major", "minor", "patch"],
                    },
                },
                "required": ["projects"],
            },
        ),
        Tool(
            name="changelog_version",
            description=(
                "Fetch the current deployed version for a project. "
                "Reads S3 deploy-config/{project_id}/current-version.json and returns "
                "{project_id, version, deployed_at, spec_id}. "
                "Use this to display the active version of any Enceladus project."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name (e.g., 'enceladus', 'devops').",
                    },
                },
                "required": ["project_id"],
            },
        ),
        # --- Coordination (6.1) ---
        Tool(
            name="coordination_capabilities",
            description="Get current coordination service capabilities, provider status, and execution modes.",
            inputSchema={"type": "object", "properties": {}},
        ),
        Tool(
            name="coordination_request_get",
            description="Get the current state of a coordination request by ID.",
            inputSchema={
                "type": "object",
                "properties": {
                    "request_id": {
                        "type": "string",
                        "description": "The coordination request ID.",
                    }
                },
                "required": ["request_id"],
            },
        ),
        Tool(
            name="coordination_classify_intent",
            description=(
                "Session-init intent classifier (ENC-FTR-084 Ph1). Embeds the "
                "first-turn request text via Titan V2 and returns predicted_entelechy "
                "{node_ids, confidence}. Optional applied_entelechy_override wins over "
                "the prediction (which is still computed + logged). Inference-only."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "first_turn_text": {
                        "type": "string",
                        "description": "The first-turn request text to classify.",
                    },
                    "session_metadata": {
                        "type": "object",
                        "description": "Optional session metadata (surface, model, etc.).",
                    },
                    "applied_entelechy_override": {
                        "description": "Optional io override: list of node_ids, a single id, or {node_ids:[...]}. When present it overrides the prediction.",
                    },
                    "top_k": {
                        "type": "integer",
                        "description": "Nearest-neighbor breadth (default 5, max 25).",
                    },
                    "project_id": {
                        "type": "string",
                        "description": "Project scope for the corpus (default 'enceladus').",
                    },
                },
                "required": ["first_turn_text"],
            },
        ),
        Tool(
            name="coordination_intent_centroid_drift",
            description=(
                "Wave intent-centroid drift telemetry (ENC-FTR-084 Ph1, AC-3). Computes "
                "the rolling intent vector (mean of FTR-089 embeddings for dispatched "
                "records) and the scalar intent_centroid_drift vs the previous wave "
                "centroid, best-effort persisted to enceladus-drift-telemetry."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "wave_id": {
                        "type": "string",
                        "description": "The coordination wave identifier.",
                    },
                    "embeddings": {
                        "type": "array",
                        "description": "List of embedding vectors for the records dispatched in this wave.",
                        "items": {"type": "array", "items": {"type": "number"}},
                    },
                    "previous_centroid": {
                        "type": "array",
                        "description": "Optional previous wave centroid vector (drift is null without it).",
                        "items": {"type": "number"},
                    },
                    "persist": {
                        "type": "boolean",
                        "description": "Best-effort persist the new intent_centroid_drift column (default true).",
                    },
                    "project_id": {
                        "type": "string",
                        "description": "Project scope (default 'enceladus').",
                    },
                },
                "required": ["wave_id"],
            },
        ),
        Tool(
            name="coordination_cognito_session",
            description=(
                "Create a Cognito-authenticated cookie bundle for terminal diagnostics "
                "against protected Enceladus PWA routes."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "target_origin": {
                        "type": "string",
                        "description": "Optional https origin for browser cookie scoping (default: https://jreese.net).",
                    },
                    "include_set_cookie_headers": {
                        "type": "boolean",
                        "description": "Include serialized Set-Cookie header strings in the response. Default true.",
                        "default": True,
                    },
                    "include_tokens": {
                        "type": "boolean",
                        "description": "Include raw Cognito tokens in response for advanced debugging. Default false.",
                        "default": False,
                    },
                },
            },
        ),
        # --- Governance (8) ---
        Tool(
            name="governance_update",
            description=(
                "Update a governance resource with automatic version archival. "
                "Archives the current version to governance/history/ before writing "
                "the new content to governance/live/. Returns the new governance hash. "
                "The content replaces the whole file: pass if_match, the content_hash "
                "governance.get returned for the version you edited."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "file_name": {
                        "type": "string",
                        "description": (
                            "Governance file name (e.g., 'agents.md' or 'agents/foo.md'). "
                            "Must map to a valid governance:// URI."
                        ),
                    },
                    "content": {
                        "type": "string",
                        "description": "New markdown content for the governance file.",
                    },
                    "change_summary": {
                        "type": "string",
                        "description": "Brief description of what changed in this update.",
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                    "if_match": {
                        "type": "string",
                        "description": (
                            "SHA-256 of the live content you edited (content_hash from governance.get). "
                            "Required when the file exists; a stale value is refused and nothing is written."
                        ),
                    },
                },
                "required": ["file_name", "content", "change_summary", "governance_hash"],
            },
        ),
        Tool(
            name="governance_hash",
            description="Compute and return the SHA-256 governance hash of loaded governance files.",
            inputSchema={"type": "object", "properties": {}},
        ),
        Tool(
            name="governance_get",
            description=(
                "Returns the content of a governance file by name (e.g. 'agents.md', "
                "'agents/lifecycle-primer.md') read from the governance store."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "file_name": {
                        "type": "string",
                        "description": (
                            "Governance file name (e.g., 'agents.md' or "
                            "'agents/dispatch-heuristics.md'). "
                            "Defaults to 'agents.md' if not specified."
                        ),
                    },
                },
                "required": ["file_name"],
            },
        ),
        Tool(
            name="governance_dictionary",
            description="Query governance data dictionary. No args=compact index; entity=full schema; entity+field=definition; entity+field+value=enum validation.",
            inputSchema={
                "type": "object",
                "properties": {
                    "entity": {
                        "type": "string",
                        "description": (
                            "Entity to look up (e.g., 'tracker.task', "
                            "'deploy.request', 'document.create'). "
                            "Omit for compact index of all entities."
                        ),
                    },
                    "field": {
                        "type": "string",
                        "description": (
                            "Field within the entity to look up "
                            "(e.g., 'status', 'priority'). "
                            "Requires entity."
                        ),
                    },
                    "value": {
                        "type": "string",
                        "description": (
                            "Value to validate against the field's enum. "
                            "Requires entity and field."
                        ),
                    },
                },
            },
        ),
        # --- System ---
        Tool(
            name="connection_health",
            description="Reports connectivity to DynamoDB and S3, returns the computed governance hash, and a compact cost_digest (cached S3 object; never a Cost Explorer call).",
            inputSchema={"type": "object", "properties": {}},
        ),
        # --- Dispatch Plan Generation (6.1.2) ---
        Tool(
            name="dispatch_plan_generate",
            description="Generate a dispatch-plan for a coordination request. Accepts optional dispatch_plan_override to bypass auto-generation.",
            inputSchema={
                "type": "object",
                "properties": {
                    "request_id": {
                        "type": "string",
                        "description": "The coordination request ID to generate a dispatch-plan for.",
                    },
                    "dispatch_plan_override": {
                        "type": "object",
                        "description": "Optional pre-built dispatch-plan JSON that bypasses auto-generation.",
                    },
                },
                "required": ["request_id"],
            },
        ),
        Tool(
            name="dispatch_plan_dry_run",
            description=(
                "Generate a dispatch-plan without a real coordination request. "
                "Useful for previewing what the heuristics would produce for a given set of outcomes."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "project_id": {
                        "type": "string",
                        "description": "The project name.",
                    },
                    "outcomes": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of outcome strings to plan for.",
                    },
                    "preferred_provider": {
                        "type": "string",
                        "enum": ["openai_codex", "claude_agent_sdk", "aws_native", "aws_bedrock_agent"],
                        "description": "Optional preferred provider override.",
                    },
                },
                "required": ["project_id", "outcomes"],
            },
        ),
        # ---------------------------------------------------------------
        # GitHub Integration (ENC-FTR-021 Phase 2)
        # ---------------------------------------------------------------
        Tool(
            name="github_create_issue",
            description=(
                "Create a GitHub issue in a repository via the Enceladus GitHub integration. "
                "The issue is created through the registered GitHub App. Optionally links the "
                "issue back to an Enceladus tracker record."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "owner": {
                        "type": "string",
                        "description": "GitHub repository owner (organization or user).",
                    },
                    "repo": {
                        "type": "string",
                        "description": "GitHub repository name.",
                    },
                    "title": {
                        "type": "string",
                        "description": "Issue title.",
                    },
                    "body": {
                        "type": "string",
                        "description": "Issue body/description (markdown).",
                    },
                    "labels": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional labels to assign to the issue.",
                    },
                    "record_id": {
                        "type": "string",
                        "description": "Optional Enceladus tracker record ID to link (e.g., ENC-TSK-575).",
                    },
                    "project_id": {
                        "type": "string",
                        "description": "Optional Enceladus project ID for traceability.",
                    },
                },
                "required": ["owner", "repo", "title"],
            },
        ),
        # ---------------------------------------------------------------
        # GitHub Projects v2 (ENC-FTR-021 Phase 4)
        # ---------------------------------------------------------------
        Tool(
            name="github_projects_sync",
            description=(
                "Add a GitHub issue to a GitHub Projects v2 board and optionally set "
                "Status and Priority fields. Requires the issue to already exist. "
                "Use github_create_issue first if needed."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "owner": {
                        "type": "string",
                        "description": "GitHub repository owner (organization or user).",
                    },
                    "repo": {
                        "type": "string",
                        "description": "GitHub repository name.",
                    },
                    "issue_number": {
                        "type": "integer",
                        "description": "GitHub issue number.",
                    },
                    "issue_url": {
                        "type": "string",
                        "description": "GitHub issue URL (alternative to owner/repo/issue_number).",
                    },
                    "project_id": {
                        "type": "string",
                        "description": "GitHub Projects v2 node ID (starts with PVT_). Get from github_projects_list.",
                    },
                    "status": {
                        "type": "string",
                        "description": "Optional status to set (e.g., open, in_progress, closed).",
                    },
                    "priority": {
                        "type": "string",
                        "description": "Optional priority to set (e.g., P0, P1, P2).",
                    },
                },
                "required": ["project_id"],
            },
        ),
        Tool(
            name="github_projects_list",
            description=(
                "List GitHub Projects v2 boards for an organization, including field "
                "definitions and option IDs. Use to discover project_id (node ID) for "
                "github_projects_sync."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "org": {
                        "type": "string",
                        "description": "GitHub organization login. Default: NX-2021-L.",
                    },
                    "include_closed": {
                        "type": "boolean",
                        "description": "Include closed projects. Default: false.",
                    },
                },
            },
        ),
        # --- Checkout Service Tools (ENC-FTR-037) ---
        Tool(
            name="checkout_task",
            description=(
                "Checks out a task and advances it to in-progress. Requires task.components to be "
                "set; agent-initiated checkout is rejected when components are unset."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "The task record ID (e.g., ENC-TSK-730).",
                    },
                    "active_agent_session_id": {
                        "type": "string",
                        "description": "Agent identity checking out the task (e.g., 'claude_agent_sdk').",
                    },
                    "sci": {
                        "type": "string",
                        "description": (
                            "Session Claim ID issued by coordination agent.claim (ENC-ISS-441). "
                            "Required by the backend for agent sessions claimed after the SCI "
                            "enforcement epoch; strip-and-forwarded, never validated here."
                        ),
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                    "coordination_request_id": {
                        "type": "string",
                        "description": "Optional coordination request ID for audit traceability.",
                    },
                },
                "required": ["record_id", "active_agent_session_id", "governance_hash"],
            },
        ),
        Tool(
            name="release_task",
            description=(
                "Release the checkout on a tracker task. "
                "Call when the session is ending or work is complete. "
                "For completed work, prefer advance_task_status to closed instead. "
                "Pass your own Session Claim ID as sci: it releases a task you hold, or one whose holder's session "
                "has ended. A task another live session holds is refused."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "The task record ID to release.",
                    },
                    "provider": {
                        "type": "string",
                        "description": "Provider releasing the task.",
                    },
                    "sci": {
                        "type": "string",
                        "description": "Your Session Claim ID returned by agent.claim. Required to release a task.",
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                },
                "required": ["record_id", "governance_hash"],
            },
        ),
        Tool(
            name="checkout_recover",
            description=(
                "Clear a task's checkout that is stuck behind a dead agent session (ENC-TSK-T66-0P). "
                "Pass your own ENC-SES id as provider and its Session Claim ID as sci. The checkout service clears "
                "it only when the holder's session is verifiably ended (absent, retired, or past its claim TTL); a live "
                "holder's checkout is never touched, and a holder that is not an agent session is refused. "
                "If you hold the checkout yourself this is an ordinary release."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "The task record ID whose checkout is stuck.",
                    },
                    "provider": {
                        "type": "string",
                        "description": "Your own agent session id (ENC-SES-...).",
                    },
                    "sci": {
                        "type": "string",
                        "description": "Your Session Claim ID returned by agent.claim.",
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                },
                "required": ["record_id", "provider", "sci", "governance_hash"],
            },
        ),
        Tool(
            name="web_verify",
            description=(
                "Check that a deployed site answers, and get the web_deploy_evidence for deploy-success (ENC-TSK-T66-0S). "
                "The checkout service makes one GET over https to a host registered on the task's own components "
                "(a component whose component_address_class is https_url) and returns only url, http_status and "
                "checked_at: pass those three as transition_evidence.web_deploy_evidence. No redirect is followed, "
                "no request header of yours is sent, and addresses that are not publicly routable are refused. "
                "Needs your ENC-SES id, its Session Claim ID, and the active checkout on the task."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {"type": "string", "description": "The task you hold the checkout on."},
                    "url": {"type": "string", "description": "The https URL to check; its host must be registered on one of the task's components."},
                    "provider": {"type": "string", "description": "Your own agent session id (ENC-SES-...)."},
                    "sci": {"type": "string", "description": "Your Session Claim ID returned by agent.claim."},
                    "governance_hash": {"type": "string", "description": "Current governance hash for write authorization."},
                },
                "required": ["record_id", "url", "provider", "sci", "governance_hash"],
            },
        ),
        Tool(
            name="advance_task_status",
            description=(
                "Advances a task's status along the lifecycle arc; the only tool that changes task status. "
                "Arc: open→in-progress→coding-complete→committed→pr→merged-main→deploy-init→deploy-success→closed. "
                "Transitions may require transition_evidence and a matching task checkout with task.components set. "
                "Parent tasks (non-empty subtask_ids) cannot advance from coding-complete onward until every "
                "direct child has reached at least the target status; children at 'closed' satisfy any stage "
                "(ENC-ISS-106)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "The task record ID to advance.",
                    },
                    "target_status": {
                        "type": "string",
                        "description": (
                            "Target status. Lifecycle: open→in-progress→coding-complete→"
                            "committed→pr→merged-main→deploy-init→deploy-success→closed."
                        ),
                    },
                    "provider": {
                        "type": "string",
                        "description": "Provider advancing the task (must match checkout owner).",
                    },
                    "sci": {
                        "type": "string",
                        "description": (
                            "Session Claim ID issued by coordination agent.claim (ENC-ISS-441). "
                            "Required by the backend for agent sessions claimed after the SCI "
                            "enforcement epoch; strip-and-forwarded, never validated here."
                        ),
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                    "transition_evidence": {
                        "type": "object",
                        "description": "Evidence for gated transitions; required fields vary by target status.",
                    },
                    "pr_id": {
                        "type": "integer",
                        "description": "GitHub PR number (shortcut for merged-main, same as transition_evidence.pr_id).",
                    },
                    "merged_at": {
                        "type": "string",
                        "description": "PR merged_at timestamp (shortcut for merged-main).",
                    },
                },
                "required": ["record_id", "target_status", "provider", "governance_hash"],
            },
        ),
        Tool(
            name="append_worklog",
            description="Appends a worklog entry to a checked-out task. Issue and feature worklogs are governed by a separate tool and are rejected here.",
            inputSchema={
                "type": "object",
                "properties": {
                    "record_id": {
                        "type": "string",
                        "description": "The task record ID to log against.",
                    },
                    "description": {
                        "type": "string",
                        "description": "Worklog text. Use [START], [INFO], [SUCCESS], [ERROR], [END] tags.",
                    },
                    "provider": {
                        "type": "string",
                        "description": "Provider appending the worklog (must match checkout owner).",
                    },
                    "sci": {
                        "type": "string",
                        "description": (
                            "Session Claim ID issued by coordination agent.claim (ENC-ISS-441). "
                            "Required by the backend for agent sessions claimed after the SCI "
                            "enforcement epoch; strip-and-forwarded, never validated here."
                        ),
                    },
                    "governance_hash": {
                        "type": "string",
                        "description": "Current governance hash for write authorization.",
                    },
                },
                "required": ["record_id", "description", "provider", "governance_hash"],
            },
        ),
        Tool(
            name="validate_commit_complete",
            description=(
                "Validate a commit-complete-id (CCI-xxx) token issued by the checkout service. "
                "Returns validity + associated task_id. "
                "Used by GitHub Actions pr-commit-gate to verify PRs contain a valid CCI."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "cci_id": {
                        "type": "string",
                        "description": "The commit-complete-id token to validate (format: CCI-{32hex}).",
                    },
                },
                "required": ["cci_id"],
            },
        ),
    ]
    return tools


# -------------------------------------------------------------------
# TOOL HANDLERS
# -------------------------------------------------------------------


@app.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    args = arguments or {}
    started = time.perf_counter()
    try:
        if INTERFACE_MODE == INTERFACE_MODE_CODE and name not in _CODE_MODE_TOOL_SET:
            result = _error_result(
                f"Tool '{name}' is not exposed in code mode. Use one of: {', '.join(CODE_MODE_TOOL_NAMES)}"
            ).content
            _audit_tool_invocation(
                name,
                args,
                "error",
                latency_ms=int((time.perf_counter() - started) * 1000),
                error_code="tool_not_exposed",
            )
            return result
        handler = _TOOL_HANDLERS.get(name)
        if handler is None:
            result = _error_result(f"Unknown tool: {name}").content
            _audit_tool_invocation(
                name,
                args,
                "error",
                latency_ms=int((time.perf_counter() - started) * 1000),
                error_code="unknown_tool",
            )
            return result
        if name in WRITE_AUDIT_TOOLS:  # ENC-TSK-S26-0A (execute steps are audited in _invoke_raw_tool)
            result = await _run_handler_with_write_audit(
                name, args, step_index=_EXECUTE_STEP_INDEX.get(), handler_lookup=lambda: handler,
            )
        else:
            result = await handler(args)
        status = _tool_result_status(result)
        _audit_tool_invocation(
            name,
            args,
            status,
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code="" if status == "success" else _tool_error_code(result),
        )
        return result
    except Exception as exc:
        logger.exception("tool call failed: %s", name)
        _audit_tool_invocation(
            name,
            args,
            "error",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code="tool_exception",
        )
        return _error_result(f"Tool '{name}' failed: {exc}").content


# --- Projects ---


async def _projects_list(args: dict) -> list[TextContent]:
    query_params: Dict[str, Any] = {}
    status = args.get("status")
    active = args.get("active")
    if status:
        query_params["status"] = status
    elif active:
        query_params["active"] = "true"
    resp = _projects_api_request("GET", query=query_params or None)
    return _result_text(resp)


async def _projects_get(args: dict) -> list[TextContent]:
    name = args["project_name"]
    resp = _projects_api_request("GET", f"/{name}")
    return _result_text(resp)


async def _projects_prefix_map(args: dict) -> list[TextContent]:
    """ENC-TSK-P74 / FR-B4-2: read-only prefix -> project_id map.

    Reuses the existing _get_prefix_map() resolver (ENC-TSK-O47) verbatim —
    no additional table scan. Cacheable, no record bodies: the response is
    just the prefix->project_id mapping plus provenance/generation metadata.
    """
    prefix_map = _get_prefix_map()
    return _result_text({
        "prefixes": dict(prefix_map),
        "source": "project_service.prefix union alias_prefixes",
        "generated_at": _now_z(),
    })


# --- Tracker ---


def _compute_completeness_score(item_data: Dict[str, Any]) -> Dict[str, Any]:
    """Compute ontology completeness score (0-100) for a tracker record.

    Returns dict with score, max_points, earned_points, and missing_fields.
    Scoring criteria per record type based on ENC-FTR-011 product ontology.
    """
    record_type = item_data.get("record_type", "")
    earned = 0
    total = 0
    missing: List[str] = []

    # Common fields (all types): title, description, priority, category, intent
    common_checks = [
        ("title", 10),
        ("description", 5),
        ("priority", 5),
        ("category", 10),
        ("intent", 5),
    ]
    for field_name, points in common_checks:
        total += points
        val = item_data.get(field_name)
        if val and str(val).strip():
            earned += points
        else:
            missing.append(field_name)

    if record_type == "feature":
        # Governed: user_story (15), acceptance_criteria (15), evidence_validated (15)
        # Optional: owners (5), success_metrics (5), parent (5)
        feature_checks = [
            ("user_story", 15, True),
            ("acceptance_criteria", 15, True),
            ("owners", 5, False),
            ("success_metrics", 5, False),
            ("parent", 5, False),
        ]
        for field_name, points, governed in feature_checks:
            total += points
            val = item_data.get(field_name)
            has_val = bool(val and (isinstance(val, list) and len(val) > 0 or isinstance(val, str) and val.strip()))
            if has_val:
                earned += points
            elif governed:
                missing.append(f"{field_name} (governed)")
            else:
                missing.append(field_name)
        # Evidence validation score (governed, 15 points)
        total += 15
        ac_list = item_data.get("acceptance_criteria", [])
        if ac_list:
            validated_count = 0
            for ac in ac_list:
                if isinstance(ac, dict) and ac.get("evidence_acceptance", False):
                    validated_count += 1
            if validated_count == len(ac_list):
                earned += 15
            elif validated_count > 0:
                earned += round(15 * validated_count / len(ac_list))
                missing.append(f"evidence_validated ({validated_count}/{len(ac_list)} criteria)")
            else:
                missing.append("evidence_validated (0 criteria accepted — use tracker_set_acceptance_evidence)")
        else:
            missing.append("evidence_validated (no acceptance_criteria)")

    elif record_type == "task":
        # Governed: acceptance_criteria (15), active_agent_session fields (5 for presence)
        # Optional: assigned_to (5), parent (10), checklist (5)
        task_checks = [
            ("acceptance_criteria", 15, True),
            ("assigned_to", 5, False),
            ("parent", 10, False),
            ("checklist", 5, False),
        ]
        for field_name, points, governed in task_checks:
            total += points
            val = item_data.get(field_name)
            has_val = bool(val and (isinstance(val, list) and len(val) > 0 or isinstance(val, str) and val.strip()))
            if has_val:
                earned += points
            elif governed:
                missing.append(f"{field_name} (governed)")
            else:
                missing.append(field_name)

    elif record_type == "issue":
        # Governed: evidence (25)
        # Optional: severity (5), hypothesis (10), technical_notes (5)
        issue_checks = [
            ("evidence", 25, True),
            ("severity", 5, False),
            ("hypothesis", 10, False),
            ("technical_notes", 5, False),
        ]
        for field_name, points, governed in issue_checks:
            total += points
            val = item_data.get(field_name)
            has_val = bool(val and (isinstance(val, list) and len(val) > 0 or isinstance(val, str) and val.strip()))
            if has_val:
                earned += points
            elif governed:
                missing.append(f"{field_name} (governed)")
            else:
                missing.append(field_name)

    score = round((earned / total) * 100) if total > 0 else 0
    return {
        "completeness_score": score,
        "earned_points": earned,
        "max_points": total,
        "missing_fields": missing,
    }


async def _tracker_get(args: dict) -> list[TextContent]:
    record_id = args["record_id"]
    include_history = args.get("include_history", False)
    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})
    resp = _tracker_api_request("GET", f"/{project_id}/{record_type}/{rid}")
    if resp.get("error"):
        return _result_text(resp)
    record = _unwrap_tracker_envelope(resp, record_type)
    # Add completeness score (ENC-FTR-013 ontology)
    record["ontology"] = _compute_completeness_score(record)
    # Summary mode: strip verbose fields unless include_history=true. sync_version stays:
    # it is the per-record write counter escalation.request takes as expected_version and the
    # escalation decide gate compares; hiding it left agents only version_seq (ENC-TSK-R50 AC8).
    if not include_history:
        for key in ("history", "write_source", "last_updated_by",
                     "ttl", "gsi1pk", "gsi1sk", "gsi2pk", "gsi2sk"):
            record.pop(key, None)
    return _result_text(record)


# --- ENC-FTR-097 / ENC-TSK-G27: Manifest Primitive v1 read actions ---------
# Pure projection helpers live in ``manifest_projection``. Handlers are thin
# wrappers that fetch a record (or set of records) via the existing tracker
# API GET path and emit a manifest, AC body, or worklog projection.

from manifest_projection import (  # noqa: E402  (lazy import keeps cold-start lean)
    BULK_LIMIT_ERROR_CODE as _MANIFEST_BULK_LIMIT_CODE,
    INDEX_OUT_OF_RANGE_ERROR_CODE as _MANIFEST_AC_OOR_CODE,
    coerce_indices as _manifest_coerce_indices,
    compute_content_hash as _manifest_content_hash,
    filter_worklogs as _manifest_filter_worklogs,
    project_ac_body as _manifest_project_ac_body,
    project_record_manifest as _manifest_project_record,
    project_worklog_body as _manifest_project_worklog_body,
    project_worklog_metadata as _manifest_project_worklog_metadata,
    staleness_envelope as _manifest_staleness_envelope,
)

_MANIFEST_BULK_CAP = 50


def _manifest_fetch_record(record_id: str) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Fetch one record via the tracker API GET path.

    Returns ``(record, None)`` on success or ``(None, error_payload)`` on
    failure. The record dict is the same shape that ``_tracker_get`` consumes
    — the worklog history is preserved (this read path explicitly needs it).
    """
    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return None, {"error": str(exc), "record_id": record_id}
    resp = _tracker_api_request("GET", f"/{project_id}/{record_type}/{rid}")
    if resp.get("error"):
        return None, {"error_payload": resp, "record_id": record_id}
    record = _unwrap_tracker_envelope(resp, record_type)
    return record, None


async def _tracker_manifest(args: dict) -> list[TextContent]:
    """Per-AC manifest + record-level addendum for a single record."""
    record_id = args.get("record_id")
    if not record_id:
        return _result_text({"error": "record_id is required"})
    fields = args.get("fields")
    record, err = _manifest_fetch_record(str(record_id))
    if err is not None:
        return _result_text(err.get("error_payload") or err)
    return _result_text(_manifest_project_record(record, fields=fields))


async def _tracker_get_acs(args: dict) -> list[TextContent]:
    """Subset AC body fetch with bounds + freshness validation."""
    record_id = args.get("record_id")
    if not record_id:
        return _result_text({"error": "record_id is required"})
    raw_indices = args.get("indices")
    if raw_indices is None:
        return _result_text({"error": "indices is required"})
    try:
        indices = _manifest_coerce_indices(raw_indices)
    except ValueError as exc:
        return _result_text({"error": str(exc)})
    if not indices:
        return _result_text({"error": "indices must be non-empty"})
    supplied_hash = args.get("content_hash")
    record, err = _manifest_fetch_record(str(record_id))
    if err is not None:
        return _result_text(err.get("error_payload") or err)
    current_hash = _manifest_content_hash(record)
    if supplied_hash and str(supplied_hash) != current_hash:
        return _result_text(
            _manifest_staleness_envelope(str(record_id), current_hash, str(supplied_hash))
        )
    ac_list = record.get("acceptance_criteria") or []
    out: List[Dict[str, Any]] = []
    for idx in indices:
        if idx >= len(ac_list):
            return _result_text({
                "error": True,
                "error_code": _MANIFEST_AC_OOR_CODE,
                "record_id": record_id,
                "index": idx,
                "ac_count": len(ac_list),
            })
        out.append(_manifest_project_ac_body(ac_list[idx], idx))
    return _result_text({
        "record_id": str(record_id),
        "acs": out,
        "content_hash": current_hash,
    })


async def _tracker_worklog_timeline(args: dict) -> list[TextContent]:
    """Metadata-only worklog projection ordered by timestamp ascending."""
    record_id = args.get("record_id")
    if not record_id:
        return _result_text({"error": "record_id is required"})
    record, err = _manifest_fetch_record(str(record_id))
    if err is not None:
        return _result_text(err.get("error_payload") or err)
    history = record.get("history") if isinstance(record.get("history"), list) else []
    indexed = list(enumerate(history))
    indexed.sort(key=lambda pair: str(pair[1].get("timestamp") or ""))
    timeline = [_manifest_project_worklog_metadata(entry, idx) for idx, entry in indexed]
    return _result_text({
        "record_id": str(record_id),
        "timeline": timeline,
        "count": len(timeline),
        "content_hash": _manifest_content_hash(record),
    })


async def _tracker_worklogs(args: dict) -> list[TextContent]:
    """Bounded worklog body fetch (time window or explicit ID set)."""
    record_id = args.get("record_id")
    if not record_id:
        return _result_text({"error": "record_id is required"})
    since = args.get("since")
    until = args.get("until")
    ids = args.get("ids")
    supplied_hash = args.get("content_hash")
    record, err = _manifest_fetch_record(str(record_id))
    if err is not None:
        return _result_text(err.get("error_payload") or err)
    current_hash = _manifest_content_hash(record)
    if supplied_hash and str(supplied_hash) != current_hash:
        return _result_text(
            _manifest_staleness_envelope(str(record_id), current_hash, str(supplied_hash))
        )
    history = record.get("history") if isinstance(record.get("history"), list) else []
    matched = _manifest_filter_worklogs(history, since=since, until=until, ids=ids)
    out = [_manifest_project_worklog_body(entry, idx) for idx, entry in matched]
    return _result_text({
        "record_id": str(record_id),
        "worklogs": out,
        "count": len(out),
        "content_hash": current_hash,
    })


async def _tracker_manifest_bulk(args: dict) -> list[TextContent]:
    """Parallel batch manifest fetch (cap ``_MANIFEST_BULK_CAP``)."""
    record_ids = args.get("record_ids")
    if not isinstance(record_ids, list) or not record_ids:
        return _result_text({"error": "record_ids must be a non-empty list"})
    if len(record_ids) > _MANIFEST_BULK_CAP:
        return _result_text({
            "error": True,
            "error_code": _MANIFEST_BULK_LIMIT_CODE,
            "limit": _MANIFEST_BULK_CAP,
            "supplied": len(record_ids),
            "retry_guidance": (
                f"tracker.manifest_bulk caps at {_MANIFEST_BULK_CAP} record_ids "
                "per call. Split the request into batches and call again."
            ),
        })
    fields = args.get("fields")

    def _one(rid: str) -> Dict[str, Any]:
        record, err = _manifest_fetch_record(rid)
        if err is not None:
            envelope = {"record_id": rid}
            envelope.update(err)
            return envelope
        manifest = _manifest_project_record(record, fields=fields)
        return {
            "record_id": rid,
            "manifest": manifest,
            "content_hash": manifest.get("content_hash") or _manifest_content_hash(record),
        }

    loop = asyncio.get_running_loop()
    results = await asyncio.gather(
        *(loop.run_in_executor(None, _one, str(rid)) for rid in record_ids)
    )
    manifests: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    for entry in results:
        if "manifest" in entry:
            manifests.append(entry)
        else:
            errors.append(entry)
    return _result_text({
        "manifests": manifests,
        "errors": errors,
        "manifest_count": len(manifests),
        "error_count": len(errors),
    })


def _normalized_status(value: Any) -> str:
    return str(value or "").strip().lower()


def _build_forward_path(record_type: str, current_status: str, terminal_status: str, arc: Optional[str] = None) -> List[str]:
    return _lifecycle_table.path_to_terminal(record_type, current_status, terminal_status, arc)


async def _tracker_validation_rules(args: dict) -> list[TextContent]:
    record_id = args["record_id"]
    target_status = _normalized_status(args.get("target_status"))
    provider = str(args.get("provider") or "").strip()
    include_dictionary = args.get("include_dictionary", True)

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    resp = _tracker_api_request("GET", f"/{project_id}/{record_type}/{rid}")
    if resp.get("error"):
        return _result_text(resp)
    record = _unwrap_tracker_envelope(resp, record_type)

    current_status = _normalized_status(record.get("status"))
    # ENC-TSK-T66-0X: answered from the table the live path enforces (mcp_server/lifecycle_table.py), for the task's own arc.
    arc = _lifecycle_table.arc_of(record) if record_type == "task" else None
    valid_forward = sorted(
        t for t in _lifecycle_table.forward_targets(record_type, current_status, arc)
        if _lifecycle_table.judge(record_type, current_status, t, arc)["allowed"]
    )
    valid_revert = sorted(
        t for t in _lifecycle_table.revert_targets(record_type, current_status)
        if _lifecycle_table.judge(record_type, current_status, t, arc)["allowed"]
    )
    terminal_status = {"feature": "completed", "lesson": "archived", "plan": "complete"}.get(record_type, "closed")
    close_path = _build_forward_path(record_type, current_status, terminal_status, arc)

    checkout_state = {
        "active_agent_session": bool(record.get("active_agent_session")),
        "active_agent_session_id": str(record.get("active_agent_session_id") or "").strip(),
        "checkout_state": str(record.get("checkout_state") or "").strip(),
        "checked_out_by": str(record.get("checked_out_by") or "").strip(),
    }

    status_requirements = {
        "provider_required_for_task_status_change": (record_type == "task"),
        "active_checkout_required_for_task_status_change": (record_type == "task"),
        "owner_match_required_for_task_status_change": (record_type == "task"),
        "transition_evidence_requirements": (
            _lifecycle_table.evidence_requirements(arc) if record_type == "task" else {}
        ),
    }
    if record_type == "task":
        status_requirements["transition_type"] = arc
        status_requirements["statuses_of_this_arc"] = list(_lifecycle_table.ARC_STATUSES[arc])

    preflight: Dict[str, Any] = {
        "target_status": target_status or None,
        "allowed": None,
        "reasons": [],
    }
    if target_status:
        verdict = _lifecycle_table.judge(record_type, current_status, target_status, arc)
        preflight["allowed"] = verdict["allowed"]
        preflight["reasons"].extend(verdict["reasons"])
        if verdict["allowed"] and verdict["kind"] == "forward" and record_type == "task":
            req = _lifecycle_table.evidence_requirements(arc).get(target_status)
            if req:
                preflight["reasons"].append(f"Transition requires evidence fields: {', '.join(req['required'])}.")

        if record_type == "task" and target_status != current_status:
            if not provider:
                preflight["allowed"] = False
                preflight["reasons"].append(
                    "Task status transitions require provider identity."
                )
            owner = checkout_state["active_agent_session_id"]
            if not checkout_state["active_agent_session"] or not owner:
                preflight["allowed"] = False
                preflight["reasons"].append(
                    "Task status transitions require an active checkout."
                )
            elif provider and provider != owner:
                preflight["allowed"] = False
                preflight["reasons"].append(
                    f"Task is checked out by '{owner}', not '{provider}'."
                )

    result: Dict[str, Any] = {
        "record_id": record_id,
        "record_type": record_type,
        "current_status": current_status,
        "allowed_categories": sorted(TRACKER_VALID_CATEGORIES.get(record_type, set())),
        "allowed_priorities": list(TRACKER_PRIORITY_ENUM),
        "status_rules": {
            "valid_forward": valid_forward,
            "valid_revert": valid_revert,
            "terminal_status": terminal_status,
            "path_to_terminal": close_path,
            "requirements": status_requirements,
        },
        "checkout_state": checkout_state,
        "preflight": preflight,
        "tips": [
            "Call this tool before tracker_set status updates to avoid avoidable 400/409 rejections.",
            "For task status changes, include provider and satisfy checkout ownership first.",
        ],
    }

    if include_dictionary:
        dict_query = f"/dictionary?entity={urllib.parse.quote(f'tracker.{record_type}', safe='')}"
        dict_resp = _governance_api_request("GET", dict_query)
        if dict_resp.get("error"):
            result["dictionary_lookup_error"] = dict_resp["error"]
        else:
            result["dictionary"] = dict_resp

    return _result_text(result)


async def _tracker_creation_rules(args: dict) -> list[TextContent]:
    """ENC-TSK-M66: type-keyed pre-creation contract surface. No record_id —
    thin passthrough to coordination_api's dictionary-derived
    GET /api/v1/tracker/creation_rules (all derivation logic lives there so
    the PR-deployed Lambda path, not this out-of-band server, owns the
    contract facts)."""
    record_type = args["record_type"]
    parent_type = args.get("parent_type")

    query: Dict[str, Any] = {"record_type": record_type}
    if parent_type:
        query["parent_type"] = parent_type

    resp = _coordination_api_request("GET", "/tracker/creation_rules", query=query)
    return _result_text(resp)


def _summarize_tracker_records(items: list) -> tuple:
    """Build the compact summary shape plus an orphan count for a list of raw records."""
    orphan_count = 0
    summary = []
    for r in items:
        entry: Dict[str, Any] = {
            "id": r.get("id") or r.get("item_id", ""),
            "type": r.get("record_type"),
            "status": r.get("status"),
            "priority": r.get("priority"),
            "title": (r.get("title", "")[:80]),
        }
        if r.get("record_type") == "task":
            has_parent = bool(r.get("parent"))
            has_feature_link = bool(r.get("related_feature_ids"))
            if not has_parent and not has_feature_link:
                entry["orphan"] = True
                orphan_count += 1
        summary.append(entry)
    return summary, orphan_count


async def _tracker_list(args: dict) -> list[TextContent]:
    project_id = args["project_id"]
    record_type = args.get("record_type")
    status_filter = args.get("status")
    page_size = max(1, min(int(args.get("page_size", 25)), 100))
    cursor = args.get("cursor")
    exhaust = bool(args.get("exhaust", False))
    mode = args.get("mode")

    def _fetch_page(page_cursor: Optional[str]) -> Dict[str, Any]:
        params: Dict[str, Any] = {"page_size": page_size}
        if status_filter:
            params["status"] = status_filter
        if page_cursor:
            params["next_cursor"] = page_cursor
        if record_type == "escalation":
            # ENC-ISS-699: escalations are deliberately NOT a member of the
            # backend's _RECORD_TYPES (generic CRUD surface never touches
            # them, see backend/lambda/tracker_mutation/lambda_function.py),
            # so the generic GET /{project}?type=escalation path can't see
            # them at all. Route to the dedicated, now-paginated escalation
            # list endpoint instead and normalize its `escalations` key to
            # `records` so the rest of this function (summary, cursoring,
            # total accounting) is unchanged for every record type.
            resp = _tracker_api_request(
                "GET", f"/{project_id}/escalation/list", query=params)
            if isinstance(resp, dict) and not resp.get("error") and "escalations" in resp:
                resp = dict(resp)
                resp["records"] = resp.pop("escalations")
            return resp
        if record_type:
            params["type"] = record_type
        return _tracker_api_request("GET", f"/{project_id}", query=params)

    def _fetch_census(page_cursor: Optional[str] = None) -> Dict[str, Any]:
        # ENC-TSK-Q15 (O3.1): mode=census is forwarded to the raw route
        # unchanged, with the same clamped page_size so the returned page
        # anchors line up with this caller's paging. The escalation reroute
        # above is deliberately NOT applied here -- the backend census walk
        # covers escalations itself (O2.3) via its own second bounded walk,
        # so a census request must always hit the base project route.
        params: Dict[str, Any] = {"page_size": page_size, "mode": "census"}
        if status_filter:
            params["status"] = status_filter
        if record_type:
            params["type"] = record_type
        if page_cursor:
            params["next_cursor"] = page_cursor
        return _tracker_api_request("GET", f"/{project_id}", query=params)

    if mode == "census":
        # Pass-through: the raw route owns the whole census payload shape
        # (count/pages/as_of/by_type/...). Return it verbatim -- never
        # reshape it into the records/count/total list contract below.
        return _result_text(_fetch_census(cursor))

    # ENC-TSK-Q15 (O3.3): exhaust=true is re-implemented over the census
    # count instead of a bounded raw-page walk. Call the census first (same
    # filters + page_size) for the exact/truncated total, then fetch page 1
    # of rows as today -- the 50-raw-page walk and its guard are gone.
    census_resp = None
    if exhaust:
        census_resp = _fetch_census()
        if census_resp.get("error"):
            return _result_text(census_resp)

    # ENC-ISS-558: the raw tracker API has no page-independent 'total' field --
    # only 'count' (this page) and 'next_cursor' (more data outstanding or not).
    # Forward the caller's page_size/cursor to the RAW request (previously this
    # was never done -- every call re-fetched the raw API's own default single
    # page and re-sliced it locally, so a caller's cursor never actually moved
    # the underlying query and 'total' was really just that one default page's
    # size, mislabeled as a full-project total).
    resp = _fetch_page(cursor)
    if resp.get("error"):
        return _result_text(resp)
    first_page_items = resp.get("records", [])
    next_cursor = resp.get("next_cursor")

    page_summary, orphan_count = _summarize_tracker_records(first_page_items)

    if exhaust:
        total = census_resp.get("count", len(first_page_items))
        exhaustion_truncated = bool(census_resp.get("count_truncated"))
        total_is_lower_bound = exhaustion_truncated
    else:
        total = len(first_page_items)
        exhaustion_truncated = False
        # Honest floor, never a silently-wrong measurement: 'total' (and
        # 'orphan_tasks') only claim exactness when no next_cursor remains
        # outstanding after whatever fetching this call actually did.
        total_is_lower_bound = bool(next_cursor)

    # orphan_tasks/orphan_count are ALWAYS computed from only first_page_items
    # -- even under exhaust=true, which (ENC-TSK-Q15 O3.3) no longer walks
    # every page and instead gets 'total' from the server-side census. A
    # census can be exact (count_truncated=False) while the project still has
    # more rows than a single page, in which case next_cursor is non-empty
    # here even though total_is_lower_bound (driven solely by the census) is
    # False. orphan_tasks must key off whether THIS page fetch actually saw
    # every row, never solely off the census-derived total_is_lower_bound,
    # or it silently under-reports as if exact. See surrounding comment:
    # honest floor, never a silently-wrong measurement.
    orphan_tasks_is_lower_bound = total_is_lower_bound or bool(next_cursor)

    result: Dict[str, Any] = {"records": page_summary, "count": len(page_summary), "total": total}
    if total_is_lower_bound:
        result["total_is_lower_bound"] = True
    if next_cursor:
        result["next_cursor"] = next_cursor
    if exhaust and exhaustion_truncated:
        result["exhaustion_truncated"] = True
    if orphan_count > 0:
        result["orphan_tasks"] = orphan_count
        result["orphan_warning"] = (
            f"{orphan_count} task(s) have no parent or feature lineage. "
            "Consider linking them to a feature for traceability."
        )
        if orphan_tasks_is_lower_bound:
            result["orphan_tasks_is_lower_bound"] = True
    return _result_text(result)


async def _tracker_pending_updates(args: dict) -> list[TextContent]:
    """List tracker records with non-empty pending update notes."""
    project_id = args.get("project_id")
    scan_all = args.get("all", False)

    if not project_id and not scan_all:
        return _result_text({"error": "Provide project_id or all=true"})

    query_params: Dict[str, Any] = {}
    if project_id:
        query_params["project"] = project_id
    if scan_all:
        query_params["all"] = "true"
    resp = _tracker_api_request("GET", "/pending-updates", query=query_params)
    return _result_text(resp)


async def _tracker_set(args: dict) -> list[TextContent]:
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = args["record_id"]
    field = args["field"]
    value = args["value"]

    # ENC-FTR-037: Task status transitions must go through checkout service.
    try:
        _, record_type, _ = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type == "task" and str(field).lower() == "status":
        return _result_text({
            "error": (
                "Task status must be changed via advance_task_status (checkout service). "
                "Use the advance_task_status tool with target_status and your provider identity. "
                "This ensures the checkout gate, token issuance, and GitHub API validation are enforced."
            )
        })

    # --- Phase 2d: HTTP API migration ---
    # All business logic (field validation, session ownership,
    # write source tracking, history append) is handled by the tracker Lambda.
    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    payload: Dict[str, Any] = {
        "field": field,
        "value": value,
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("coordination_request_id"):
        payload["coordination_request_id"] = args["coordination_request_id"]
    if args.get("dispatch_id"):
        payload["dispatch_id"] = args["dispatch_id"]
    if args.get("provider"):
        payload["provider"] = args["provider"]
    if args.get("coordination") is not None:
        payload["coordination"] = args["coordination"]
    if args.get("transition_evidence"):
        payload["transition_evidence"] = args["transition_evidence"]
    # ENC-ISS-441: strip-and-forward the Session Claim ID; never validated here.
    # Only set when non-empty (grandfathered sessions omit it).
    sci = (args.get("sci") or "").strip()
    if sci:
        payload["sci"] = sci

    resp = _tracker_api_request("PATCH", f"/{project_id}/{record_type}/{rid}", payload=payload)
    return _result_text(resp)


async def _tracker_relate(args: dict) -> list[TextContent]:
    """ENC-TSK-L07 (B63 AC-7 / B65 AC-5/AC-7): convenience action that adds
    target_id to source_id's related_<target_type>_ids under a single
    governance-hash-gated PATCH. The reverse pointer (source_id onto
    target_id's related_<source_type>_ids) is written atomically, server-side,
    by tracker_mutation's reverse-edge propagation within that same request —
    so both sides land under the one governance hash check this action performs."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    source_id = str(args.get("source_id", "")).strip()
    target_id = str(args.get("target_id", "")).strip()
    if not source_id or not target_id:
        return _result_text({"error": "source_id and target_id are required."})
    if source_id.upper() == target_id.upper():
        return _result_text({"error": "source_id and target_id must not be the same record."})

    try:
        project_id, source_type, source_rid = _parse_record_id(source_id)
        _, target_type, _ = _parse_record_id(target_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    field = f"related_{target_type}_ids"
    if field not in ("related_task_ids", "related_issue_ids", "related_feature_ids"):
        return _result_text({
            "error": (
                f"tracker.relate does not support target_id type '{target_type}'. "
                "Supported target record types: task, issue, feature."
            )
        })

    # Read-modify-write: tracker_set PATCH replaces the field's value outright, so
    # fetch the source's current list first and append rather than clobber it.
    get_resp = _tracker_api_request("GET", f"/{project_id}/{source_type}/{source_rid}")
    if get_resp.get("error"):
        return _result_text(get_resp)
    record = _unwrap_tracker_envelope(get_resp, source_type)
    current_ids = [str(x).strip().upper() for x in (record.get(field) or [])]
    if target_id.upper() in current_ids:
        return _result_text({
            "success": True, "already_related": True,
            "source_id": source_id, "target_id": target_id, "field": field,
        })
    new_ids = current_ids + [target_id.upper()]

    payload: Dict[str, Any] = {
        "field": field,
        "value": new_ids,
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("provider"):
        payload["provider"] = args["provider"]
    if args.get("coordination_request_id"):
        payload["coordination_request_id"] = args["coordination_request_id"]
    sci = (args.get("sci") or "").strip()
    if sci:
        payload["sci"] = sci

    resp = _tracker_api_request("PATCH", f"/{project_id}/{source_type}/{source_rid}", payload=payload)
    if resp.get("error"):
        return _result_text(resp)
    return _result_text({
        "success": True, "source_id": source_id, "target_id": target_id,
        "field": field, "value": new_ids,
        "note": "Reverse edge mirrored onto target's related_" + source_type + "_ids server-side.",
    })


async def _tracker_log(args: dict) -> list[TextContent]:
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = args["record_id"]
    description = args["description"]

    # ENC-FTR-037: Task worklogs must go through checkout service.
    try:
        _, record_type, _ = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type == "task":
        return _result_text({
            "error": (
                "Task worklogs must be appended via append_worklog (checkout service). "
                "Use the append_worklog tool. The task must be checked out first via checkout_task."
            )
        })

    # --- Phase 2d: HTTP API migration ---
    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    payload: Dict[str, Any] = {
        "description": description,
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("coordination_request_id"):
        payload["coordination_request_id"] = args["coordination_request_id"]
    if args.get("dispatch_id"):
        payload["dispatch_id"] = args["dispatch_id"]
    if args.get("provider"):
        payload["provider"] = args["provider"]
    # ENC-ISS-441: strip-and-forward the Session Claim ID; never validated here.
    # Only set when non-empty (grandfathered sessions omit it).
    sci = (args.get("sci") or "").strip()
    if sci:
        payload["sci"] = sci

    resp = _tracker_api_request("POST", f"/{project_id}/{record_type}/{rid}/log", payload=payload)
    return _result_text(resp)


# ENC-TSK-F76 / ENC-ISS-289: tracker.create forwards every body field through
# to tracker_mutation via a denylist-driven loop, mirroring the documents_passthrough
# pattern introduced by ENC-TSK-C71 / ENC-ISS-158. The previous explicit whitelist
# silently dropped any tracker field not enumerated here — most recently `components`,
# which forced a redundant post-checkout tracker.set before the first advance could
# satisfy ENC-FTR-041. The denylist excludes MCP-plumbing keys so they don't bleed
# into the downstream POST body; every other field declared in tracker_mutation's
# governance schema forwards automatically, and tracker_mutation remains the single
# source of truth for which fields are valid per record_type.
# ENC-ISS-441: the optional Session Claim ID ("sci") also rides this passthrough —
# it is forwarded verbatim when the caller supplies it and never validated here.
_TRACKER_CREATE_BODY_DENYLIST = frozenset({
    "project_id",
    "record_type",
})


async def _tracker_create(args: dict) -> list[TextContent]:
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    # ENC-ISS-855: the tracker API reads is_child + parent_task_id and ignored 'parent', so a
    # create "succeeded" while discarding the caller's parent. Reject it instead.
    if args.get("parent") not in (None, ""):
        message = (
            "'parent' is not accepted by tracker.create. For a hierarchical child task pass "
            "is_child=true + parent_task_id; for a flat parent link use tracker.set field=parent "
            "after create."
        )
        return _result_text(_error_payload(
            "invalid_argument",
            message,
            details={"problem": {
                "type": "urn:enceladus:problem:validation",
                "title": "Validation failed",
                "status": 422,
                "detail": message,
                "errors": [{"pointer": "/parent", "detail": message, "code": "not"}],
            }},
        ))

    project_id = args["project_id"]
    record_type = args["record_type"]

    payload: Dict[str, Any] = {
        "title": args["title"],
        "governance_hash": args.get("governance_hash", ""),
    }
    for key in args:
        if key in _TRACKER_CREATE_BODY_DENYLIST:
            continue
        if key in payload:
            continue
        if args.get(key) is None:
            continue
        payload[key] = args[key]

    resp = _tracker_api_request("POST", f"/{project_id}/{record_type}", payload=payload)
    return _result_text(resp)


# --- DVP-TSK-968 / DVP-FTR-106: recipe primitive (tracker.recipe) -----------------------
# Server mints REC ids; every mutating call takes dry_run. Publish/retire are io gates in the
# escalations hub (recipe.publish_request files the request; there is no approve action).


def _recipe_ids(args: dict, need_id: bool = True):
    import re as _re
    project_id = str(args.get("project_id") or "").strip()
    rec = str(args.get("recipe_id") or "").strip() if need_id else ""
    if not project_id:
        return None, None, "Field 'project_id' is required."
    if need_id and not rec:
        return None, None, "Field 'recipe_id' is required."
    if rec and not _re.fullmatch(r"[A-Za-z0-9_-]+", rec):
        return None, None, "Field 'recipe_id' is malformed."
    return project_id, rec, None


def _recipe_project_id(args: dict):
    project_id = str(args.get("project_id") or "").strip()
    return (project_id, None) if project_id else (None, "Field 'project_id' is required.")


def _recipe_run_ids(args: dict, need_run: bool = True):
    import re as _re
    project_id = str(args.get("project_id") or "").strip()
    run = str(args.get("run_id") or "").strip()
    if not project_id:
        return None, None, "Field 'project_id' is required."
    if need_run and not run:
        return None, None, "Field 'run_id' is required."
    if run and not _re.fullmatch(r"[A-Za-z0-9_-]+", run):
        return None, None, "Field 'run_id' is malformed."
    return project_id, run, None


async def _recipe_post(args: dict, tail: str, body: dict, ids: tuple, required: tuple = (), path: str = "recipe") -> list[TextContent]:
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})
    project_id, ident, problem = ids
    if problem:
        return _result_text({"error": problem})
    for name in required:
        if body.get(name) in (None, ""):
            return _result_text({"error": f"Field '{name}' is required."})
    payload: Dict[str, Any] = {"governance_hash": args.get("governance_hash", "")}
    for key, val in body.items():
        if val is not None:
            payload[key] = val
    if args.get("dry_run") is not None:
        payload["dry_run"] = bool(args.get("dry_run"))
    route = f"/{project_id}/{path}" + (f"/{ident}{tail}" if ident else "")
    return _result_text(_tracker_api_request("POST", route, payload=payload))


async def _recipe_create(args: dict) -> list[TextContent]:
    body = {"recipe_id": args.get("recipe_id"), "name": args.get("name"), "owner": args.get("owner"), "tags": args.get("tags"),
            "project_ids": args.get("project_ids"), "related_feature_ids": args.get("related_feature_ids"),
            "definition": args.get("definition"), "version": args.get("version")}
    return await _recipe_post(args, "", body, _recipe_ids(args, False), required=("name", "project_ids", "definition"))


async def _recipe_validate(args: dict) -> list[TextContent]:
    return await _recipe_post(args, "/validate", {"version": args.get("version")}, _recipe_ids(args), required=("version",))


async def _recipe_publish_request(args: dict) -> list[TextContent]:
    body = {"version": args.get("version"), "rationale": args.get("rationale"), "content_hash": args.get("content_hash")}
    return await _recipe_post(args, "/publish-request", body, _recipe_ids(args), required=("version", "rationale"))


async def _recipe_deprecate(args: dict) -> list[TextContent]:
    body = {"version": args.get("version"), "reason": args.get("reason"), "target": args.get("target"), "replaced_by": args.get("replaced_by")}
    return await _recipe_post(args, "/deprecate", body, _recipe_ids(args), required=("version", "reason"))


async def _recipe_get(args: dict) -> list[TextContent]:
    project_id, rec, problem = _recipe_ids(args)
    if problem:
        return _result_text({"error": problem})
    return _result_text(_tracker_api_request("GET", f"/{project_id}/recipe/{rec}", query={"version": args.get("version")}))


async def _recipe_list(args: dict) -> list[TextContent]:
    project_id, problem = _recipe_project_id(args)
    if problem:
        return _result_text({"error": problem})
    query = {"serves_project_id": args.get("serves_project_id"), "status": args.get("status"), "tag": args.get("tag"),
             "query": args.get("query"), "limit": args.get("limit")}
    return _result_text(_tracker_api_request("GET", f"/{project_id}/recipe/list", query=query))


# --- DVP-TSK-968 part B: recipe runs (tracker.recipe_run) --------------------------------
# The runner is server-side; these actions only start, read, resume and cancel. There is NO action
# that approves a gate: that is a Cognito human-admin decision in the escalations hub.

async def _recipe_run_start(args: dict) -> list[TextContent]:
    body = {"recipe_id": args.get("recipe_id"), "version": args.get("version"), "inputs": args.get("inputs"),
            "mode": args.get("mode"), "idempotency_key": args.get("idempotency_key"),
            "allow_deprecated": args.get("allow_deprecated"), "content_hash": args.get("content_hash")}
    # recipe_id is validated here; idempotency_key is enforced by the backend for every non-dry_run start
    ids = _recipe_ids(args)
    return await _recipe_post(args, "", dict(body), (ids[0], "", ids[2]), path="recipe-run")


async def _recipe_run_get(args: dict) -> list[TextContent]:
    project_id, run, problem = _recipe_run_ids(args)
    if problem:
        return _result_text({"error": problem})
    return _result_text(_tracker_api_request("GET", f"/{project_id}/recipe-run/{run}"))


async def _recipe_run_list(args: dict) -> list[TextContent]:
    project_id, problem = _recipe_project_id(args)
    if problem:
        return _result_text({"error": problem})
    query = {"recipe_id": args.get("recipe_id"), "status": args.get("status"), "limit": args.get("limit")}
    return _result_text(_tracker_api_request("GET", f"/{project_id}/recipe-run/list", query=query))


async def _recipe_run_resume(args: dict) -> list[TextContent]:
    body = {"resume_token": args.get("resume_token"), "inputs": args.get("inputs"),
            "accept_governance_drift": args.get("accept_governance_drift")}
    return await _recipe_post(args, "/resume", body, _recipe_run_ids(args), required=("resume_token",), path="recipe-run")


async def _recipe_run_cancel(args: dict) -> list[TextContent]:
    return await _recipe_post(args, "/cancel", {"reason": args.get("reason")}, _recipe_run_ids(args), path="recipe-run")


# --- ENC-FTR-121 / ENC-TSK-J68: Escalations request/read surface ------------
# escalation.request proposes a lifecycle-forbidden mutation for io approval.
# The backend validates the envelope via its mutation-handler registry and
# mints the ENC-ESC id server-side (ID Boundary Rule). approve/deny have NO
# MCP surface by design — they exist only behind the Cognito human path (§6).


async def _escalation_request(args: dict) -> list[TextContent]:
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    project_id = args["project_id"]
    payload: Dict[str, Any] = {
        "target_record_id": args.get("target_record_id", ""),
        "mutation_type": args.get("mutation_type", ""),
        "payload": args.get("payload"),
        "justification": args.get("justification", ""),
        "governance_hash": args.get("governance_hash", ""),
    }
    for optional_key in ("expected_version", "requested_by", "provider",
                         "coordination_request_id", "dispatch_id"):
        if args.get(optional_key) is not None:
            payload[optional_key] = args[optional_key]
    # ENC-TSK-967 phase 2b: gate-card / producer fields pass straight through.
    for gate_key in ("kind", "candidates", "proposedCalls", "source_principal", "source",
                     "subject", "title", "risk", "evidence"):
        if args.get(gate_key) is not None:
            payload[gate_key] = args[gate_key]

    resp = _tracker_api_request("POST", f"/{project_id}/escalation", payload=payload)
    return _result_text(resp)


async def _escalation_get(args: dict) -> list[TextContent]:
    project_id = args.get("project_id", "")
    escalation_id = str(args.get("escalation_id", "")).strip()
    if not escalation_id:
        return _result_text({"error": "Field 'escalation_id' is required."})
    if not project_id:
        return _result_text({"error": "Field 'project_id' is required."})
    resp = _tracker_api_request("GET", f"/{project_id}/escalation/{escalation_id}")
    return _result_text(resp)


async def _escalation_list(args: dict) -> list[TextContent]:
    project_id = args.get("project_id", "")
    if not project_id:
        return _result_text({"error": "Field 'project_id' is required."})
    query = {
        "status": args.get("status"),
        "target_record_id": args.get("target_record_id"),
        "session_id": args.get("session_id"),
        "page_size": args.get("page_size"),
        # ENC-TSK-967 phase 2b / ENC-ISS-773: additive filters, default shape unchanged.
        "kind": args.get("kind"),
        "state": args.get("state"),
        "all_projects": (None if args.get("all_projects") in (None, "")
                         else str(args["all_projects"]).lower()),
    }
    # ENC-TSK-J69: the "list" pseudo-id rides the API Gateway route
    # GET /{projectId}/{recordType}/{recordId} — the bare collection path has
    # no registered route on the explicit (gamma-style) route tables.
    resp = _tracker_api_request("GET", f"/{project_id}/escalation/list", query=query)
    return _result_text(resp)


async def _escalation_watch(args: dict) -> list[TextContent]:
    """ENC-TSK-J71 (Ph4): cursor-based escalation event polling.

    Streams §11.2 lifecycle events for every escalation the calling session
    originated and refreshes the session's last_activity_at heartbeat so a
    listening agent survives the idle sweep (§5.9). Pass the returned
    next_cursor back as `since`. Recommended cadence: 15-30s, exponential
    backoff after two idle hours (§5.8).
    """
    session_id = str(args.get("session_id") or "").strip()
    if not session_id:
        return _result_text({"error": "Field 'session_id' is required (ENC-SES-*)."})
    query = {
        "session_id": session_id,
        "since": args.get("since"),
        "project_id": args.get("project_id"),
    }
    # ENC-TSK-J89: path is RELATIVE to COORDINATION_API_BASE (which already ends
    # in /api/v1/coordination) — the absolute form double-prefixed and 404'd.
    resp = _coordination_api_request(
        "GET", "/escalations/watch", query=query)
    return _result_text(resp)


# --- Acceptance Criteria Evidence Handshake (§7.1.1) ---


async def _tracker_set_acceptance_evidence(args: dict) -> list[TextContent]:
    """Set evidence on a specific acceptance criterion of a feature record."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = args["record_id"]

    # --- Phase 2d: HTTP API migration ---
    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    payload: Dict[str, Any] = {
        "criterion_index": args["criterion_index"],
        "evidence": args["evidence"],
        "evidence_acceptance": args["evidence_acceptance"],
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("coordination_request_id"):
        payload["coordination_request_id"] = args["coordination_request_id"]
    if args.get("dispatch_id"):
        payload["dispatch_id"] = args["dispatch_id"]
    if args.get("provider"):
        payload["provider"] = args["provider"]

    resp = _tracker_api_request("POST", f"/{project_id}/{record_type}/{rid}/acceptance-evidence", payload=payload)
    return _result_text(resp)

# --- Documents ---


async def _documents_search(args: dict) -> list[TextContent]:
    query: Dict[str, Any] = {}
    if args.get("project_id"):
        query["project"] = args["project_id"]
    if args.get("keyword"):
        query["keyword"] = args["keyword"]
    if args.get("related"):
        query["related"] = args["related"]
    if args.get("title"):
        query["title"] = args["title"]
    # ENC-FTR-077 subtype filter + ENC-FTR-078 subtypepattern filter (AC-17).
    if args.get("document_subtype"):
        query["document_subtype"] = args["document_subtype"]
    if args.get("subtypepattern"):
        query["subtypepattern"] = args["subtypepattern"]

    resp = _document_api_request("GET", "/search", query=query or None)
    return _result_text(resp)


async def _documents_get(args: dict) -> list[TextContent]:
    doc_id = args["document_id"]
    include_content = args.get("include_content", True)
    query: Dict[str, Any] = {"include_content": "true" if include_content else "false"}
    # ENC-TSK-P73 / FR-B3-1..2: digest_only resolves to the same document_api
    # handler as documents.manifest (document.digest); at_version/at_event
    # are time-travel read passthrough for the ENC-TSK-P72 history surface.
    if args.get("digest_only") is not None:
        query["digest_only"] = "true" if args["digest_only"] else "false"
    for key in ("at_version", "at_event"):
        value = args.get(key)
        if value is not None:
            query[key] = value
    resp = _document_api_request("GET", f"/{urllib.parse.quote(str(doc_id), safe='')}", query=query)
    return _result_text(resp)


async def _documents_list(args: dict) -> list[TextContent]:
    project_id = args["project_id"]
    page_size = int(args.get("page_size", 25))
    cursor = args.get("cursor")
    query: Dict[str, Any] = {"project": project_id}
    # ENC-TSK-J46 / ENC-FTR-096 Ph2: thread through document_subtype /
    # handoff_status filters (the latter also covers the lesson-candidate
    # curation-state field) and the created_at sort used by candidate queues.
    for passthrough_key in ("document_subtype", "handoff_status", "maturity_state", "sort", "include_content", "content"):
        value = args.get(passthrough_key)
        if value is not None and value != "":
            query[passthrough_key] = value
    resp = _document_api_request("GET", query=query)
    if isinstance(resp, dict) and resp.get("error"):
        return _result_text(resp)
    # Response is typically {"documents": [...]} or a list
    docs = resp.get("documents", []) if isinstance(resp, dict) else resp if isinstance(resp, list) else []
    # Cursor pagination (ENC-TSK-820)
    page, next_cursor, total = _paginate(
        docs, page_size, cursor,
        key_fn=lambda d: d.get("document_id", d.get("id", "")),
    )
    result: Dict[str, Any] = {"documents": page, "count": len(page), "total": total}
    if next_cursor:
        result["next_cursor"] = next_cursor
    return _result_text(result)


def _enrich_document_compliance_response(result: dict) -> dict:
    """Inject YAML format guidance when compliance warnings contain pipe-table patterns.

    ENC-LSN-026: agents should use comment-free YAML code blocks for structured
    output instead of GFM pipe tables. When the compliance checker flags pipe-table
    issues, this guidance helps agents self-correct.
    """
    if not isinstance(result, dict):
        return result
    warnings = result.get("compliance_warnings")
    if not warnings or not isinstance(warnings, list):
        return result
    pipe_patterns = ("Possible table header", "missing valid divider row")
    has_pipe_warnings = any(
        any(p in w for p in pipe_patterns) for w in warnings if isinstance(w, str)
    )
    if has_pipe_warnings:
        result["format_guidance"] = {
            "reference": "ENC-LSN-026",
            "convention": "Use comment-free YAML code blocks (```yaml ... ```) for structured session output instead of GFM pipe tables.",
            "remediation": "Replace pipe-table formatted data with a fenced YAML block. Omit YAML hash-comments (# ...) inside the block to avoid compliance false positives.",
        }
    return result


# ENC-TSK-E63 / ENC-TSK-C71: open-passthrough body construction for the
# document_api bridge. Mirror _tracker_create's denylist-driven pattern so
# new subtype fields land in document_api automatically instead of silently
# dropping on an outdated whitelist (ENC-ISS-158).
_DOCUMENTS_PUT_BODY_DENYLIST = frozenset({"governance_hash"})
_DOCUMENTS_PATCH_BODY_DENYLIST = frozenset({"governance_hash", "document_id"})


async def _documents_put(args: dict) -> list[TextContent]:
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)
    policy_error = _enforce_document_storage_policy(
        operation="documents_put",
        storage_target="docstore_api",
        args=args,
    )
    if policy_error:
        return _result_text(policy_error)

    body: Dict[str, Any] = {
        "project_id": args["project_id"],
        "title": args["title"],
        "content": args["content"],
    }
    for key in args:
        if key in _DOCUMENTS_PUT_BODY_DENYLIST:
            continue
        if args.get(key) is None:
            continue
        body[key] = args[key]

    result = _document_api_request("PUT", payload=body)
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] documents_put: document API auth failed for project %s — "
            "check ENCELADUS_DOCUMENT_API_INTERNAL_API_KEY config. "
            "Direct datastore fallback is disabled (agent IAM denies all DynamoDB/S3 writes).",
            body.get("project_id"),
        )
    result = _enrich_document_compliance_response(result)
    return _result_text(result)


async def _documents_patch(args: dict) -> list[TextContent]:
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)
    policy_error = _enforce_document_storage_policy(
        operation="documents_patch",
        storage_target="docstore_api",
        args=args,
    )
    if policy_error:
        return _result_text(policy_error)

    document_id = str(args["document_id"]).strip()
    if not document_id:
        return _result_text(
            _error_payload("INVALID_INPUT", "document_id is required")
        )

    body: Dict[str, Any] = {}
    for key in args:
        if key in _DOCUMENTS_PATCH_BODY_DENYLIST:
            continue
        if args.get(key) is None:
            continue
        body[key] = args[key]
    if not body:
        return _result_text(
            _error_payload(
                "INVALID_INPUT",
                "At least one updatable field is required for documents_patch",
            )
        )

    encoded_id = urllib.parse.quote(document_id, safe="")
    result = _document_api_request("PATCH", path=f"/{encoded_id}", payload=body)
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] documents_patch: document API auth failed for document %s — "
            "check ENCELADUS_DOCUMENT_API_INTERNAL_API_KEY config. "
            "Direct datastore fallback is disabled (agent IAM denies all DynamoDB/S3 writes).",
            document_id,
        )
    result = _enrich_document_compliance_response(result)
    return _result_text(result)


# ENC-TSK-P73 / FR-B3-1: same denylist-driven passthrough convention as
# _DOCUMENTS_PATCH_BODY_DENYLIST (ENC-ISS-158) -- new patch_section fields
# (anchor, op, body, if_match, include_heading, rebase_headings,
# idempotency_key, caused_by, dry_run) forward automatically with no
# whitelist edit required here.
#
# ENC-ISS-776: governance_hash is REQUIRED by document_api's
# POST /documents/{id}/sections handler (backend/lambda/document_api,
# ~line 4424) and must be forwarded in the body -- only document_id (the
# path param) and the session-carriage args provider/sci (not document_api
# fields) are stripped here. The MCP-level _require_governance_hash_envelope
# check above still enforces governance_hash's presence on the incoming args.
_DOCUMENTS_PATCH_SECTION_BODY_DENYLIST = frozenset({"document_id", "provider", "sci"})


async def _documents_patch_section(args: dict) -> list[TextContent]:
    """ENC-TSK-P73 / FR-B3-1: execute action forwarding to
    POST /documents/{document_id}/sections (ENC-TSK-P71 patch_section handler).

    if_match is forwarded in the body (denylist passthrough) AND copied onto
    the If-Match HTTP header, since document_api's guarded-write precondition
    (ENC-TSK-P70 convention) is read from the header.
    """
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)
    policy_error = _enforce_document_storage_policy(
        operation="documents_patch_section",
        storage_target="docstore_api",
        args=args,
    )
    if policy_error:
        return _result_text(policy_error)

    document_id = str(args.get("document_id") or "").strip()
    if not document_id:
        return _result_text(
            _error_payload("INVALID_INPUT", "document_id is required")
        )

    body: Dict[str, Any] = {}
    for key in args:
        if key in _DOCUMENTS_PATCH_SECTION_BODY_DENYLIST:
            continue
        if args.get(key) is None:
            continue
        body[key] = args[key]

    extra_headers: Dict[str, str] = {}
    if_match = body.get("if_match")
    if if_match:
        extra_headers["If-Match"] = str(if_match)

    encoded_id = urllib.parse.quote(document_id, safe="")
    result = _document_api_request(
        "POST",
        path=f"/{encoded_id}/sections",
        payload=body,
        extra_headers=extra_headers or None,
    )
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] documents_patch_section: document API auth failed for document %s — "
            "check ENCELADUS_DOCUMENT_API_INTERNAL_API_KEY config. "
            "Direct datastore fallback is disabled (agent IAM denies all DynamoDB/S3 writes).",
            document_id,
        )
    result = _enrich_document_compliance_response(result)
    return _result_text(result)


async def _documents_manifest(args: dict) -> list[TextContent]:
    """ENC-TSK-P73 / FR-B3-2: search action forwarding to
    GET /documents/{document_id}/manifest (ENC-TSK-P69 document.digest)."""
    document_id = str(args.get("document_id") or "").strip()
    if not document_id:
        return _result_text(
            _error_payload("INVALID_INPUT", "document_id is required")
        )
    query: Dict[str, Any] = {}
    if args.get("digest_only") is not None:
        query["digest_only"] = "true" if args["digest_only"] else "false"
    encoded_id = urllib.parse.quote(document_id, safe="")
    result = _document_api_request("GET", path=f"/{encoded_id}/manifest", query=query or None)
    return _result_text(result)


async def _documents_history(args: dict) -> list[TextContent]:
    """ENC-TSK-P73 / FR-B3-3: search action forwarding to
    GET /documents/{document_id}/history (backend lands with ENC-TSK-P72)."""
    document_id = str(args.get("document_id") or "").strip()
    if not document_id:
        return _result_text(
            _error_payload("INVALID_INPUT", "document_id is required")
        )
    query: Dict[str, Any] = {}
    for key in ("since", "until", "actor", "op", "block_id", "cursor", "page_size"):
        value = args.get(key)
        if value is not None:
            query[key] = value
    encoded_id = urllib.parse.quote(document_id, safe="")
    result = _document_api_request("GET", path=f"/{encoded_id}/history", query=query or None)
    return _result_text(result)


async def _documents_diff(args: dict) -> list[TextContent]:
    """ENC-TSK-P73 / FR-B3-4: search action forwarding to
    GET /documents/{document_id}/diff (backend lands with ENC-TSK-P72)."""
    document_id = str(args.get("document_id") or "").strip()
    if not document_id:
        return _result_text(
            _error_payload("INVALID_INPUT", "document_id is required")
        )
    query: Dict[str, Any] = {}
    for key in ("from", "to"):
        value = args.get(key)
        if value is not None:
            query[key] = value
    encoded_id = urllib.parse.quote(document_id, safe="")
    result = _document_api_request("GET", path=f"/{encoded_id}/diff", query=query or None)
    return _result_text(result)


# ---------------------------------------------------------------------------
# ENC-FTR-061: Governed Handoff Primitive — MCP execute actions
# ---------------------------------------------------------------------------


async def _document_create_handoff(args: dict) -> list[TextContent]:
    """Create a handoff document with required fields."""
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)

    project_id = str(args.get("project_id") or "").strip()
    title = str(args.get("title") or "").strip()
    content = str(args.get("content") or "").strip()
    source_record_id = str(args.get("source_record_id") or "").strip()

    if not project_id:
        return _result_text(_error_payload("INVALID_INPUT", "project_id is required"))
    if not title:
        return _result_text(_error_payload("INVALID_INPUT", "title is required"))
    if not content:
        return _result_text(_error_payload("INVALID_INPUT", "content is required"))
    if not source_record_id:
        return _result_text(_error_payload("INVALID_INPUT", "source_record_id is required for handoff documents"))

    body: Dict[str, Any] = {
        "project_id": project_id,
        "title": title,
        "content": content,
        "document_subtype": "handoff",
        "source_record_id": source_record_id,
    }
    for key in ("prerequisite_state", "verification_criteria", "expires_at"):
        val = args.get(key)
        if val is not None:
            body[key] = str(val).strip()
    if "action_checklist" in args:
        checklist = args["action_checklist"]
        if isinstance(checklist, list):
            body["action_checklist"] = checklist
    for key in ("description", "keywords", "related_items"):
        if key in args and args.get(key) is not None:
            body[key] = args[key]

    result = _document_api_request("PUT", payload=body)
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] document_create_handoff: document API auth failed for project %s",
            project_id,
        )
    return _result_text(result)


async def _document_claim_handoff(args: dict) -> list[TextContent]:
    """Transition a handoff document from pending to claimed."""
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)

    document_id = str(args.get("document_id") or "").strip()
    if not document_id:
        return _result_text(_error_payload("INVALID_INPUT", "document_id is required"))

    body: Dict[str, Any] = {"handoff_status": "claimed"}
    encoded_id = urllib.parse.quote(document_id, safe="")
    result = _document_api_request("PATCH", path=f"/{encoded_id}", payload=body)
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] document_claim_handoff: document API auth failed for document %s",
            document_id,
        )
    return _result_text(result)


async def _document_complete_handoff(args: dict) -> list[TextContent]:
    """Transition a handoff document from claimed to completed."""
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)

    document_id = str(args.get("document_id") or "").strip()
    if not document_id:
        return _result_text(_error_payload("INVALID_INPUT", "document_id is required"))

    body: Dict[str, Any] = {"handoff_status": "completed"}
    encoded_id = urllib.parse.quote(document_id, safe="")
    result = _document_api_request("PATCH", path=f"/{encoded_id}", payload=body)
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] document_complete_handoff: document API auth failed for document %s",
            document_id,
        )
    return _result_text(result)


# ---------------------------------------------------------------------------
# ENC-FTR-077 / ENC-TSK-E53: COE + Wave docstore subtype MCP execute actions
# ---------------------------------------------------------------------------


async def _document_create_coe(args: dict) -> list[TextContent]:
    """Create a COE document with required fields."""
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)

    project_id = str(args.get("project_id") or "").strip()
    title = str(args.get("title") or "").strip()
    content = str(args.get("content") or "").strip()
    source_incident_id = str(args.get("source_incident_id") or "").strip()

    if not project_id:
        return _result_text(_error_payload("INVALID_INPUT", "project_id is required"))
    if not title:
        return _result_text(_error_payload("INVALID_INPUT", "title is required"))
    if not content:
        return _result_text(_error_payload("INVALID_INPUT", "content is required"))
    if not source_incident_id:
        return _result_text(_error_payload("INVALID_INPUT", "source_incident_id is required for COE documents"))

    body: Dict[str, Any] = {
        "project_id": project_id,
        "title": title,
        "content": content,
        "document_subtype": "coe",
        "source_incident_id": source_incident_id,
    }
    for key in ("description", "keywords", "related_items", "file_name", "informed_by"):
        if key in args and args.get(key) is not None:
            body[key] = args[key]

    result = _document_api_request("PUT", payload=body)
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] document_create_coe: document API auth failed for project %s",
            project_id,
        )
    return _result_text(result)


async def _document_create_wave(args: dict) -> list[TextContent]:
    """Create a wave coordination document anchored to a plan."""
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)

    project_id = str(args.get("project_id") or "").strip()
    title = str(args.get("title") or "").strip()
    content = str(args.get("content") or "").strip()
    plan_anchor_id = str(args.get("plan_anchor_id") or "").strip()

    if not project_id:
        return _result_text(_error_payload("INVALID_INPUT", "project_id is required"))
    if not title:
        return _result_text(_error_payload("INVALID_INPUT", "title is required"))
    if not content:
        return _result_text(_error_payload("INVALID_INPUT", "content is required"))
    if not plan_anchor_id:
        return _result_text(_error_payload("INVALID_INPUT", "plan_anchor_id is required for wave documents"))

    body: Dict[str, Any] = {
        "project_id": project_id,
        "title": title,
        "content": content,
        "document_subtype": "wave",
        "plan_anchor_id": plan_anchor_id,
    }
    for key in ("description", "keywords", "related_items", "file_name"):
        if key in args and args.get(key) is not None:
            body[key] = args[key]

    result = _document_api_request("PUT", payload=body)
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] document_create_wave: document API auth failed for project %s",
            project_id,
        )
    return _result_text(result)


async def _document_create_note(args: dict) -> list[TextContent]:
    """Create an ad-hoc governed note with document_subtype='doc' (ENC-ISS-259).

    Purpose: give coord-lead / supervisor sessions a first-class, discoverable
    governed write path for notes, checklists, or orchestration artifacts that
    do not need a source-record binding (no source_record_id, no plan_anchor_id,
    no source_incident_id). Wraps documents.put with subtype pinned to 'doc'
    and denies caller override of subtype.
    """
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)

    project_id = str(args.get("project_id") or "").strip()
    title = str(args.get("title") or "").strip()
    content = str(args.get("content") or "").strip()

    if not project_id:
        return _result_text(_error_payload("INVALID_INPUT", "project_id is required"))
    if not title:
        return _result_text(_error_payload("INVALID_INPUT", "title is required"))
    if not content:
        return _result_text(_error_payload("INVALID_INPUT", "content is required"))

    # Deny caller override of document_subtype; notes are always subtype=doc.
    if "document_subtype" in args and args.get("document_subtype") not in (None, "", "doc"):
        return _result_text(_error_payload(
            "INVALID_INPUT",
            "document.create_note pins document_subtype='doc'; do not pass a different subtype. "
            "Use document.create_handoff / document.create_coe / document.create_wave for those "
            "subtypes, or documents.put directly for anything else.",
        ))

    body: Dict[str, Any] = {
        "project_id": project_id,
        "title": title,
        "content": content,
        "document_subtype": "doc",
    }
    # Forward the common optional fields that coord-lead notes commonly carry.
    for key in ("description", "keywords", "related_items", "file_name", "informed_by"):
        if key in args and args.get(key) is not None:
            body[key] = args[key]

    result = _document_api_request("PUT", payload=body)
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] document_create_note: document API auth failed for project %s",
            project_id,
        )
    return _result_text(result)


async def _document_append_handoff_reply(args: dict) -> list[TextContent]:
    """Append a structured reply block to a handoff document."""
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)

    document_id = str(args.get("document_id") or "").strip()
    content = str(args.get("content") or "").strip()
    agent_layer = str(args.get("agent_layer") or "").strip()

    if not document_id:
        return _result_text(_error_payload("INVALID_INPUT", "document_id is required"))
    if not content:
        return _result_text(_error_payload("INVALID_INPUT", "content is required"))
    if not agent_layer:
        return _result_text(_error_payload("INVALID_INPUT", "agent_layer is required"))

    valid_layers = {"supervisor", "coord-lead", "dispatched-agent", "product-lead-terminal"}
    if agent_layer not in valid_layers:
        return _result_text(_error_payload(
            "INVALID_INPUT",
            f"agent_layer must be one of: {', '.join(sorted(valid_layers))}",
        ))

    from datetime import datetime as _dt, timezone as _tz
    now = _dt.now(_tz.utc).isoformat()
    author = str(args.get("author") or agent_layer).strip()
    originating_ref = str(args.get("originating_handoff_ref") or document_id).strip()

    reply_block = (
        f"---\n"
        f"reply_author: {author}\n"
        f"reply_timestamp: {now}\n"
        f"agent_layer: {agent_layer}\n"
        f"originating_handoff_ref: {originating_ref}\n"
        f"---\n\n"
        f"{content}"
    )

    patch_body: Dict[str, Any] = {"append_content": reply_block}
    encoded_id = urllib.parse.quote(document_id, safe="")
    result = _document_api_request("PATCH", path=f"/{encoded_id}", payload=patch_body)
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] document_append_handoff_reply: document API auth failed for document %s",
            document_id,
        )

    # AC-5: Dual-append for product-lead-terminal
    is_success = isinstance(result, dict) and (
        result.get("success") or result.get("document_id")
    )
    if agent_layer == "product-lead-terminal" and is_success:
        await _dual_append_to_wave(args, content, now, author, document_id)

    return _result_text(result)


async def _document_append_wave_entry(args: dict) -> list[TextContent]:
    """Append a wave entry with agent-layer classification."""
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)

    document_id = str(args.get("document_id") or "").strip()
    content = str(args.get("content") or "").strip()
    agent_layer = str(args.get("agent_layer") or "").strip()

    if not document_id:
        return _result_text(_error_payload("INVALID_INPUT", "document_id is required"))
    if not content:
        return _result_text(_error_payload("INVALID_INPUT", "content is required"))
    if not agent_layer:
        return _result_text(_error_payload("INVALID_INPUT", "agent_layer is required"))

    from datetime import datetime as _dt, timezone as _tz
    now = _dt.now(_tz.utc).isoformat()
    author = str(args.get("author") or agent_layer).strip()
    originating_handoff_ref = str(args.get("originating_handoff_ref") or "").strip()

    # Construct wave entry with frontmatter
    frontmatter_lines = [
        "---",
        f"reply_author: {author}",
        f"reply_timestamp: {now}",
        f"agent_layer: {agent_layer}",
    ]
    if originating_handoff_ref:
        frontmatter_lines.append(f"originating_handoff_ref: {originating_handoff_ref}")
    frontmatter_lines.append("---")

    entry_block = "\n".join(frontmatter_lines) + f"\n\n{content}"

    patch_body: Dict[str, Any] = {"append_content": entry_block}
    encoded_id = urllib.parse.quote(document_id, safe="")
    result = _document_api_request("PATCH", path=f"/{encoded_id}", payload=patch_body)
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] document_append_wave_entry: document API auth failed for document %s",
            document_id,
        )
    return _result_text(result)


async def _dual_append_to_wave(
    args: dict,
    content: str,
    timestamp: str,
    author: str,
    handoff_doc_id: str,
) -> None:
    """Best-effort append to active wave doc when product-lead appends to handoff.

    AC-5 (ENC-FTR-077): product-lead terminal sessions append to BOTH the
    originating handoff doc AND the active wave doc. Handoff append always
    succeeds even if wave append fails.
    """
    try:
        # Fetch the handoff document to get project_id for wave search
        encoded_id = urllib.parse.quote(handoff_doc_id, safe="")
        doc_resp = _document_api_request(
            "GET", f"/{encoded_id}", query={"include_content": "false"},
        )
        if not isinstance(doc_resp, dict):
            logger.warning("Dual-append: could not fetch handoff %s", handoff_doc_id)
            return

        # Extract project_id from the document or its nested document key
        doc = doc_resp.get("document", doc_resp)
        project_id = doc.get("project_id", "")
        if not project_id:
            logger.warning("Dual-append: handoff %s has no project_id", handoff_doc_id)
            return

        # Search for wave docs in the same project
        search_resp = _document_api_request(
            "GET", "/search",
            query={"project": project_id, "keyword": "wave"},
        )
        if not isinstance(search_resp, dict):
            logger.warning("Dual-append: wave search failed for project %s", project_id)
            return

        wave_docs = (
            search_resp.get("documents")
            or search_resp.get("results")
            or []
        )

        # Find an active wave doc (wave_status == "active" or status == "active")
        active_wave = None
        for wd in wave_docs:
            subtype = wd.get("document_subtype", "")
            if subtype != "wave":
                continue
            wave_status = wd.get("wave_status") or wd.get("status") or ""
            if wave_status == "active":
                active_wave = wd
                break

        if not active_wave:
            logger.info("Dual-append: no active wave doc found for project %s, skipping", project_id)
            return

        wave_doc_id = active_wave.get("document_id") or active_wave.get("id")
        if not wave_doc_id:
            logger.warning("Dual-append: active wave doc has no document_id")
            return

        # Construct wave entry from the handoff reply
        wave_entry = (
            f"---\n"
            f"reply_author: {author}\n"
            f"reply_timestamp: {timestamp}\n"
            f"agent_layer: product-lead-terminal\n"
            f"originating_handoff_ref: {handoff_doc_id}\n"
            f"---\n\n"
            f"{content}"
        )

        wave_encoded_id = urllib.parse.quote(str(wave_doc_id), safe="")
        wave_result = _document_api_request(
            "PATCH", path=f"/{wave_encoded_id}",
            payload={"append_content": wave_entry},
        )

        if isinstance(wave_result, dict) and (
            wave_result.get("success") or wave_result.get("document_id")
        ):
            logger.info("Dual-append: successfully appended to wave %s", wave_doc_id)
        else:
            error_detail = wave_result.get("error", "unknown") if isinstance(wave_result, dict) else str(wave_result)
            logger.warning("Dual-append: wave append failed: %s", error_detail)

    except Exception as exc:
        logger.warning("Dual-append: best-effort failed: %s", exc)


async def _check_document_policy(args: dict) -> list[TextContent]:
    operation = str(args.get("operation") or "").strip()
    storage_target = str(args.get("storage_target") or "").strip()
    if not operation:
        return _result_text(_error_payload("INVALID_INPUT", "operation is required"))
    if not storage_target:
        return _result_text(_error_payload("INVALID_INPUT", "storage_target is required"))

    evaluation = _evaluate_document_policy(
        operation=operation,
        storage_target=storage_target,
        args=args,
    )
    _record_compliance_event(evaluation=evaluation, args=args)
    return _result_text(evaluation)


# --- Reference Search (DVP-TSK-293, ENC-ISS-108) ---


def _fetch_reference_content(project_id: str) -> tuple:
    """Fetch reference document content from the document store API.

    Returns (content, source_info, error_payload) where:
    - On success: (str, dict, None)
    - On failure: (None, None, dict)

    ENC-ISS-108: All reference documents live in the document store (keyword
    'reference'). The legacy S3 path (mobile/v1/reference/) is retired.
    """
    try:
        search_resp = _document_api_request(
            "GET", "/search",
            query={"project": project_id, "keyword": "reference"},
        )
        docs = []
        if isinstance(search_resp, dict):
            if search_resp.get("documents"):
                docs = search_resp["documents"]
            elif search_resp.get("results"):
                docs = search_resp["results"]
            elif isinstance(search_resp.get("data"), list):
                docs = search_resp["data"]
        elif isinstance(search_resp, list):
            docs = search_resp

        if not docs:
            return (None, None, _error_payload(
                "NOT_FOUND",
                f"Reference document not found for project: {project_id}. "
                f"Create one via documents_put with keyword 'reference'.",
                details={"project_id": project_id},
            ))

        doc = docs[0]
        doc_id = doc.get("document_id") or doc.get("id", "")
        if not doc_id:
            return (None, None, _error_payload(
                "INTERNAL_ERROR",
                f"Document search returned result without document_id for {project_id}.",
            ))

        get_resp = _document_api_request(
            "GET",
            f"/{urllib.parse.quote(str(doc_id), safe='')}",
            query={"include_content": "true"},
        )
        doc_content = get_resp.get("content", "") if isinstance(get_resp, dict) else ""
        if not doc_content:
            return (None, None, _error_payload(
                "NOT_FOUND",
                f"Reference document {doc_id} for {project_id} has no content.",
                details={"document_id": doc_id, "project_id": project_id},
            ))

        source_info = {
            "source": "document_store",
            "document_id": doc_id,
            "last_modified": get_resp.get("updated_at") or get_resp.get("created_at"),
        }
        return (doc_content, source_info, None)

    except Exception as exc:
        return (None, None, _error_payload(
            "UPSTREAM_ERROR",
            f"Document store API failed for {project_id}: {exc}",
            retryable=True,
        ))


async def _reference_search(args: dict) -> list[TextContent]:
    """Search a project reference document for matching text/regex snippets."""
    import re as _re

    project_id = args.get("project_id", "").strip()
    query = args.get("query", "").strip()

    if not project_id:
        return _result_text({"error": "project_id is required"})
    if not query:
        return _result_text({"error": "query is required"})
    if len(query) > 500:
        return _result_text({"error": "query exceeds maximum length of 500 characters"})

    is_regex = bool(args.get("regex", False))
    case_sensitive = bool(args.get("case_sensitive", False))
    context_lines = max(0, min(int(args.get("context_lines", 2)), 10))
    max_results = max(1, min(int(args.get("max_results", 20)), 100))
    section_filter = args.get("section")

    # Fetch reference document (ENC-ISS-108: document store first, S3 fallback)
    content, source_info, error = _fetch_reference_content(project_id)
    if error:
        if isinstance(error, dict):
            from mcp_server.code_read import CODE_NEXT_STEP

            error = {**error, "next_step": f"The reference document could not be read. {CODE_NEXT_STEP}"}
        return _result_text(error)

    lines = content.splitlines()
    total_lines = len(lines)

    # Compile search pattern
    flags = 0 if case_sensitive else _re.IGNORECASE
    try:
        if is_regex:
            pattern = _re.compile(query, flags)
        else:
            pattern = _re.compile(_re.escape(query), flags)
    except _re.error as exc:
        return _result_text(
            _error_payload("INVALID_INPUT", f"Invalid regex pattern: {exc}")
        )

    # Compile optional section filter
    section_pat = None
    if section_filter:
        try:
            section_pat = _re.compile(section_filter, _re.IGNORECASE)
        except _re.error as exc:
            return _result_text(
                _error_payload("INVALID_INPUT", f"Invalid section filter pattern: {exc}")
            )

    # Build section index: list of (line_number, heading_text)
    section_index = []
    for idx, line in enumerate(lines, start=1):
        if _re.match(r"^#{1,6}\s+", line):
            section_index.append((idx, line.rstrip()))

    def _find_section(line_num: int):
        sec_line, sec_heading = 0, ""
        for sl, sh in section_index:
            if sl <= line_num:
                sec_line, sec_heading = sl, sh
            else:
                break
        return sec_line, sec_heading

    # Search
    snippets = []
    for idx, line in enumerate(lines):
        line_num = idx + 1
        matches = list(pattern.finditer(line))
        if not matches:
            continue

        sec_line, sec_heading = _find_section(line_num)
        if section_pat and not section_pat.search(sec_heading):
            continue

        ctx_start = max(0, idx - context_lines)
        ctx_end = min(total_lines, idx + context_lines + 1)

        snippets.append({
            "line_number": line_num,
            "section": sec_heading,
            "section_line": sec_line,
            "context_before": lines[ctx_start:idx],
            "matched_line": line,
            "context_after": lines[idx + 1 : ctx_end],
            "match_positions": [[m.start(), m.end()] for m in matches],
        })

        if len(snippets) >= max_results:
            break

    response: Dict[str, Any] = {
        "success": True,
        "project_id": project_id,
        "query": query,
        "search_mode": "regex" if is_regex else "text",
        "match_count": len(snippets),
        "snippets": snippets,
        "document_info": {
            "total_lines": total_lines,
            **source_info,
        },
    }
    if not snippets:
        # ENC-TSK-T64-0K: this searches a project reference document, not source code. A session that
        # asked for a function name and got nothing is told where code is read (additive field).
        from mcp_server.code_read import CODE_NEXT_STEP

        response["next_step"] = f"This searches the project reference document, not source code. {CODE_NEXT_STEP}"
    return _result_text(response)


# --- Code Navigation (ENC-TSK-805) ---


async def _get_code_map(args: dict) -> list[TextContent]:
    """Return a code navigation map for a project from the component registry."""
    project_id = args["project_id"]
    domain = args.get("domain")

    # Query components for this project
    resp = _coordination_api_request(
        "GET", "/components", query={"project_id": project_id, "status": "active"}
    )
    components = resp.get("components", [])
    if not components and resp.get("error"):
        return _result_text(resp)

    result: Dict[str, Any] = {"project_id": project_id, "components": []}

    for comp in components:
        source_paths = comp.get("source_paths", {})
        if not source_paths:
            # Include component even without source_paths (basic info)
            result["components"].append({
                "component_id": comp.get("component_id"),
                "category": comp.get("category"),
                "transition_type": comp.get("transition_type"),
            })
            continue

        # If domain filter is specified, only include components that have that domain
        if domain:
            domains = source_paths.get("domains", {})
            if domain in domains:
                result["components"].append({
                    "component_id": comp.get("component_id"),
                    "category": comp.get("category"),
                    "domain": domain,
                    "files": domains[domain],
                    "primary": source_paths.get("primary"),
                    "architecture_sections": source_paths.get("architecture_sections", []),
                })
            # Skip components without the requested domain
            continue

        # No domain filter — return full source_paths
        entry: Dict[str, Any] = {
            "component_id": comp.get("component_id"),
            "category": comp.get("category"),
            "transition_type": comp.get("transition_type"),
            "primary": source_paths.get("primary"),
            "directory": source_paths.get("directory"),
        }
        if source_paths.get("workflow"):
            entry["workflow"] = source_paths["workflow"]
        if source_paths.get("domains"):
            entry["domains"] = list(source_paths["domains"].keys())
        if source_paths.get("architecture_sections"):
            entry["architecture_sections"] = source_paths["architecture_sections"]
        result["components"].append(entry)

    if not result["components"]:
        # ENC-TSK-T64-0K: an empty map is not an empty repo. Additive field.
        from mcp_server.code_read import CODE_NEXT_STEP

        result["next_step"] = f"No components with source paths were found for this project. {CODE_NEXT_STEP}"
    return _result_text(result)


# --- Context Assembly (ENC-TSK-829 / ENC-TSK-830 / ENC-TSK-825) ---

# Domain-to-architecture-file mapping (ENC-TSK-830, expanded ENC-TSK-825)
# Per design doc DOC-CA6AFFD18E98 §2.2
_DATA_COMPUTE = {
    "file": "docs/architecture/data-compute.md",
    "s3_key": "agent-documents/enceladus/architecture/data-compute.md",
}
_SECURITY_FRONTEND = {
    "file": "docs/architecture/security-frontend.md",
    "s3_key": "agent-documents/enceladus/architecture/security-frontend.md",
}
_OPERATIONS = {
    "file": "docs/architecture/operations.md",
    "s3_key": "agent-documents/enceladus/architecture/operations.md",
}

_DOMAIN_ARCHITECTURE_MAP: Dict[str, Dict[str, Any]] = {
    # Primary domains
    "compute": {**_DATA_COMPUTE, "description": "Data layer, Lambda functions, DynamoDB, S3, compute infrastructure"},
    "operations": {**_OPERATIONS, "description": "Deployment, CI/CD, monitoring, orchestration"},
    "security_frontend": {**_SECURITY_FRONTEND, "description": "Authentication, authorization, PWA frontend, Cloudflare, API Gateway"},
    # Data / compute aliases
    "data": {**_DATA_COMPUTE, "alias_of": "compute"},
    "dynamodb": {**_DATA_COMPUTE, "alias_of": "compute"},
    "tracker": {**_DATA_COMPUTE, "alias_of": "compute"},
    "lambda": {**_DATA_COMPUTE, "alias_of": "compute"},
    "api": {**_DATA_COMPUTE, "alias_of": "compute"},
    "api-gateway": {**_DATA_COMPUTE, "alias_of": "compute"},
    "governance": {**_DATA_COMPUTE, "alias_of": "compute"},
    # Security / frontend aliases
    "security": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    "iam": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    "cognito": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    "auth": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    "authentication": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    "edge": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    "frontend": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    "pwa": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    "ui": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    "cloudfront": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    "cdn": {**_SECURITY_FRONTEND, "alias_of": "security_frontend"},
    # Operations aliases
    "deploy": {**_OPERATIONS, "alias_of": "operations"},
    "ci-cd": {**_OPERATIONS, "alias_of": "operations"},
    "github-actions": {**_OPERATIONS, "alias_of": "operations"},
    "monitoring": {**_OPERATIONS, "alias_of": "operations"},
    "cloudwatch": {**_OPERATIONS, "alias_of": "operations"},
    "mcp": {**_OPERATIONS, "alias_of": "operations"},
    "mcp-server": {**_OPERATIONS, "alias_of": "operations"},
    "coordination": {**_OPERATIONS, "alias_of": "operations"},
    "bedrock": {**_OPERATIONS, "alias_of": "operations"},
    "infrastructure": {**_OPERATIONS, "alias_of": "operations"},
    "cloudformation": {**_OPERATIONS, "alias_of": "operations"},
}

# Canonical (non-alias) domain names for display
_CANONICAL_DOMAINS = sorted(
    d for d, m in _DOMAIN_ARCHITECTURE_MAP.items() if "alias_of" not in m
)

# Project-specific architecture doc availability
_PROJECT_ARCHITECTURE_SUPPORT: Dict[str, bool] = {
    "enceladus": True,
    # Projects without architecture docs return helpful fallback
}


def _estimate_tokens(text: str) -> int:
    """Rough token estimate: ~4 chars per token for English text."""
    return max(1, len(text) // 4)


def _component_source_paths(comp: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a registry component's source_paths to the dict shape.

    ENC-ISS-840: most components store ``{"primary", "directory", "domains",
    "architecture_sections"}``, but some (v3 component fields, e.g.
    comp-rhythm-cycle) store a plain list of paths, which made every
    location-hint resolution raise "'list' object has no attribute 'get'".
    A list becomes ``{"primary": first, "paths": list}``; a list of domains
    becomes a dict keyed by domain name.
    """
    sp = comp.get("source_paths") if isinstance(comp, dict) else None
    if isinstance(sp, list):
        paths = [str(x) for x in sp if x]
        sp = {"primary": paths[0] if paths else "", "paths": paths}
    elif not isinstance(sp, dict):
        sp = {}
    domains = sp.get("domains")
    if isinstance(domains, list):
        sp = dict(sp)
        sp["domains"] = {str(d): {} for d in domains if d}
    elif domains is not None and not isinstance(domains, dict):
        sp = dict(sp)
        sp["domains"] = {}
    return sp


def _resolve_location_hint_to_components(
    location_hint: str, all_components: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Resolve a location_hint string to matching components via fuzzy matching.

    Per design doc DOC-4C6035E777C0 §2-3:
    1. Exact domain match (weight 3)
    2. Keyword match against component names/categories/domains (weight 2-3)
    3. Path match if hint contains file path indicators (weight 1)
    4. Fallback: all components with match_confidence="none"
    """
    import re as _re

    if not location_hint or not all_components:
        return []

    hint_lower = location_hint.lower().strip()
    # Tokenize: split on whitespace and punctuation, keep meaningful tokens
    hint_tokens = set(_re.findall(r"[a-z0-9_]+", hint_lower))
    # Detect file path in hint
    is_path_hint = "/" in hint_lower or _re.search(r"\.\w{2,4}$", hint_lower)

    scored: List[tuple] = []  # (score, component, confidence)

    for comp in all_components:
        score = 0
        sp = _component_source_paths(comp)
        domains = sp.get("domains") or {}

        # 1. Exact domain name match (weight 3 per hit)
        for domain_name in domains:
            if domain_name.lower() in hint_tokens:
                score += 3

        # 2. Component name / category keyword match (weight 2)
        comp_name = comp.get("component_name", "").lower()
        comp_category = comp.get("category", "").lower()
        comp_desc = comp.get("description", "").lower()
        name_tokens = set(_re.findall(r"[a-z0-9_]+", comp_name))
        for ht in hint_tokens:
            if ht in name_tokens:
                score += 2
            if ht == comp_category:
                score += 2
            # Partial match in description (weight 1)
            if ht in comp_desc and len(ht) > 2:
                score += 1

        # 3. Path-based matching (weight 1 per segment hit)
        if is_path_hint:
            primary = sp.get("primary", "")
            directory = sp.get("directory", "")
            for path in [primary, directory]:
                path_segments = set(_re.findall(r"[a-z0-9_]+", path.lower()))
                for ht in hint_tokens:
                    if ht in path_segments:
                        score += 1
        else:
            # Even without path hint, check directory segments (weight 1)
            directory = sp.get("directory", "")
            dir_segments = set(_re.findall(r"[a-z0-9_]+", directory.lower()))
            for ht in hint_tokens:
                if ht in dir_segments:
                    score += 1

        if score > 0:
            confidence = "exact" if score >= 6 else "fuzzy"
            scored.append((score, comp, confidence))

    # Sort by score descending, take top 3
    scored.sort(key=lambda x: x[0], reverse=True)

    # Minimum threshold: score >= 2
    results = []
    for score, comp, confidence in scored[:3]:
        if score < 2:
            break
        sp = _component_source_paths(comp)
        entry: Dict[str, Any] = {
            "component_id": comp.get("component_id", ""),
            "match_confidence": confidence,
            "match_score": score,
            "category": comp.get("category"),
        }
        if sp.get("primary"):
            entry["primary"] = sp["primary"]
        if sp.get("directory"):
            entry["directory"] = sp["directory"]
        if sp.get("domains"):
            entry["domains"] = list(sp["domains"].keys())
        if sp.get("architecture_sections"):
            entry["architecture_sections"] = sp["architecture_sections"]
        results.append(entry)

    return results


def _read_architecture_file(domain: str) -> Optional[str]:
    """Read an architecture doc from local filesystem or S3 fallback."""
    mapping = _DOMAIN_ARCHITECTURE_MAP.get(domain)
    if not mapping:
        return None

    import pathlib as _pathlib
    server_dir = _pathlib.Path(__file__).resolve().parent

    # Try repo-relative path (local dev: server.py is at tools/enceladus-mcp-server/)
    repo_root = server_dir.parent.parent
    local_path = repo_root / mapping["file"]
    if local_path.is_file():
        try:
            return local_path.read_text(encoding="utf-8")
        except Exception:
            pass

    # Try package-relative path (Lambda: architecture docs bundled alongside server.py) (ENC-ISS-111)
    package_path = server_dir / mapping["file"]
    if package_path.is_file():
        try:
            return package_path.read_text(encoding="utf-8")
        except Exception:
            pass

    # S3 fallback for Lambda/remote transports
    try:
        resp = _get_s3().get_object(Bucket=S3_BUCKET, Key=mapping["s3_key"])
        return resp["Body"].read().decode("utf-8")
    except Exception:
        return None


def _extract_sections_for_domain(content: str, max_tokens: int) -> List[Dict[str, Any]]:
    """Extract top-level sections from a markdown document, respecting token budget."""
    import re as _re
    sections: List[Dict[str, Any]] = []
    current_heading = ""
    current_lines: List[str] = []
    line_start = 1
    total_tokens = 0

    lines = content.split("\n")
    for i, line in enumerate(lines):
        heading_match = _re.match(r"^(#{1,3})\s+(.+)", line)
        if heading_match:
            # Flush previous section
            if current_heading and current_lines:
                section_text = "\n".join(current_lines).strip()
                section_tokens = _estimate_tokens(section_text)
                if total_tokens + section_tokens <= max_tokens:
                    sections.append({
                        "heading": current_heading,
                        "line_start": line_start,
                        "excerpt": section_text,
                        "tokens": section_tokens,
                    })
                    total_tokens += section_tokens
                else:
                    # Budget exceeded — truncate and stop
                    remaining = max_tokens - total_tokens
                    if remaining > 50:
                        truncated = section_text[: remaining * 4]
                        sections.append({
                            "heading": current_heading,
                            "line_start": line_start,
                            "excerpt": truncated + "\n... [truncated]",
                            "tokens": remaining,
                            "truncated": True,
                        })
                    break

            current_heading = heading_match.group(2).strip()
            current_lines = []
            line_start = i + 1
        else:
            current_lines.append(line)

    # Flush last section
    if current_heading and current_lines and total_tokens < max_tokens:
        section_text = "\n".join(current_lines).strip()
        section_tokens = _estimate_tokens(section_text)
        remaining = max_tokens - total_tokens
        if section_tokens <= remaining:
            sections.append({
                "heading": current_heading,
                "line_start": line_start,
                "excerpt": section_text,
                "tokens": section_tokens,
            })
        elif remaining > 50:
            truncated = section_text[: remaining * 4]
            sections.append({
                "heading": current_heading,
                "line_start": line_start,
                "excerpt": truncated + "\n... [truncated]",
                "tokens": remaining,
                "truncated": True,
            })

    return sections


async def _get_architecture_excerpts(args: dict) -> list[TextContent]:
    """Return architecture excerpts for specific domains (ENC-TSK-830, enhanced ENC-TSK-825).

    Enhancements over v1: expanded domain aliases (13+ per design doc DOC-CA6AFFD18E98),
    freshness metadata, project-aware error handling for cross-project support.
    """
    project_id = args.get("project_id", "").strip()
    domains = args.get("domains") or []
    max_excerpt_tokens = int(args.get("max_excerpt_tokens", 1200))

    if not project_id:
        return _result_text({"error": "project_id is required"})
    if not domains:
        return _result_text({"error": "domains is required (list of domain names)"})

    # Project-aware architecture support (DOC-CA6AFFD18E98 §6)
    if not _PROJECT_ARCHITECTURE_SUPPORT.get(project_id):
        return _result_text({
            "error": "no_architecture",
            "project_id": project_id,
            "suggestion": "Use reference_search or get_code_map for project docs. "
                          "Architecture excerpts require docs/architecture/ files with [SECTION] markers.",
        })

    if not isinstance(domains, list):
        domains = [str(domains)]

    result_excerpts: List[Dict[str, Any]] = []
    warnings: List[str] = []
    tokens_used = 0
    seen_files: set[str] = set()

    for domain in domains:
        domain_lower = str(domain).strip().lower()
        mapping = _DOMAIN_ARCHITECTURE_MAP.get(domain_lower)
        if not mapping:
            warnings.append(
                f"Unknown domain '{domain}'. Valid domains: {_CANONICAL_DOMAINS}"
            )
            continue

        # Deduplicate aliases pointing to same file
        file_key = mapping["file"]
        if file_key in seen_files:
            continue
        seen_files.add(file_key)

        remaining_budget = max_excerpt_tokens - tokens_used
        if remaining_budget <= 50:
            warnings.append(f"Token budget exhausted; skipped domain '{domain}'")
            break

        content = _read_architecture_file(domain_lower)
        source_type = "live"  # direct file read = always fresh
        if content is None:
            warnings.append(f"Architecture file not found for domain '{domain}'")
            continue

        sections = _extract_sections_for_domain(content, remaining_budget)
        domain_tokens = sum(s.get("tokens", 0) for s in sections)
        tokens_used += domain_tokens

        # Resolve canonical domain name for aliases
        canonical = mapping.get("alias_of", domain_lower)

        result_excerpts.append({
            "domain": canonical,
            "source": mapping["file"],
            "section_count": len(sections),
            "sections": sections,
            "tokens": domain_tokens,
            "freshness": source_type,
        })

    return _result_text({
        "success": True,
        "project_id": project_id,
        "excerpts": result_excerpts,
        "budget": {
            "requested_max_tokens": max_excerpt_tokens,
            "tokens_used": tokens_used,
            "domains_requested": len(domains),
            "domains_returned": len(result_excerpts),
        },
        "warnings": warnings if warnings else None,
    })


async def _get_issue_context(args: dict) -> list[TextContent]:
    """Composite context retrieval for a tracker record (ENC-TSK-829, enhanced ENC-TSK-825).

    Bundles: record core fields, relationships, component source paths,
    domain architecture excerpts, and recent history in one call.

    ENC-TSK-825 enhancements:
    - location_hint fuzzy matching for issues (per DOC-4C6035E777C0)
    - match_confidence on component entries
    - Sparse registry fallback with actionable suggestions
    """
    record_id = args.get("record_id", "").strip()
    if not record_id:
        return _result_text({"error": "record_id is required"})

    include_components = args.get("include_components", True)
    include_architecture = args.get("include_architecture", True)
    include_recent_history = args.get("include_recent_history", True)
    history_limit = int(args.get("history_limit", 10))
    max_tokens = int(args.get("max_tokens", 2500))

    # Parse record ID to get project/type
    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    # 1. Fetch the record
    record_resp = _tracker_api_request("GET", f"/{project_id}/{record_type}/{rid}")
    if not isinstance(record_resp, dict) or record_resp.get("error"):
        return _result_text(record_resp or {"error": "Failed to fetch record"})
    # Unwrap record envelope — API returns {"record": {...}} for every type
    # except escalation, which nests under {"escalation": {...}} instead
    # (ENC-ISS-110; escalation case fixed under ENC-TSK-P89 / ENC-ISS-699).
    record_resp = _unwrap_tracker_envelope(record_resp, record_type)

    # Build compact record core
    budget_used = 0
    record_core = {
        "id": record_id.upper(),
        "type": record_type,
        "title": record_resp.get("title", ""),
        "status": record_resp.get("status", ""),
        "priority": record_resp.get("priority", ""),
        "category": record_resp.get("category", ""),
        "intent": record_resp.get("intent", ""),
    }
    # Add type-specific fields
    if record_type == "issue":
        for f in ("hypothesis", "technical_notes", "location_hint", "severity"):
            val = record_resp.get(f)
            if val:
                record_core[f] = val
    if record_type == "task":
        for f in ("transition_type", "checkout_state", "components"):
            val = record_resp.get(f)
            if val:
                record_core[f] = val
        ac = record_resp.get("acceptance_criteria")
        if ac:
            record_core["acceptance_criteria"] = ac

    budget_used += _estimate_tokens(json.dumps(record_core))

    # 2. Relationships
    relationships: Dict[str, Any] = {}
    for rel_field in ("related_task_ids", "related_issue_ids", "related_feature_ids", "parent"):
        val = record_resp.get(rel_field)
        if val:
            relationships[rel_field] = val
    if relationships:
        budget_used += _estimate_tokens(json.dumps(relationships))

    # 3. Components (optional) — with location_hint fuzzy matching (ENC-TSK-825)
    components_data: List[Dict[str, Any]] = []
    component_domains: set[str] = set()
    truncated_sections: List[str] = []
    component_resolution_method = None  # "explicit", "location_hint", or "sparse_fallback"

    if include_components and budget_used < max_tokens:
        comp_ids = record_resp.get("components") or []

        # Query component registry for this project
        comp_resp = _coordination_api_request(
            "GET", "/components",
            query={"project_id": project_id, "status": "active"},
        )
        all_components = comp_resp.get("components", [])

        if comp_ids:
            # Explicit component match (tasks have components field)
            component_resolution_method = "explicit"
            for comp in all_components:
                cid = comp.get("component_id", "")
                if cid in comp_ids:
                    entry: Dict[str, Any] = {
                        "component_id": cid,
                        "match_confidence": "explicit",
                        "category": comp.get("category"),
                    }
                    sp = _component_source_paths(comp)
                    if sp.get("primary"):
                        entry["primary"] = sp["primary"]
                    if sp.get("directory"):
                        entry["directory"] = sp["directory"]
                    if sp.get("domains"):
                        entry["domains"] = list(sp["domains"].keys())
                        component_domains.update(sp["domains"].keys())
                    if sp.get("architecture_sections"):
                        entry["architecture_sections"] = sp["architecture_sections"]
                    components_data.append(entry)

        elif all_components:
            # No explicit components — try location_hint fuzzy matching (DOC-4C6035E777C0 §2-3)
            location_hint = record_resp.get("location_hint", "")
            if location_hint:
                component_resolution_method = "location_hint"
                matched = _resolve_location_hint_to_components(location_hint, all_components)
                if matched:
                    components_data = matched
                    # Extract domains from matched components for architecture lookup
                    for entry in components_data:
                        for d in entry.get("domains", []):
                            component_domains.add(d)
                else:
                    # location_hint provided but no matches above threshold
                    component_resolution_method = "sparse_fallback"
            else:
                component_resolution_method = "sparse_fallback"

        if not components_data and all_components:
            # Sparse registry fallback (DOC-4C6035E777C0 §4.2, §6)
            component_resolution_method = "sparse_fallback"

        if components_data:
            budget_used += _estimate_tokens(json.dumps(components_data))
    elif include_components:
        truncated_sections.append("components")

    # 4. Architecture excerpts (optional)
    arch_excerpts: List[Dict[str, Any]] = []
    if include_architecture and component_domains and budget_used < max_tokens:
        arch_budget = min(max_tokens - budget_used, 1200)
        if arch_budget > 100:
            arch_result = await _get_architecture_excerpts({
                "project_id": project_id,
                "domains": sorted(component_domains),
                "max_excerpt_tokens": arch_budget,
            })
            # Parse the result
            try:
                arch_text = arch_result[0].text if arch_result else "{}"
                arch_parsed = json.loads(arch_text)
                arch_excerpts = arch_parsed.get("excerpts", [])
                budget_used += sum(e.get("tokens", 0) for e in arch_excerpts)
            except (json.JSONDecodeError, IndexError, AttributeError):
                truncated_sections.append("architecture_excerpts")
        else:
            truncated_sections.append("architecture_excerpts")
    elif include_architecture and not component_domains:
        pass  # No domains to query
    elif include_architecture:
        truncated_sections.append("architecture_excerpts")

    # 5. Recent history (optional)
    recent_history: List[Dict[str, Any]] = []
    if include_recent_history and budget_used < max_tokens:
        full_history = record_resp.get("history") or []
        for entry in reversed(full_history):
            if len(recent_history) >= history_limit:
                break
            h_entry = {
                "timestamp": entry.get("timestamp", ""),
                "status": entry.get("status", ""),
                "description": entry.get("description", ""),
            }
            entry_tokens = _estimate_tokens(json.dumps(h_entry))
            if budget_used + entry_tokens > max_tokens:
                truncated_sections.append("recent_history")
                break
            recent_history.append(h_entry)
            budget_used += entry_tokens
        recent_history.reverse()
    elif include_recent_history:
        truncated_sections.append("recent_history")

    # Build final response
    response: Dict[str, Any] = {
        "success": True,
        "record": record_core,
    }
    if relationships:
        response["relationships"] = relationships
    if components_data:
        response["components"] = components_data
    elif component_resolution_method == "sparse_fallback":
        # Sparse fallback: actionable suggestion instead of empty list (DOC-4C6035E777C0 §6)
        response["components"] = []
        response["component_resolution"] = {
            "method": "sparse_fallback",
            "suggestion": "No component match found. Use reference_search or get_code_map "
                          "to locate relevant code. Add a location_hint to the issue for "
                          "better component resolution.",
        }
    if component_resolution_method and component_resolution_method != "sparse_fallback":
        response["component_resolution"] = {"method": component_resolution_method}
    if arch_excerpts:
        response["architecture_excerpts"] = arch_excerpts
    if recent_history:
        response["recent_history"] = recent_history
    response["budget"] = {
        "requested_max_tokens": max_tokens,
        "estimated_output_tokens": budget_used,
        "truncated_sections": truncated_sections if truncated_sections else [],
    }

    return _result_text(response)


# --- Code Mode Meta-Tools (ENC-FTR-044 / ENC-TSK-L09 decomposition) ---
from mcp_server.actions import ActionFeatureFlags, build_action_registries
from mcp_server.catalog import build_action_catalog, tool_annotations as _catalog_tool_annotations
from mcp_server.runtime import EXECUTE_STEP_INDEX as _EXECUTE_STEP_INDEX, bind_runtime
from mcp_server.tools.context import get_compact_context_meta, recipe_record_kind
from mcp_server.tools.coordination import coordination_meta, register_actions as register_coordination_actions
from mcp_server.tools.execute import execute, register_actions as register_execute_actions
from mcp_server.tools.search import register_actions as register_search_actions, search

_ACTION_FLAGS = ActionFeatureFlags(
    enable_typed_relationships=ENABLE_TYPED_RELATIONSHIPS,
    enable_escalation_primitive=ENABLE_ESCALATION_PRIMITIVE,
    enable_recipe_primitive=ENABLE_RECIPE_PRIMITIVE,
    enable_lesson_primitive=ENABLE_LESSON_PRIMITIVE,
    enable_handoff_primitive=ENABLE_HANDOFF_PRIMITIVE,
    enable_component_proposal=ENABLE_COMPONENT_PROPOSAL,
)
_SEARCH_ACTIONS, _COORDINATION_ACTIONS, _EXECUTE_ACTIONS = build_action_registries(_ACTION_FLAGS)
register_search_actions(_SEARCH_ACTIONS)
register_coordination_actions(_COORDINATION_ACTIONS)
register_execute_actions(_EXECUTE_ACTIONS)

# DVP-TSK-843: unwrapped action registry.  Annotations are looked up against the
# all-flags-on registry so a raw tool is annotated whether or not its action's
# feature flag is enabled in this deployment.
_ALL_FLAG_REGISTRIES = build_action_registries(
    ActionFeatureFlags(True, True, True, True, True)
)


def _tool_input_schemas() -> Dict[str, Dict[str, Any]]:
    """inputSchema of every first-party Tool definition (raw tools + meta-tools)."""
    return {
        tool.name: tool.inputSchema
        for tool in (*_raw_tool_definitions(), *_code_mode_tool_catalog())
    }


def _action_catalog() -> List[Dict[str, Any]]:
    """Per-action contracts for the live (flag-resolved) registry; see mcp_server/catalog.py."""
    return build_action_catalog(
        _SEARCH_ACTIONS, _COORDINATION_ACTIONS, _EXECUTE_ACTIONS, _tool_input_schemas(),
    )


def _annotated_tools(tools: List[Tool]) -> List[Tool]:
    """Attach MCP ToolAnnotations (readOnly/destructive/idempotent) from the registry."""
    for tool in tools:
        hints = _catalog_tool_annotations(tool.name, *_ALL_FLAG_REGISTRIES)
        if hints is not None:
            tool.annotations = ToolAnnotations(**hints)
    return tools


_search = search
_coordination_meta = coordination_meta
_get_compact_context_local = get_compact_context_meta

# ENC-TSK-Q47 (ENC-FTR-147 / BRD FR-13): get_compact_context is a thin client of
# the context.compact server route (coordination_api, GET
# /api/v1/coordination/context/compact) when the plane advertises
# /api/v1/health tracker_capabilities.compact_context. Any route failure falls
# back to composing locally, so the legacy response shape is always served.
#   ENCELADUS_COMPACT_CONTEXT_ROUTE = auto (default) | off
COMPACT_CONTEXT_ROUTE_MODE = os.environ.get("ENCELADUS_COMPACT_CONTEXT_ROUTE", "auto").strip().lower()
COMPACT_CONTEXT_ROUTE_DISABLED = False  # coordination_api sets True on the module it hosts
_COMPACT_CONTEXT_PROBE: Dict[str, Any] = {"value": None, "at": 0.0}
_COMPACT_CONTEXT_PROBE_NEG_TTL_S = 60.0


def _compact_context_route_available() -> bool:
    """Per-process cached probe of tracker_capabilities.compact_context."""
    if COMPACT_CONTEXT_ROUTE_DISABLED or COMPACT_CONTEXT_ROUTE_MODE in ("off", "0", "false", "local"):
        return False
    cached = _COMPACT_CONTEXT_PROBE["value"]
    if cached is True:
        return True
    if cached is False and (time.monotonic() - _COMPACT_CONTEXT_PROBE["at"]) < _COMPACT_CONTEXT_PROBE_NEG_TTL_S:
        return False
    try:
        health = _health_api_request()
        caps = health.get("tracker_capabilities") if isinstance(health, dict) else None
        available = bool(isinstance(caps, dict) and caps.get("compact_context") is True)
    except Exception:
        available = False
    _COMPACT_CONTEXT_PROBE["value"] = available
    _COMPACT_CONTEXT_PROBE["at"] = time.monotonic()
    return available


_COMPACT_CONTEXT_ROUTE_PARAMS = (
    "mode", "record_id", "project_id", "document_id", "query", "anchor_record_id",
    "record_type", "governance_entity", "domain", "keyword", "title", "related", "section",
    "top_n", "max_tokens", "history_limit", "page_size", "context_lines", "max_results",
    "max_excerpt_tokens", "include_components", "include_architecture",
    "include_recent_history", "include_code_map", "include_related_documents",
    "include_governance", "include_below_threshold", "include_hybrid_retrieval",
)


def _compact_context_route_query(args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """get_compact_context args -> route query params; None if not expressible."""
    if recipe_record_kind(args.get("record_id")):
        return None  # DVP-TSK-968: recipe / recipe-run ids compose locally from the recipe get handlers
    allowed = set(_COMPACT_CONTEXT_ROUTE_PARAMS) | {"domains"}
    if any(k not in allowed for k in args):
        return None  # unknown/extra arg: compose locally to keep exact semantics
    query: Dict[str, Any] = {"fields": "full"}
    for key in _COMPACT_CONTEXT_ROUTE_PARAMS:
        value = args.get(key)
        if value is None:
            continue
        if isinstance(value, bool):
            value = "true" if value else "false"
        query[key] = value
    domains = args.get("domains")
    if domains:
        if not isinstance(domains, (list, tuple)):
            return None
        query["domains"] = ",".join(str(d) for d in domains)
    return query


async def _get_compact_context_routed(args: dict) -> list:
    query = _compact_context_route_query(args) if _compact_context_route_available() else None
    if query is not None:
        try:
            resp = await asyncio.get_running_loop().run_in_executor(
                None, lambda: _coordination_api_request("GET", "/context/compact", query=query)
            )
        except Exception:
            resp = None
        if (
            isinstance(resp, dict)
            and resp.get("success") is True
            and isinstance(resp.get("sections"), dict)
        ):
            from mcp_server.meta_support import meta_tool_success

            return meta_tool_success(
                "get_compact_context",
                mode=str(resp.get("header", {}).get("mode") or args.get("mode") or ""),
                result=resp["sections"],
                underlying_calls=resp.get("underlying_calls") or [],
                warnings=resp.get("warnings") or [],
                metadata=resp.get("metadata") or {},
                partial=bool(resp.get("header", {}).get("partial")),
            )
    return await _get_compact_context_local(args)


_get_compact_context_meta = _get_compact_context_routed
_execute = execute


# --- Deployment ---


async def _deploy_state_get(args: dict) -> list[TextContent]:
    project_id = args["project_id"]
    result = _deploy_api_request("GET", f"/state/{project_id}")
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] deploy_state_get: deploy API auth failed for project %s — "
            "check ENCELADUS_DEPLOY_API_INTERNAL_API_KEY config. "
            "Direct datastore fallback is disabled (MCP API boundary policy).",
            project_id,
        )
    return _result_text(result)


async def _deploy_history(args: dict) -> list[TextContent]:
    project_id = args["project_id"]
    try:
        limit = int(args.get("limit", 10))
    except (TypeError, ValueError):
        limit = 10
    limit = max(1, min(limit, 50))
    result = _deploy_api_request("GET", f"/history/{project_id}", query={"limit": limit})
    if _is_authentication_required_error(result):
        logger.error(
            "[ERROR] deploy_history: deploy API auth failed for project %s — "
            "check ENCELADUS_DEPLOY_API_INTERNAL_API_KEY config. "
            "Direct datastore fallback is disabled (MCP API boundary policy).",
            project_id,
        )
    return _result_text(result)


async def _deploy_submit(args: dict) -> list[TextContent]:
    """Submit a deployment request via deploy_intake API, governance-gated."""
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)

    project_id = args["project_id"]
    change_type = args["change_type"]
    deployment_type = args["deployment_type"]
    summary = args["summary"]
    changes = args.get("changes", [])
    related_ids = args.get("related_record_ids") or []
    files_changed = args.get("files_changed") or []
    auto_trigger = bool(args.get("auto_trigger", True))
    submitted_by = str(args.get("submitted_by") or "mcp-server")
    github_config = args.get("github_config")
    non_ui_config = args.get("non_ui_config")
    pr_id = args.get("pr_id")
    merged_at = str(args.get("merged_at") or "")
    pr_owner = str(args.get("pr_owner") or "NX-2021-L")
    pr_repo = str(args.get("pr_repo") or "enceladus")
    source_artifact_s3_key = str(args.get("source_artifact_s3_key") or "").strip()

    # Validate pr_id and merged_at
    if pr_id is None or not merged_at:
        return _result_text(
            _error_payload(
                "INVALID_INPUT",
                "pr_id (integer) and merged_at (ISO 8601 string) are required for deploy_submit. "
                "Advance the task to 'merged-main' first to obtain these values.",
                details={"fields": ["pr_id", "merged_at"]},
            )
        )
    try:
        pr_id = int(pr_id)
    except (TypeError, ValueError):
        return _result_text(
            _error_payload(
                "INVALID_INPUT",
                f"pr_id must be an integer, got {pr_id!r}",
                details={"field": "pr_id"},
            )
        )

    # Validate change_type
    if change_type not in DEPLOY_CHANGE_TYPES:
        return _result_text(
            _error_payload(
                "INVALID_INPUT",
                f"Invalid change_type: {change_type!r}. Must be one of {DEPLOY_CHANGE_TYPES}",
                details={"field": "change_type"},
            )
        )
    if deployment_type not in DEPLOYMENT_TYPES:
        return _result_text(
            _error_payload(
                "INVALID_INPUT",
                f"Invalid deployment_type: {deployment_type!r}. Must be one of {DEPLOYMENT_TYPES}",
                details={"field": "deployment_type"},
            )
        )
    if not isinstance(changes, list) or not all(isinstance(c, str) for c in changes):
        return _result_text(_error_payload("INVALID_INPUT", "changes must be an array of strings"))
    if not isinstance(related_ids, list) or not all(isinstance(r, str) for r in related_ids):
        return _result_text(_error_payload("INVALID_INPUT", "related_record_ids must be an array of strings"))
    if not isinstance(files_changed, list) or not all(isinstance(f, str) for f in files_changed):
        return _result_text(_error_payload("INVALID_INPUT", "files_changed must be an array of strings"))

    is_non_ui = deployment_type not in GITHUB_DEPLOYMENT_TYPES
    if is_non_ui:
        if not isinstance(non_ui_config, dict):
            return _result_text(
                _error_payload(
                    "INVALID_INPUT",
                    "non_ui_config is required for non-UI deployment types",
                    details={"field": "non_ui_config"},
                )
            )
        expected_group = NON_UI_SERVICE_GROUP_BY_TYPE.get(deployment_type, "")
        service_group = str(non_ui_config.get("service_group") or "")
        target_arn = str(non_ui_config.get("target_arn") or "")
        if expected_group and service_group != expected_group:
            return _result_text(
                _error_payload(
                    "INVALID_INPUT",
                    f"non_ui_config.service_group must be '{expected_group}' for deployment_type '{deployment_type}'",
                    details={"field": "non_ui_config.service_group"},
                )
            )
        if not target_arn:
            return _result_text(
                _error_payload(
                    "INVALID_INPUT",
                    "non_ui_config.target_arn is required for non-UI deployment types",
                    details={"field": "non_ui_config.target_arn"},
                )
            )

    body: Dict[str, Any] = {
        "project_id": project_id,
        "change_type": change_type,
        "deployment_type": deployment_type,
        "summary": summary,
        "changes": changes,
        "related_record_ids": related_ids,
        "files_changed": files_changed,
        "auto_trigger": auto_trigger,
        "submitted_by": submitted_by,
        "pr_id": pr_id,
        "merged_at": merged_at,
        "pr_owner": pr_owner,
        "pr_repo": pr_repo,
    }
    if isinstance(github_config, dict):
        body["github_config"] = github_config
    if isinstance(non_ui_config, dict):
        body["non_ui_config"] = non_ui_config
    if source_artifact_s3_key:
        body["source_artifact_s3_key"] = source_artifact_s3_key

    result = _deploy_api_request("POST", "/submit", payload=body)
    return _result_text(result)


async def _deploy_state_set(args: dict) -> list[TextContent]:
    """Set deployment state via deploy_intake API, governance-gated."""
    governance_error = _require_governance_hash_envelope(args)
    if governance_error:
        return _result_text(governance_error)

    project_id = args["project_id"]
    state = args["state"].upper()
    reason = args.get("reason")

    if state not in ("ACTIVE", "PAUSED"):
        return _result_text(
            _error_payload(
                "INVALID_INPUT",
                f"Invalid state: {state!r}. Must be ACTIVE or PAUSED.",
                details={"field": "state"},
            )
        )
    result = _deploy_api_request("PATCH", f"/state/{project_id}", payload={"state": state, "reason": reason})
    return _result_text(result)


async def _deploy_status(args: dict) -> list[TextContent]:
    """Get a specific deployment spec by its SPEC-ID."""
    project_id = args["project_id"]
    spec_id = args["spec_id"]
    result = _deploy_api_request("GET", f"/status/{spec_id}", query={"project": project_id})
    return _result_text(result)


async def _deploy_trigger(args: dict) -> list[TextContent]:
    """Manually trigger the deploy orchestration pipeline via deploy_intake API."""
    project_id = args["project_id"]
    result = _deploy_api_request("POST", f"/trigger/{project_id}")
    return _result_text(result)


async def _deploy_pending_requests(args: dict) -> list[TextContent]:
    """List all pending deployment requests for a project."""
    project_id = args["project_id"]
    try:
        limit = int(args.get("limit", 50))
    except (TypeError, ValueError):
        limit = 50
    limit = max(1, min(limit, 200))
    result = _deploy_api_request("GET", f"/pending/{project_id}", query={"limit": limit})
    return _result_text(result)


async def _deploy_status_get(args: dict) -> list[TextContent]:
    return await _deploy_status(args)


async def _deploy_history_list(args: dict) -> list[TextContent]:
    return await _deploy_history(args)


# --- Changelog (ENC-FTR-033) ---


async def _changelog_history(args: dict) -> list[TextContent]:
    """Fetch deployment history for a single project from the changelog API."""
    project_id = args["project_id"]
    try:
        limit = int(args.get("limit", 20))
    except (TypeError, ValueError):
        limit = 20
    limit = max(1, min(limit, 100))
    query: Dict[str, Any] = {"limit": limit}
    if args.get("change_type"):
        query["change_type"] = str(args["change_type"])
    result = _changelog_api_request("GET", f"/history/{project_id}", query=query)
    return _result_text(result)


async def _changelog_history_all(args: dict) -> list[TextContent]:
    """Fetch deployment history across multiple projects from the changelog API."""
    projects_raw = args.get("projects", "")
    if isinstance(projects_raw, list):
        projects = ",".join(str(p).strip() for p in projects_raw if str(p).strip())
    else:
        projects = str(projects_raw or "").strip()
    try:
        limit = int(args.get("limit", 20))
    except (TypeError, ValueError):
        limit = 20
    limit = max(1, min(limit, 100))
    query: Dict[str, Any] = {"projects": projects, "limit": limit}
    if args.get("change_type"):
        query["change_type"] = str(args["change_type"])
    result = _changelog_api_request("GET", "/history", query=query)
    return _result_text(result)


async def _changelog_version(args: dict) -> list[TextContent]:
    """Fetch the current deployed version for a project from the changelog API."""
    project_id = args["project_id"]
    result = _changelog_api_request("GET", f"/version/{project_id}")
    return _result_text(result)


# --- Coordination ---


async def _coordination_capabilities(args: dict) -> list[TextContent]:
    """Fetch capabilities from the coordination API (public endpoint)."""
    try:
        import urllib.request

        url = f"{COORDINATION_API_BASE}/capabilities"
        req = urllib.request.Request(url, method="GET")
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", HTTP_USER_AGENT)
        with urllib.request.urlopen(req, timeout=10, context=_SSL_CTX) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return _result_text(body)
    except Exception as exc:
        return _result_text({"error": f"Failed to fetch coordination capabilities: {exc}"})


async def _coordination_request_get(args: dict) -> list[TextContent]:
    """Get coordination request by ID via coordination API."""
    request_id = args["request_id"]
    result = _coordination_api_request("GET", f"/requests/{urllib.parse.quote(request_id, safe='')}")
    return _result_text(result)


async def _coordination_cognito_session(args: dict) -> list[TextContent]:
    """Create Cognito cookie/session payload for terminal PWA diagnostics."""
    payload: Dict[str, Any] = {}
    if args.get("target_origin"):
        payload["target_origin"] = str(args.get("target_origin") or "").strip()
    if "include_set_cookie_headers" in args:
        payload["include_set_cookie_headers"] = bool(args.get("include_set_cookie_headers"))
    if "include_tokens" in args:
        payload["include_tokens"] = bool(args.get("include_tokens"))

    result = _coordination_api_request("POST", "/auth/cognito/session", payload=payload)
    return _result_text(result)


async def _coordination_classify_intent(args: dict) -> list[TextContent]:
    """Session-init intent classification (ENC-FTR-084 Ph1 / ENC-TSK-I93).

    Embeds the first-turn text via Titan V2 and returns predicted_entelechy
    {node_ids, confidence}. Honors applied_entelechy_override (override wins;
    the prediction is still computed + logged). Inference-only.
    """
    payload: Dict[str, Any] = {}
    for key in (
        "first_turn_text",
        "request_text",
        "session_metadata",
        "applied_entelechy_override",
        "top_k",
        "project_id",
    ):
        if key in args and args[key] is not None:
            payload[key] = args[key]
    result = _coordination_api_request("POST", "/session-init/classify-intent", payload=payload)
    return _result_text(result)


async def _coordination_intent_centroid_drift(args: dict) -> list[TextContent]:
    """Wave intent-centroid drift telemetry (ENC-FTR-084 Ph1, AC-3 / ENC-TSK-I93)."""
    payload: Dict[str, Any] = {}
    for key in (
        "wave_id",
        "embeddings",
        "dispatched_record_embeddings",
        "previous_centroid",
        "persist",
        "project_id",
    ):
        if key in args and args[key] is not None:
            payload[key] = args[key]
    result = _coordination_api_request("POST", "/session-init/intent-centroid-drift", payload=payload)
    return _result_text(result)


# --- Governance ---


async def _governance_update(args: dict) -> list[TextContent]:
    """Update a governance resource with automatic version archival (ENC-TSK-474)."""
    err = _require_governance_hash_envelope(args)
    if err:
        return _result_text(err)
    policy_error = _enforce_document_storage_policy(
        operation="governance_update",
        storage_target="governance_s3",
        args=args,
    )
    if policy_error:
        return _result_text(policy_error)

    file_name = str(args.get("file_name") or "").strip()
    content_text = str(args.get("content") or "")
    change_summary = str(args.get("change_summary") or "").strip()

    if not file_name:
        return _result_text(_error_payload("INVALID_INPUT", "file_name is required", retryable=False))
    if not content_text:
        return _result_text(_error_payload("INVALID_INPUT", "content is required", retryable=False))
    if not change_summary:
        return _result_text(_error_payload("INVALID_INPUT", "change_summary is required", retryable=False))

    # --- Phase 2d: HTTP API migration ---
    # Archival, hash computation, and S3 writes are handled by the coordination Lambda.
    # file_name is included in both URL path and body — Lambda reads from body.
    payload: Dict[str, Any] = {
        "file_name": file_name,
        "content": content_text,
        "change_summary": change_summary,
        "governance_hash": args.get("governance_hash", ""),
    }
    if_match = str(args.get("if_match") or "").strip()
    if if_match:  # ENC-ISS-976: the server refuses an update of an existing file without it
        payload["if_match"] = if_match
    encoded_name = urllib.parse.quote(file_name, safe="")  # encode slashes → %2F so API Gateway routes correctly
    resp = _governance_api_request("PUT", f"/{encoded_name}", payload=payload)
    # Invalidate local resource/hash caches after successful governance write.
    global _governance_catalog_cache, _governance_catalog_cached_at
    _governance_catalog_cache = {}
    _governance_catalog_cached_at = 0.0
    _governance_resource_body_cache.clear()
    new_hash = str(resp.get("governance_hash") or "").strip()
    if new_hash:
        _cache_governance_hash(new_hash)
    return _result_text(resp)

async def _governance_hash(args: dict) -> list[TextContent]:
    governance_hash = _get_governance_hash_via_api()
    return _result_text({"success": True, "governance_hash": governance_hash})


async def _governance_get(args: dict) -> list[TextContent]:
    """Read a governance file by file_name via HTTP API (ENC-FTR-040).

    Migrated from direct S3 boto3 access to HTTP API so that:
    1. MCP sessions without S3 IAM permissions (e.g. enceladus-agent-cli) can read
       governance files — the Lambda has the necessary S3 role.
    2. agents/ sub-path files (e.g. agents/plan-capture.md) are accessible even
       though the MCP server's S3 catalog may not enumerate them.
    """
    file_name = str(args.get("file_name") or "agents.md").strip()
    uri = _governance_uri_from_file_name(file_name)
    if not uri:
        return _result_text(
            _error_payload(
                "NOT_FOUND",
                f"Cannot resolve governance URI for file_name: {file_name!r}. "
                "Accepted values: 'agents.md', 'governance_data_dictionary.json', "
                "or any path starting with 'agents/'.",
                retryable=False,
            )
        )
    encoded_name = urllib.parse.quote(file_name, safe="")  # encode slashes → %2F
    resp = _governance_api_request("GET", f"/{encoded_name}")
    return _result_text(resp)


async def _governance_dictionary(args: dict) -> list[TextContent]:
    """Query governance data dictionary with optional entity/field/value filtering."""
    entity = (args.get("entity") or "").strip()
    field = (args.get("field") or "").strip()
    value = (args.get("value") or "").strip()

    query_parts: list[str] = []
    if entity:
        query_parts.append(f"entity={urllib.parse.quote(entity, safe='')}")
    if field:
        query_parts.append(f"field={urllib.parse.quote(field, safe='')}")
    if value:
        query_parts.append(f"value={urllib.parse.quote(value, safe='')}")

    query_string = f"?{'&'.join(query_parts)}" if query_parts else ""
    resp = _governance_api_request("GET", f"/dictionary{query_string}")

    if resp.get("error"):
        return _result_text(resp)
    return _result_text(resp)


# --- Graph Search ---


def _graph_query_api_request(
    query: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """HTTP GET to the graph query API (direct API Gateway, not CloudFront)."""
    base = GRAPH_QUERY_API_BASE.rstrip("/")
    url = base
    if query:
        encoded_qs = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None}, doseq=True)
        if encoded_qs:
            url = f"{url}?{encoded_qs}"
    headers = {
        "Accept": "application/json",
        "User-Agent": HTTP_USER_AGENT,
    }

    key_candidates: List[str] = []
    for candidate in (
        COMMON_INTERNAL_API_KEY,
        *COMMON_INTERNAL_API_KEYS,
    ):
        key = str(candidate or "").strip()
        if key and key not in key_candidates:
            key_candidates.append(key)
    if not key_candidates:
        key_candidates.append("")

    for idx, key in enumerate(key_candidates):
        attempt_headers = dict(headers)
        if key:
            attempt_headers["X-Coordination-Internal-Key"] = key
        req = urllib.request.Request(url=url, method="GET", headers=attempt_headers)
        try:
            with urllib.request.urlopen(req, timeout=20, context=_SSL_CTX) as resp:
                text = resp.read().decode("utf-8")
                return json.loads(text) if text else {"success": True}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
            try:
                parsed = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                parsed = {"raw_body": raw}
            if exc.code == 401 and idx < len(key_candidates) - 1:
                continue
            parsed.setdefault("error", f"Graph query API returned {exc.code}")
            parsed["http_status"] = exc.code
            return parsed
        except urllib.error.URLError as exc:
            return {"error": f"Graph query API unreachable: {exc.reason}"}
    return {"error": "Graph query API request failed — no valid API key"}


async def _tracker_graphsearch(args: dict) -> list[TextContent]:
    """Execute a graph search query against the Neo4j graph index."""
    search_type = args.get("search_type")
    project_id = args.get("project_id")
    if not search_type:
        return _result_text({"error": "search_type is required"})
    if not project_id:
        return _result_text({"error": "project_id is required"})

    query_params: Dict[str, Any] = {
        "search_type": search_type,
        "project_id": project_id,
    }
    if args.get("record_id"):
        query_params["record_id"] = args["record_id"]
    if args.get("depth") is not None:
        query_params["depth"] = args["depth"]
    if args.get("direction"):
        query_params["direction"] = args["direction"]
    if args.get("record_type"):
        query_params["record_type"] = args["record_type"]
    # keyword search
    if args.get("keyword"):
        query_params["query"] = args["keyword"]
    if args.get("query"):
        query_params["query"] = args["query"]
    # path search
    if args.get("from_record_id"):
        query_params["from_record_id"] = args["from_record_id"]
    if args.get("to_record_id"):
        query_params["to_record_id"] = args["to_record_id"]
    # ENC-FTR-049: edge-type filtering and weight thresholds
    for key in ("edge_types", "edge_type", "min_weight"):
        if args.get(key) is not None:
            query_params[key] = args[key]
    # ENC-TSK-B92: hybrid-specific knobs (forwarded when search_type=hybrid)
    for key in ("anchor_record_id", "top_n", "include_below_threshold"):
        if args.get(key) is not None:
            query_params[key] = args[key]

    resp = _graph_query_api_request(query=query_params)
    if resp.get("error"):
        return _result_text(resp)
    return _result_text(resp)


# --- ENC-FTR-086 / ENC-TSK-I83: Convergence Surface read action -------------
# telemetry.rank is a SOFT prior (Locked Design Decision D1, DOC-E3F5E025B3D9):
# queryable by agents, structurally invisible to governance gates. The ranking
# logic lives in the isolated ``telemetry_rank`` sibling module which imports
# nothing from governance code; governance Lambdas import neither it nor the
# convergence-telemetry counter table. On any failure the action degrades to an
# empty row list with degraded:true rather than raising — telemetry being down
# must never block mutation work.

# Bound on records scanned for the compute-on-read projection.
_TELEMETRY_READ_MAX_RECORDS = int(os.environ.get("CONVERGENCE_TELEMETRY_MAX_RECORDS", "5000"))


async def _telemetry_rank(args: dict) -> list[TextContent]:
    """Frequency-ranked attribute-value leaderboard (ENC-FTR-086 Convergence Surface).

    Arguments: attribute_name (required), project_id (default 'enceladus'),
    record_type (resolved from the eligible-fields map when omitted), limit
    (default 10, max 100), cursor (opaque, optional).

    Phase-2 read surface: the ranking is projected on-read from the governed
    tracker records that are the source of truth, routed through the tracker
    service API (consistent with the MCP API boundary guard — handlers never
    touch DynamoDB directly). When ENC-FTR-086 Phase-1 lands its dedicated
    read Lambda, this handler can front it over HTTP without changing the D3
    response contract (the ``telemetry_rank.rank_counter_items`` helper already
    emits the identical row shape from pre-aggregated counter rows).
    """
    import telemetry_rank  # noqa: E402,PLC0415 (isolated sibling module; lazy keeps cold-start lean)

    try:
        attribute_name = str(args.get("attribute_name") or args.get("attribute") or "").strip()
        if not attribute_name:
            return _result_text(
                {"error": "attribute_name is required", **telemetry_rank.degraded_payload("missing_attribute_name")}
            )

        project_id = str(args.get("project_id") or "enceladus").strip() or "enceladus"
        record_type = telemetry_rank.resolve_record_type(attribute_name, args.get("record_type"))
        limit = args.get("limit", args.get("top_n", telemetry_rank.DEFAULT_LIMIT))
        cursor = args.get("cursor")

        if not telemetry_rank.is_eligible(attribute_name):
            # Not a failure — a policy answer. Return empty rows + eligibility hint.
            payload = telemetry_rank.degraded_payload("attribute_not_telemetry_eligible")
            payload["degraded"] = False
            payload["eligible"] = False
            payload["attribute_name"] = attribute_name
            payload["eligible_attributes"] = sorted(telemetry_rank.ELIGIBLE_FIELDS.keys())
            return _result_text(payload)

        # Compute-on-read from the governed tracker records via the service API.
        # ENC-TSK-R35 (A11): telemetry ranking reads an arbitrary caller-named attribute
        # (+ write_source) -> opt out of the compact list projection.
        resp = _tracker_api_request("GET", f"/{project_id}", query={"type": record_type, "fields": "full"})
        if not isinstance(resp, dict) or resp.get("error"):
            return _result_text(telemetry_rank.degraded_payload("tracker_read_failed"))
        records = resp.get("records", []) or []
        if len(records) > _TELEMETRY_READ_MAX_RECORDS:
            records = records[:_TELEMETRY_READ_MAX_RECORDS]
        result = telemetry_rank.rank_records(records, attribute_name, limit=limit, cursor=cursor)

        result["source"] = "compute_on_read"
        result["degraded"] = False
        result["eligible"] = True
        result["attribute_name"] = attribute_name
        result["record_type"] = record_type
        result["project_id"] = project_id
        return _result_text(result)
    except Exception as exc:
        logger.warning("[telemetry.rank] degraded: %s", exc)
        return _result_text(telemetry_rank.degraded_payload(f"exception:{type(exc).__name__}"))
async def _tracker_embeddings_for(args: dict) -> list[TextContent]:
    """ENC-FTR-089 / ENC-TSK-I89 — raw-embedding egress (admin-scoped read).

    Returns the stored Amazon Titan Text Embeddings V2 vector (256-dim
    float32, L2-normalized) for each requested record_id, reading the existing
    `embedding` graph node property (no new edge types/nodes). The response
    carries an N x 256 `matrix` so callers can compute the demand centroid /
    Fréchet barycenter approximation directly via np.mean(matrix, axis=0)
    (FTR-084 / FTR-087).

    IAM scope: gated downstream to the internal service key and admin-tier
    (io-dev-admin) Cognito tokens; standard agent tokens receive HTTP 403.
    """
    project_id = args.get("project_id")
    record_ids = args.get("record_ids")
    if not project_id:
        return _result_text({"error": "project_id is required"})
    if record_ids is None or record_ids == "":
        return _result_text({"error": "record_ids is required (list of record IDs)"})

    if isinstance(record_ids, str):
        ids = [r.strip() for r in record_ids.split(",") if r.strip()]
    elif isinstance(record_ids, (list, tuple)):
        ids = [str(r).strip() for r in record_ids if str(r).strip()]
    else:
        return _result_text({"error": "record_ids must be a list or comma-separated string"})

    if not ids:
        return _result_text({"error": "record_ids must contain at least one record ID"})

    query_params: Dict[str, Any] = {
        "search_type": "embeddings_for",
        "project_id": project_id,
        "record_ids": ",".join(ids),
    }
    resp = _graph_query_api_request(query=query_params)
    return _result_text(resp)


async def _tracker_sheaf_cohomology(args: dict) -> list[TextContent]:
    """Sheaf Laplacian H1 inconsistency detection (ENC-FTR-095 / ENC-TSK-I90).

    Forwards to the graph_query_api ``sheaf_cohomology`` search_type, which reads
    the existing governed graph and returns the first sheaf cohomology dimension
    (``h1_dim``), the flagged ``inconsistency_nodes`` (endpoints of contradictory
    edges), and ``computation_ms``. Read-only: no graph writes, no new edge types.
    """
    project_id = args.get("project_id")
    if not project_id:
        return _result_text({"error": "project_id is required"})

    query_params: Dict[str, Any] = {
        "search_type": "sheaf_cohomology",
        "project_id": project_id,
    }
    # Optional anchor restricting the computation to a connected subgraph.
    vertex_set_query = args.get("vertex_set_query")
    if vertex_set_query:
        query_params["vertex_set_query"] = vertex_set_query

    resp = _graph_query_api_request(query=query_params)
    return _result_text(resp)


async def _tracker_graph_laplacian(args: dict) -> list[TextContent]:
    """ENC-FTR-088 / ENC-TSK-I81: graph Laplacian read action.

    Resolves an induced subgraph from a vertex set (vertex_set_query keyword or
    explicit record_ids), then returns the CSR adjacency (base64 float32), the
    Fiedler eigenvector, the k smallest Laplacian eigenvalues, the degree vector,
    and an index->record_id vertex_map. Backed by the graph_query_api
    search_type='laplacian' handler (scipy.sparse.linalg.eigsh). project_id
    defaults to 'enceladus'. No new DynamoDB tables or edge types.
    """
    project_id = args.get("project_id") or "enceladus"
    query_params: Dict[str, Any] = {
        "search_type": "laplacian",
        "project_id": project_id,
    }
    if args.get("vertex_set_query") is not None:
        query_params["vertex_set_query"] = args["vertex_set_query"]
    if args.get("record_ids") is not None:
        rids = args["record_ids"]
        query_params["record_ids"] = ",".join(rids) if isinstance(rids, list) else rids
    if args.get("edge_type_filter") is not None:
        etf = args["edge_type_filter"]
        query_params["edge_type_filter"] = ",".join(etf) if isinstance(etf, list) else etf
    if args.get("k") is not None:
        query_params["k"] = str(args["k"])
    if args.get("limit") is not None:
        query_params["limit"] = str(args["limit"])
    if args.get("normalization") is not None:
        query_params["normalization"] = args["normalization"]

    resp = _graph_query_api_request(query=query_params)
    return _result_text(resp)


def _invoke_hybrid_retrieval(
    project_id: str,
    query_text: Optional[str],
    anchor_record_id: Optional[str],
    record_type_filter: Optional[str] = None,
    top_n: Optional[int] = None,
    include_below_threshold: Optional[bool] = None,
) -> Dict[str, Any]:
    """Call the graph_query_api `hybrid` search_type via HTTP (ENC-TSK-B92).

    Returns the raw response dict; callers inspect `error` / `success` keys.
    """
    params: Dict[str, Any] = {
        "search_type": "hybrid",
        "project_id": project_id,
    }
    q = (query_text or "").strip()
    if q:
        params["query"] = q
    a = (anchor_record_id or "").strip()
    if a:
        params["anchor_record_id"] = a
    if record_type_filter:
        params["record_type"] = record_type_filter
    if top_n is not None:
        params["top_n"] = str(int(top_n))
    if include_below_threshold:
        params["include_below_threshold"] = "true"
    return _graph_query_api_request(query=params)


# --- ENC-FTR-049: Typed Relationship Edge Tools ---


async def _tracker_create_relationship(args: dict) -> list:
    """Create a typed relationship edge between two tracker records."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    project_id = args.get("project_id", "")
    if not project_id:
        return _result_text({"error": "project_id is required"})

    payload = {
        "source_id": args.get("source_id", ""),
        "target_id": args.get("target_id", ""),
        "relationship_type": args.get("relationship_type", ""),
        "reason": args.get("reason", ""),
        "governance_hash": args.get("governance_hash", ""),
    }
    for key in ("weight", "confidence", "provenance"):
        if args.get(key) is not None:
            payload[key] = args[key]

    resp = _tracker_api_request("POST", f"/{project_id}/relationship", payload=payload)
    return _result_text(resp)


async def _tracker_archive_relationship(args: dict) -> list:
    """Archive (soft-delete) a typed relationship edge. Data preserved in DynamoDB."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    project_id = args.get("project_id", "")
    if not project_id:
        return _result_text({"error": "project_id is required"})

    # Send as query params — APIGW HTTP API does not forward body for DELETE
    query_params = {
        "source_id": args.get("source_id", ""),
        "target_id": args.get("target_id", ""),
        "relationship_type": args.get("relationship_type", ""),
    }

    resp = _tracker_api_request("DELETE", f"/{project_id}/relationship", query=query_params)
    return _result_text(resp)


async def _tracker_list_relationships(args: dict) -> list:
    """List typed relationship edges with optional filters."""
    project_id = args.get("project_id", "")
    if not project_id:
        return _result_text({"error": "project_id is required"})

    query_params: Dict[str, Any] = {}
    for key in ("source_id", "target_id", "relationship_type", "min_weight", "provenance", "page_size", "cursor"):
        if args.get(key) is not None:
            query_params[key] = args[key]

    resp = _tracker_api_request("GET", f"/{project_id}/relationship", query=query_params)
    return _result_text(resp)


# --- System ---


def _graph_health_check() -> Dict[str, Any]:
    """Check Neo4j graph index health via graph_query_api /health endpoint."""
    base = GRAPH_QUERY_API_BASE.rstrip("/")
    url = f"{base}/health"
    headers = {"Accept": "application/json", "User-Agent": HTTP_USER_AGENT}
    for key in (COMMON_INTERNAL_API_KEY, *COMMON_INTERNAL_API_KEYS):
        key = str(key or "").strip()
        if not key:
            continue
        headers["X-Coordination-Internal-Key"] = key
        req = urllib.request.Request(url=url, method="GET", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10, context=_SSL_CTX) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception:
            pass
    return {"status": "unreachable"}


# ENC-TSK-R32 (C2.8): per-Lambda-container cache of the cost digest (module-level dict + monotonic timestamp).
_cost_digest_s3_client = None
_cost_digest_cache: Dict[str, Any] = {"value": None, "fetched_at": 0.0, "ttl": 0.0}
_COST_DIGEST_FIELDS = (
    "date",
    "prior_day_spend",
    "median_7d",
    "regression",
    "settled",
    "settled_day",
    "top_deltas",
    "feed_publisher_invocations",
    "invalidation_paths_mtd",
)
_COST_DIGEST_MAX_TOP_DELTAS = 5


def _get_cost_digest_s3():
    global _cost_digest_s3_client
    if _cost_digest_s3_client is None:
        if not _BOTO_AVAILABLE:
            raise RuntimeError("boto3 is not installed. Run: pip install boto3")
        _cost_digest_s3_client = boto3.client(
            "s3",
            region_name=COST_DIGEST_REGION,
            config=Config(connect_timeout=2, read_timeout=3, retries={"max_attempts": 2, "mode": "standard"}),
        )
    return _cost_digest_s3_client


def _cost_digest_unavailable(reason: str) -> Dict[str, Any]:
    return {"status": "unavailable", "reason": reason}


def _compact_cost_digest(raw: Any) -> Dict[str, Any]:
    """Pass through only the top-level summary fields the producer (ENC-TSK-R24) writes; ignore unknown fields."""
    if not isinstance(raw, dict):
        return _cost_digest_unavailable("invalid_digest_shape")
    digest: Dict[str, Any] = {"status": "ok"}
    for field in _COST_DIGEST_FIELDS:
        if field not in raw:
            continue
        value = raw[field]
        if field == "regression":
            # ENC-TSK-R80-0D: null = unsettled window (unknown); never coerce it to False.
            value = None if value is None else bool(value)
        elif field == "settled":
            value = bool(value)
        elif field == "top_deltas":
            value = list(value)[:_COST_DIGEST_MAX_TOP_DELTAS] if isinstance(value, (list, tuple)) else []
        digest[field] = value
    return digest


def _fetch_cost_digest() -> Dict[str, Any]:
    """One S3 GetObject of the cost-digest object. Never raises; failures become status=unavailable."""
    try:
        obj = _get_cost_digest_s3().get_object(Bucket=COST_DIGEST_BUCKET, Key=COST_DIGEST_KEY)
        body = obj["Body"].read()
        return _compact_cost_digest(json.loads(body.decode("utf-8") if isinstance(body, (bytes, bytearray)) else body))
    except json.JSONDecodeError:
        return _cost_digest_unavailable("invalid_json")
    except Exception as exc:  # noqa: BLE001 - connection_health must never fail on the digest
        code = ""
        response = getattr(exc, "response", None)
        if isinstance(response, dict):
            code = str((response.get("Error") or {}).get("Code") or "")
        if code in ("NoSuchKey", "404", "NotFound"):
            return _cost_digest_unavailable("not_found")
        return _cost_digest_unavailable(f"read_error:{code or type(exc).__name__}")


def _get_cost_digest() -> Dict[str, Any]:
    """Cost digest for connection_health: S3 read cached per container for 1h (failures are re-tried after 60s)."""
    try:
        now = time.monotonic()
        cached = _cost_digest_cache.get("value")
        if cached is not None and (now - float(_cost_digest_cache["fetched_at"])) < float(_cost_digest_cache["ttl"]):
            return cached
        value = _fetch_cost_digest()
        ttl = COST_DIGEST_TTL_SECONDS if value.get("status") == "ok" else COST_DIGEST_UNAVAILABLE_TTL_SECONDS
        _cost_digest_cache.update(value=value, fetched_at=now, ttl=ttl)
        return value
    except Exception as exc:  # noqa: BLE001
        return _cost_digest_unavailable(f"read_error:{type(exc).__name__}")


# ENC-TSK-V39-0B: what the gamma plane holds, declared here so a session reads it in its first health call.
# Static on purpose (no table scan per call). Change it together with the gamma brief when gamma's data changes.
def _gamma_data_profile() -> Dict[str, Any]:
    return {
        "plane": "gamma",
        "seed_date": "2026-06-23",
        "baseline_version": "seed-2026-06-23",
        "baseline_built": False,
        "record_counts": {
            "measured_at": "2026-12-30",
            "tracker_records": 6325,
            "documents": 1396,
            "graph_nodes": 7948,
            "graph_relationships": 21149,
        },
        "read_by_id": "A tracker record gamma lacks is served from production; prove presence with a list.",
        "brief_document_id": "DOC-02E97CA634C6",
        "brief_version": "1.0",
        "contract_document_id": "DOC-B5453EF7F96F",
    }


async def _connection_health(args: dict) -> list[TextContent]:
    # --- Phase 2d: HTTP API migration ---
    resp = _health_api_request()
    resp["server_version"] = SERVER_VERSION
    resp["auth_config"] = {
        "common_internal_api_key_configured": bool(COMMON_INTERNAL_API_KEY),
        "coordination_api_internal_api_key_configured": bool(COORDINATION_API_INTERNAL_API_KEY),
        "deploy_api_internal_api_key_configured": bool(DEPLOY_API_INTERNAL_API_KEY),
        "document_api_internal_api_key_configured": bool(DOCUMENT_API_INTERNAL_API_KEY),
        "tracker_api_internal_api_key_configured": bool(TRACKER_API_INTERNAL_API_KEY),
    }
    resp["graph_index"] = _graph_health_check()
    # ENC-TSK-P73 / AC-3: computed from the live action registry (not
    # hardcoded) so agents feature-detect docstore surface support instead
    # of probing with a throwaway call.
    resp["docstore_capabilities"] = {
        "patch_section": "documents.patch_section" in _EXECUTE_ACTIONS,
        "manifest": "documents.manifest" in _SEARCH_ACTIONS,
        "history": "documents.history" in _SEARCH_ACTIONS,
        "prefix_map": "projects.prefix_map" in _SEARCH_ACTIONS,
    }
    # ENC-TSK-T64-0E (T-20): the code actions present, the unclassified repo count and the rule block version.
    resp["code_capabilities"] = await asyncio.to_thread(_code_capabilities)
    # ENC-TSK-R32 (C2.8): compact cost digest from S3 (cached 1h per container); never a Cost Explorer call.
    resp["cost_digest"] = _get_cost_digest()
    # ENC-TSK-V39-0B: gamma only; the production answer is unchanged.
    if _is_gamma_environment():
        resp["data_profile"] = _gamma_data_profile()
    return _result_text(resp)


# --- Dispatch Plan Generation ---


async def _dispatch_plan_generate(args: dict) -> list[TextContent]:
    """Generate a dispatch-plan for a coordination request."""
    from dispatch_plan_generator import (
        QualityGateError,
        generate_dispatch_plan,
    )

    request_id = args["request_id"]
    override_plan = args.get("dispatch_plan_override")

    try:
        plan = generate_dispatch_plan(
            request_id=request_id,
            override_plan=override_plan,
        )
        return _result_text(plan)
    except QualityGateError as exc:
        return _result_text({
            "error": f"Quality gate failure: {exc}",
            "gate": exc.gate,
            "request_id": request_id,
        })
    except ValueError as exc:
        return _result_text({"error": str(exc), "request_id": request_id})


async def _dispatch_plan_dry_run(args: dict) -> list[TextContent]:
    """Generate a dispatch-plan preview without a real coordination request."""
    from dispatch_plan_generator import (
        PROVIDER_EXECUTION_MODES,
        build_dispatch_plan,
        compute_governance_hash,
        decompose_outcomes,
        estimate_duration,
        select_provider,
        should_decompose,
        test_connection_health,
        validate_dispatch_plan,
    )

    project_id = args["project_id"]
    outcomes = args["outcomes"]
    preferred_provider = args.get("preferred_provider")

    if not outcomes:
        return _result_text({"error": "No outcomes provided"})

    gov_hash = compute_governance_hash()
    conn_health = test_connection_health()

    provider, rationale = select_provider(
        outcomes, project_id,
        preferred_provider=preferred_provider,
        connection_health=conn_health,
    )
    needs_decomp, decomposition = should_decompose(outcomes, provider)

    if needs_decomp:
        groups = decompose_outcomes(outcomes, project_id, preferred_provider, conn_health)
        if len(groups) > 1:
            decomposition = "parallel"
    else:
        groups = [{
            "provider": provider,
            "execution_mode": PROVIDER_EXECUTION_MODES.get(provider, "preflight"),
            "outcomes": outcomes,
            "sequence_order": 0,
        }]

    estimated = estimate_duration(groups)

    import uuid
    plan = build_dispatch_plan(
        request_id="dry-run-" + str(uuid.uuid4())[:8],
        project_id=project_id,
        outcomes=outcomes,
        governance_hash=gov_hash,
        connection_health=conn_health,
        dispatch_groups=groups,
        rationale=rationale + " [DRY RUN — no coordination request loaded]",
        decomposition=decomposition,
        estimated_duration_minutes=estimated,
        related_record_ids=[],
        requestor_session_id=None,
    )

    try:
        warnings = validate_dispatch_plan(plan, outcomes)
        if warnings:
            plan["_validation_warnings"] = warnings
    except Exception as exc:
        plan["_validation_error"] = str(exc)

    plan["_dry_run"] = True
    return _result_text(plan)


# -------------------------------------------------------------------
# ENC-TSK-I38: Agent identity actions (agent.*) — ported to v4/main by ENC-TSK-J43
# -------------------------------------------------------------------


async def _agent_register(args: dict) -> list[TextContent]:
    """Mint a new ENC-SES-NNN session (agent.register)."""
    payload: Dict[str, Any] = {}
    # ENC-TSK-J43: credential_id is an optional binding to an ENC-CRED credential; it is
    # only forwarded when supplied, so omitting it is fully backward-compatible.
    # ENC-TSK-R81-0A: dry_run forwards so a dry-run gets the same fail-closed rejection.
    for key in ("agent_type_id", "runtime", "parent_session_id", "status", "credential_id", "dry_run"):
        if args.get(key) is not None:
            payload[key] = args[key]
    result = _coordination_api_request("POST", "/agents/sessions", payload=payload)
    return _result_text(result)


async def _agent_claim(args: dict) -> list[TextContent]:
    """Claim a pre-minted ENC-SES-NNN (allocated → claimed, agent.claim).

    ENC-ISS-441: the backend claim envelope now includes top-level
    "sci", "sci_issued_at", and "sci_ttl_seconds". The response body is
    returned unchanged (raw passthrough), so those fields flow to the
    caller automatically — do not reshape this response.
    """
    payload: Dict[str, Any] = {"session_id": args["session_id"]}
    if args.get("expected_agent_type_id"):
        payload["expected_agent_type_id"] = args["expected_agent_type_id"]
    result = _coordination_api_request("POST", "/agents/sessions/claim", payload=payload)
    return _result_text(result)


async def _agent_list(args: dict) -> list[TextContent]:
    """List live sessions from the ENC-SES directory (agent.list)."""
    query: Dict[str, Any] = {}
    if args.get("status"):
        query["status"] = args["status"]
    if args.get("agent_type_id"):
        query["agent_type_id"] = args["agent_type_id"]
    result = _coordination_api_request("GET", "/agents/sessions", query=query or None)
    return _result_text(result)


async def _agent_retire(args: dict) -> list[TextContent]:
    """Retire an ENC-SES-NNN session (append-only, agent.retire)."""
    session_id = urllib.parse.quote(str(args["session_id"]), safe="")
    payload = {"sci": args["sci"]} if args.get("sci") else None  # ENC-TSK-U28-0P
    result = _coordination_api_request("POST", f"/agents/sessions/{session_id}/retire", payload=payload)
    return _result_text(result)


async def _agent_checkout_release_backfill(args: dict) -> list[TextContent]:
    """Release task checkouts held by already-retired ENC-SES sessions."""
    payload: Dict[str, Any] = {}
    if args.get("dry_run") is not None:
        payload["dry_run"] = bool(args["dry_run"])
    if args.get("session_ids") is not None:
        payload["session_ids"] = args["session_ids"]
    result = _coordination_api_request(
        "POST", "/agents/sessions/checkout-release-backfill", payload=payload
    )
    return _result_text(result)


async def _agent_type_list(args: dict) -> list[TextContent]:
    """List entries in the ENC-AGT agent-type directory (agent.type.list)."""
    query: Dict[str, Any] = {}
    if args.get("status"):
        query["status"] = args["status"]
    result = _coordination_api_request("GET", "/agents/types", query=query or None)
    return _result_text(result)


async def _agent_type_register(args: dict) -> list[TextContent]:
    """Idempotently register an agent type in the ENC-AGT directory (agent.type.register)."""
    payload: Dict[str, Any] = {}
    for key in ("surface", "model", "cost_tier"):
        if args.get(key) is not None:
            payload[key] = args[key]
    result = _coordination_api_request("POST", "/agents/types", payload=payload)
    return _result_text(result)


# -------------------------------------------------------------------
# GitHub integration (ENC-FTR-021 Phase 2)
# -------------------------------------------------------------------


async def _github_create_issue(args: dict) -> list[TextContent]:
    """Create a GitHub issue via the GitHub integration Lambda."""
    owner = str(args.get("owner", "")).strip()
    repo = str(args.get("repo", "")).strip()
    title = str(args.get("title", "")).strip()

    if not owner or not repo or not title:
        return _result_text(_error_payload(
            "INVALID_INPUT",
            "Fields 'owner', 'repo', and 'title' are required.",
        ))

    payload: Dict[str, Any] = {
        "owner": owner,
        "repo": repo,
        "title": title,
    }
    body = str(args.get("body", "")).strip()
    if body:
        payload["body"] = body
    labels = args.get("labels")
    if labels and isinstance(labels, list):
        payload["labels"] = [str(l).strip() for l in labels if str(l).strip()]
    record_id = str(args.get("record_id", "")).strip()
    if record_id:
        payload["record_id"] = record_id
    project_id = str(args.get("project_id", "")).strip()
    if project_id:
        payload["project_id"] = project_id

    resp = _github_api_request("POST", "/issues", payload=payload)
    return _result_text(resp)


async def _github_projects_sync(args: dict) -> list[TextContent]:
    """Sync a GitHub issue to a Projects v2 board."""
    project_id = str(args.get("project_id", "")).strip()
    if not project_id:
        return _result_text(_error_payload(
            "INVALID_INPUT", "Field 'project_id' (Projects v2 node ID) is required.",
        ))

    payload: Dict[str, Any] = {"project_id": project_id}

    owner = str(args.get("owner", "")).strip()
    if owner:
        payload["owner"] = owner
    repo = str(args.get("repo", "")).strip()
    if repo:
        payload["repo"] = repo
    issue_number = args.get("issue_number")
    if issue_number is not None:
        payload["issue_number"] = int(issue_number)
    issue_url = str(args.get("issue_url", "")).strip()
    if issue_url:
        payload["issue_url"] = issue_url
    status = str(args.get("status", "")).strip()
    if status:
        payload["status"] = status
    priority = str(args.get("priority", "")).strip()
    if priority:
        payload["priority"] = priority

    resp = _github_api_request("POST", "/projects/sync", payload=payload)
    return _result_text(resp)


async def _github_projects_list(args: dict) -> list[TextContent]:
    """List GitHub Projects v2 for an organization."""
    params = []
    org = str(args.get("org", "")).strip()
    if org:
        params.append(f"org={org}")
    if args.get("include_closed"):
        params.append("include_closed=true")

    path = "/projects"
    if params:
        path += "?" + "&".join(params)

    resp = _github_api_request("GET", path)
    return _result_text(resp)


# -------------------------------------------------------------------
# Checkout Service Handlers (ENC-FTR-037)
# -------------------------------------------------------------------


async def _checkout_task(args: dict) -> list[TextContent]:
    """checkout_task — Check out a task and advance to in-progress."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = args["record_id"]
    active_agent_session_id = (args.get("active_agent_session_id") or "").strip()
    if not active_agent_session_id:
        return _result_text({"error": "active_agent_session_id is required"})

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type not in ("task", "plan"):
        return _result_text({"error": f"checkout only applies to tasks and plans, not {record_type}"})

    payload: Dict[str, Any] = {
        "active_agent_session_id": active_agent_session_id,
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("coordination_request_id"):
        payload["coordination_request_id"] = args["coordination_request_id"]
    # ENC-ISS-441: strip-and-forward the Session Claim ID; never validated here.
    # Only set when non-empty so requests stay byte-identical for grandfathered
    # sessions that don't pass it.
    sci = (args.get("sci") or "").strip()
    if sci:
        payload["sci"] = sci

    resp = _checkout_api_request("POST", f"/{project_id}/{record_type}/{rid}/checkout", payload=payload)
    if isinstance(resp, dict) and resp.get("success"):
        await _sync_dynamic_toolset_on_checkout(record_id, resp)
    return _result_text(resp)


async def _release_task(args: dict) -> list[TextContent]:
    """release_task — Release the checkout on a task."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = args["record_id"]
    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    payload: Dict[str, Any] = {"governance_hash": args.get("governance_hash", "")}
    if args.get("provider"):
        payload["provider"] = args["provider"]
    if args.get("sci"):
        payload["sci"] = args["sci"]  # ENC-TSK-U28-0P: a task is released with the claim of the releasing session
    if args.get("checkin_summary"):
        payload["checkin_summary"] = args["checkin_summary"]

    resp = _checkout_api_request("DELETE", f"/{project_id}/{record_type}/{rid}/checkout", payload=payload)
    if isinstance(resp, dict) and resp.get("success"):
        await _sync_dynamic_toolset_on_task_release(record_id)
    return _result_text(resp)


async def _checkout_recover(args: dict) -> list[TextContent]:
    """checkout_recover -- clear a checkout stuck behind a dead session (ENC-TSK-T66-0P; the route is ENC-TSK-O37).

    A thin client of POST .../task/{id}/recover. Every rule is the checkout service's: the caller is a live agent
    session with a valid Session Claim ID; only a verifiably ended holder's checkout is cleared; a live holder is
    refused with 409."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = args["record_id"]
    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})
    if record_type != "task":
        return _result_text({"error": f"checkout.recover only applies to tasks, not {record_type}"})

    provider = (args.get("provider") or "").strip()
    sci = (args.get("sci") or "").strip()
    if not provider or not sci:
        return _result_text({
            "error": "provider (your own ENC-SES id) and sci (your Session Claim ID) are required for checkout.recover",
            "required_fields": ["provider", "sci"],
        })
    payload: Dict[str, Any] = {
        "provider": provider,
        "sci": sci,
        "governance_hash": args.get("governance_hash", ""),
    }
    resp = _checkout_api_request("POST", f"/{project_id}/{record_type}/{rid}/recover", payload=payload)
    return _result_text(resp)


async def _web_verify(args: dict) -> list[TextContent]:
    """web_verify -- web_deploy_evidence for a task that deploys a site (ENC-TSK-T66-0S, lane D gap G2).

    A thin client of POST .../task/{id}/web_verify. Every rule is the checkout service's: the caller is a live agent
    session with a valid Session Claim ID that holds the checkout, the host is registered on the task's own components,
    the address must be publicly routable, and only url, http_status and checked_at come back."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    try:
        project_id, record_type, rid = _parse_record_id(args["record_id"])
    except ValueError as exc:
        return _result_text({"error": str(exc)})
    if record_type != "task":
        return _result_text({"error": f"web.verify only applies to tasks, not {record_type}"})

    provider = (args.get("provider") or "").strip()
    sci = (args.get("sci") or "").strip()
    url = args.get("url")
    missing = [n for n, v in (("provider", provider), ("sci", sci), ("url", url if isinstance(url, str) and url.strip() else "")) if not v]
    if missing:
        return _result_text({
            "error": "provider (your own ENC-SES id), sci (your Session Claim ID) and url are required for web.verify",
            "required_fields": missing,
        })
    payload: Dict[str, Any] = {
        "provider": provider,
        "sci": sci,
        "url": url,
        "governance_hash": args.get("governance_hash", ""),
    }
    resp = _checkout_api_request("POST", f"/{project_id}/{record_type}/{rid}/web_verify", payload=payload)
    return _result_text(resp)


async def _advance_task_status(args: dict) -> list[TextContent]:
    """advance_task_status — Advance a task's lifecycle status via the checkout service."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = args["record_id"]
    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type not in ("task", "plan"):
        return _result_text({"error": f"advance_task_status only applies to tasks and plans, not {record_type}"})

    # ENC-ISS-266: checkout-service /advance endpoint requires active_agent_session_id
    # in the request body for ownership-match enforcement. Mirror the pattern in
    # _checkout_task above.
    payload: Dict[str, Any] = {
        "active_agent_session_id": (args.get("active_agent_session_id") or "").strip(),
        "target_status": args["target_status"],
        "provider": args.get("provider", ""),
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("transition_evidence"):
        payload["transition_evidence"] = args["transition_evidence"]
    if args.get("pr_id") is not None:
        payload["pr_id"] = args["pr_id"]
    if args.get("merged_at"):
        payload["merged_at"] = args["merged_at"]
    if args.get("coordination_request_id"):
        payload["coordination_request_id"] = args["coordination_request_id"]
    if args.get("live_validation_evidence"):
        payload["live_validation_evidence"] = args["live_validation_evidence"]
    # ENC-ISS-441: strip-and-forward the Session Claim ID; never validated here.
    # Only set when non-empty (grandfathered sessions omit it).
    sci = (args.get("sci") or "").strip()
    if sci:
        payload["sci"] = sci

    resp = _checkout_api_request("POST", f"/{project_id}/{record_type}/{rid}/advance", payload=payload)
    if (
        isinstance(resp, dict)
        and resp.get("success")
        and str(args.get("target_status") or "").strip().lower() == "closed"
    ):
        await _sync_dynamic_toolset_on_task_release(record_id)
    return _result_text(resp)


async def _append_worklog(args: dict) -> list[TextContent]:
    """append_worklog — Append a worklog to a checked-out task via checkout service."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = args["record_id"]
    description = (args.get("description") or "").strip()
    if not description:
        return _result_text({"error": "description is required"})

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type != "task":
        return _result_text({
            "error": (
                f"append_worklog is for tasks only. For {record_type} records, use tracker_log directly."
            )
        })

    # ENC-ISS-266: /log endpoint does not yet require active_agent_session_id, but forward
    # it defensively to stay consistent with /checkout and /advance pattern. If the
    # checkout-service tightens validation on /log later, this handler stays functional.
    payload: Dict[str, Any] = {
        "active_agent_session_id": (args.get("active_agent_session_id") or "").strip(),
        "description": description,
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("provider"):
        payload["provider"] = args["provider"]
    if args.get("coordination_request_id"):
        payload["coordination_request_id"] = args["coordination_request_id"]
    # ENC-ISS-441: strip-and-forward the Session Claim ID; never validated here.
    # Only set when non-empty (grandfathered sessions omit it).
    sci = (args.get("sci") or "").strip()
    if sci:
        payload["sci"] = sci

    resp = _checkout_api_request("POST", f"/{project_id}/{record_type}/{rid}/log", payload=payload)
    return _result_text(resp)


async def _validate_commit_complete(args: dict) -> list[TextContent]:
    """validate_commit_complete — Validate a CCI token issued by the checkout service."""
    cci_id = (args.get("cci_id") or "").strip()
    if not cci_id:
        return _result_text({"error": "cci_id is required"})

    resp = _checkout_api_request("GET", f"/validate/commit-complete/{cci_id}")
    return _result_text(resp)


# -------------------------------------------------------------------
# ENC-FTR-058 / ENC-TSK-A97: Plan objectives status handler
# -------------------------------------------------------------------


async def _plan_objectives_status(args: dict) -> list[TextContent]:
    """Return the completion status of all objectives in a plan's objectives_set."""
    record_id = args.get("record_id", "")
    if not record_id:
        return _result_text({"error": "record_id is required (plan ID)"})

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type != "plan":
        return _result_text({"error": f"record_id must be a plan, got {record_type}"})

    # Fetch the plan record
    plan_resp = _tracker_api_request("GET", f"/{project_id}/plan/{rid}")
    if isinstance(plan_resp, dict) and plan_resp.get("error"):
        return _result_text(plan_resp)
    plan = plan_resp.get("record", plan_resp) if isinstance(plan_resp, dict) else plan_resp

    objectives_set = plan.get("objectives_set", []) or []
    if not objectives_set:
        return _result_text({
            "plan_id": record_id,
            "status": plan.get("status", ""),
            "objectives": [],
            "summary": {"total": 0, "closed": 0, "open": 0, "progress_pct": 0},
        })

    # Resolve each objective's current status
    terminal_statuses = {"closed", "completed", "complete", "archived", "deprecated", "production"}
    objectives = []
    for obj_id in objectives_set:
        try:
            obj_proj, obj_type, obj_rid = _parse_record_id(obj_id)
            obj_resp = _tracker_api_request("GET", f"/{obj_proj}/{obj_type}/{obj_rid}")
            obj_record = obj_resp.get("record", obj_resp) if isinstance(obj_resp, dict) else obj_resp
            obj_status = obj_record.get("status", "unknown") if isinstance(obj_record, dict) else "unknown"
            obj_title = obj_record.get("title", obj_id) if isinstance(obj_record, dict) else obj_id
        except (ValueError, Exception):
            obj_status = "unknown"
            obj_title = obj_id
        objectives.append({"id": obj_id, "title": obj_title, "status": obj_status})

    closed_count = sum(1 for o in objectives if o["status"] in terminal_statuses)
    total = len(objectives)

    return _result_text({
        "plan_id": record_id,
        "status": plan.get("status", ""),
        "objectives": objectives,
        "summary": {
            "total": total,
            "closed": closed_count,
            "open": total - closed_count,
            "progress_pct": round((closed_count / total) * 100) if total > 0 else 0,
        },
    })


# ENC-TSK-B70: plan.add_objective — append a task to a plan's objectives_set
async def _plan_add_objective(args: dict) -> list[TextContent]:
    """Append a task ID to a plan's objectives_set (read-merge-write via tracker PATCH)."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = str(args.get("record_id") or "").strip()
    objective_task_id = str(args.get("objective_task_id") or "").strip()
    if not record_id:
        return _result_text({"error": "record_id is required (plan ID)"})
    if not objective_task_id:
        return _result_text({"error": "objective_task_id is required (task ID to add as objective)"})

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type != "plan":
        return _result_text({"error": f"record_id must be a plan, got {record_type}"})

    # Validate objective_task_id looks like a valid record ID
    try:
        _parse_record_id(objective_task_id)
    except ValueError as exc:
        return _result_text({"error": f"Invalid objective_task_id: {exc}"})

    # Read current plan to get existing objectives_set
    plan_resp = _tracker_api_request("GET", f"/{project_id}/plan/{rid}")
    if isinstance(plan_resp, dict) and plan_resp.get("error"):
        return _result_text(plan_resp)
    plan = plan_resp.get("record", plan_resp) if isinstance(plan_resp, dict) else plan_resp

    current_objectives = plan.get("objectives_set", []) or []
    if not isinstance(current_objectives, list):
        current_objectives = []

    # Idempotent: skip if already present
    if objective_task_id in current_objectives:
        return _result_text({
            "success": True,
            "record_id": record_id,
            "objective_task_id": objective_task_id,
            "action": "already_present",
            "objectives_set": current_objectives,
        })

    # Append and write back via tracker PATCH (append-only enforcement in Lambda)
    updated_objectives = current_objectives + [objective_task_id]
    patch_payload: Dict[str, Any] = {
        "field": "objectives_set",
        "value": updated_objectives,
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("provider"):
        patch_payload["provider"] = args["provider"]

    patch_resp = _tracker_api_request("PATCH", f"/{project_id}/plan/{rid}", payload=patch_payload)
    if isinstance(patch_resp, dict) and patch_resp.get("error"):
        return _result_text(patch_resp)

    return _result_text({
        "success": True,
        "record_id": record_id,
        "objective_task_id": objective_task_id,
        "action": "added",
        "objectives_set": updated_objectives,
    })


# ENC-TSK-C09: Dedicated plan checkout handler — routes to checkout service plan endpoint
async def _plan_checkout(args: dict) -> list[TextContent]:
    """plan_checkout — Check out a plan via the checkout service."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = str(args.get("record_id") or "").strip()
    if not record_id:
        return _result_text({"error": "record_id is required (plan ID)"})

    active_agent_session_id = (args.get("active_agent_session_id") or "").strip()
    if not active_agent_session_id:
        return _result_text({"error": "active_agent_session_id is required"})

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type != "plan":
        return _result_text({"error": f"plan.checkout requires a plan record_id, got {record_type}"})

    payload: Dict[str, Any] = {
        "active_agent_session_id": active_agent_session_id,
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("coordination_request_id"):
        payload["coordination_request_id"] = args["coordination_request_id"]
    # ENC-ISS-441: strip-and-forward the Session Claim ID; never validated here.
    # Only set when non-empty (grandfathered sessions omit it).
    sci = (args.get("sci") or "").strip()
    if sci:
        payload["sci"] = sci

    resp = _checkout_api_request("POST", f"/{project_id}/plan/{rid}/checkout", payload=payload)
    return _result_text(resp)


# ENC-TSK-C09: Dedicated plan advance handler — routes to checkout service plan endpoint
async def _plan_advance(args: dict) -> list[TextContent]:
    """plan_advance — Advance a plan's lifecycle status via the checkout service."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = str(args.get("record_id") or "").strip()
    if not record_id:
        return _result_text({"error": "record_id is required (plan ID)"})

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type != "plan":
        return _result_text({"error": f"plan.advance requires a plan record_id, got {record_type}"})

    # ENC-ISS-266: checkout-service /advance endpoint requires active_agent_session_id
    # in the request body for ownership-match enforcement.
    payload: Dict[str, Any] = {
        "active_agent_session_id": (args.get("active_agent_session_id") or "").strip(),
        "target_status": args.get("target_status", ""),
        "provider": args.get("provider", ""),
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("transition_evidence"):
        payload["transition_evidence"] = args["transition_evidence"]
    # ENC-ISS-441: strip-and-forward the Session Claim ID; never validated here.
    # Only set when non-empty (grandfathered sessions omit it).
    sci = (args.get("sci") or "").strip()
    if sci:
        payload["sci"] = sci

    resp = _checkout_api_request("POST", f"/{project_id}/plan/{rid}/advance", payload=payload)
    return _result_text(resp)


# ENC-TSK-C09: plan.remove_objective — remove a task from a plan's objectives_set
async def _plan_remove_objective(args: dict) -> list[TextContent]:
    """Remove a task ID from a plan's objectives_set. Cannot remove closed objectives."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = str(args.get("record_id") or "").strip()
    objective_task_id = str(args.get("objective_task_id") or "").strip()
    if not record_id:
        return _result_text({"error": "record_id is required (plan ID)"})
    if not objective_task_id:
        return _result_text({"error": "objective_task_id is required (task ID to remove)"})

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type != "plan":
        return _result_text({"error": f"plan.remove_objective requires a plan record_id, got {record_type}"})

    # Read current plan
    plan_resp = _tracker_api_request("GET", f"/{project_id}/plan/{rid}")
    if isinstance(plan_resp, dict) and plan_resp.get("error"):
        return _result_text(plan_resp)
    plan = plan_resp.get("record", plan_resp) if isinstance(plan_resp, dict) else plan_resp

    current_objectives = plan.get("objectives_set", []) or []
    if not isinstance(current_objectives, list):
        current_objectives = []

    if objective_task_id not in current_objectives:
        return _result_text({
            "error": f"Objective {objective_task_id} is not in the plan's objectives_set"
        })

    # Check if the objective task is closed — cannot remove closed objectives
    try:
        obj_proj, obj_type, obj_rid = _parse_record_id(objective_task_id)
        obj_resp = _tracker_api_request("GET", f"/{obj_proj}/{obj_type}/{obj_rid}")
        obj_record = obj_resp.get("record", obj_resp) if isinstance(obj_resp, dict) else obj_resp
        obj_status = obj_record.get("status", "unknown") if isinstance(obj_record, dict) else "unknown"
    except (ValueError, Exception):
        obj_status = "unknown"

    terminal_statuses = {"closed", "completed", "complete", "archived"}
    if obj_status.lower().strip() in terminal_statuses:
        return _result_text({
            "error": f"Cannot remove closed objective {objective_task_id} from plan "
                     f"\u2014 closed objectives are permanent evidence of completed work."
        })

    # Remove objective and write back
    updated_objectives = [o for o in current_objectives if o != objective_task_id]
    # Use tracker.set directly (not the append-only PATCH which blocks removals)
    # The tracker_mutation Lambda allows removal when the plan status permits it
    # via the objectives_set guard (status == 'incomplete' or via remove_objective action)
    patch_payload: Dict[str, Any] = {
        "field": "objectives_set",
        "value": updated_objectives,
        "governance_hash": args.get("governance_hash", ""),
        "remove_objective": True,  # Signal to tracker_mutation that this is a governed removal
    }
    if args.get("provider"):
        patch_payload["provider"] = args["provider"]

    patch_resp = _tracker_api_request("PATCH", f"/{project_id}/plan/{rid}", payload=patch_payload)
    if isinstance(patch_resp, dict) and patch_resp.get("error"):
        return _result_text(patch_resp)

    return _result_text({
        "success": True,
        "record_id": record_id,
        "objective_task_id": objective_task_id,
        "action": "removed",
        "objectives_set": updated_objectives,
    })


# ENC-TSK-C09: plan.reorder_objectives — reorder objectives_set (permutation only)
async def _plan_reorder_objectives(args: dict) -> list[TextContent]:
    """Reorder a plan's objectives_set. Must be a permutation (same elements, different order)."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = str(args.get("record_id") or "").strip()
    ordered_objective_ids = args.get("ordered_objective_ids")
    if not record_id:
        return _result_text({"error": "record_id is required (plan ID)"})
    if not isinstance(ordered_objective_ids, list) or not ordered_objective_ids:
        return _result_text({"error": "ordered_objective_ids is required (array of objective task IDs)"})

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type != "plan":
        return _result_text({"error": f"plan.reorder_objectives requires a plan record_id, got {record_type}"})

    # Read current plan
    plan_resp = _tracker_api_request("GET", f"/{project_id}/plan/{rid}")
    if isinstance(plan_resp, dict) and plan_resp.get("error"):
        return _result_text(plan_resp)
    plan = plan_resp.get("record", plan_resp) if isinstance(plan_resp, dict) else plan_resp

    current_objectives = plan.get("objectives_set", []) or []
    if not isinstance(current_objectives, list):
        current_objectives = []

    # Validate permutation: same elements, no additions or deletions
    if set(ordered_objective_ids) != set(current_objectives) or len(ordered_objective_ids) != len(current_objectives):
        return _result_text({
            "error": "ordered_objective_ids must be a permutation of the current objectives_set "
                     "(same elements, different order \u2014 no additions or deletions). "
                     f"Current: {current_objectives}. Provided: {ordered_objective_ids}."
        })

    # Write back the reordered list (same set, tracker guard passes since no removals)
    patch_payload: Dict[str, Any] = {
        "field": "objectives_set",
        "value": ordered_objective_ids,
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("provider"):
        patch_payload["provider"] = args["provider"]

    patch_resp = _tracker_api_request("PATCH", f"/{project_id}/plan/{rid}", payload=patch_payload)
    if isinstance(patch_resp, dict) and patch_resp.get("error"):
        return _result_text(patch_resp)

    return _result_text({
        "success": True,
        "record_id": record_id,
        "action": "reordered",
        "objectives_set": ordered_objective_ids,
    })


# ENC-TSK-C09: plan.replace_objectives — bulk replace objectives_set (drafted-only)
async def _plan_replace_objectives(args: dict) -> list[TextContent]:
    """Replace a plan's entire objectives_set. Only permitted when plan status is 'drafted'."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = str(args.get("record_id") or "").strip()
    objective_ids = args.get("objective_ids")
    if not record_id:
        return _result_text({"error": "record_id is required (plan ID)"})
    if not isinstance(objective_ids, list):
        return _result_text({"error": "objective_ids is required (array of objective task IDs)"})

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    if record_type != "plan":
        return _result_text({"error": f"plan.replace_objectives requires a plan record_id, got {record_type}"})

    # RISK-C08: Read plan status with ConsistentRead=True FIRST
    # The tracker API GET uses ConsistentRead by default for single-record fetches
    plan_resp = _tracker_api_request("GET", f"/{project_id}/plan/{rid}")
    if isinstance(plan_resp, dict) and plan_resp.get("error"):
        return _result_text(plan_resp)
    plan = plan_resp.get("record", plan_resp) if isinstance(plan_resp, dict) else plan_resp

    plan_status = str(plan.get("status", "")).lower().strip()
    if plan_status != "drafted":
        return _result_text({
            "error": "Bulk replacement of objectives is only permitted in drafted status. "
                     "Use plan.add_objective or plan.remove_objective to modify an active plan. "
                     f"Current plan status: {plan_status}."
        })

    # Validate each objective ID format
    for obj_id in objective_ids:
        if not isinstance(obj_id, str) or not obj_id.strip():
            return _result_text({"error": f"Each objective_id must be a non-empty string, got: {obj_id!r}"})
        try:
            _parse_record_id(obj_id.strip())
        except ValueError as exc:
            return _result_text({"error": f"Invalid objective_id '{obj_id}': {exc}"})

    clean_ids = [obj_id.strip() for obj_id in objective_ids]

    # Write the replacement set (bypass append-only guard via replace_objectives signal)
    patch_payload: Dict[str, Any] = {
        "field": "objectives_set",
        "value": clean_ids,
        "governance_hash": args.get("governance_hash", ""),
        "replace_objectives": True,  # Signal to tracker_mutation for full replacement
    }
    if args.get("provider"):
        patch_payload["provider"] = args["provider"]

    patch_resp = _tracker_api_request("PATCH", f"/{project_id}/plan/{rid}", payload=patch_payload)
    if isinstance(patch_resp, dict) and patch_resp.get("error"):
        return _result_text(patch_resp)

    return _result_text({
        "success": True,
        "record_id": record_id,
        "action": "replaced",
        "objectives_set": clean_ids,
    })


# -------------------------------------------------------------------
# ENC-FTR-052: Governed Lesson Primitive handlers
# -------------------------------------------------------------------


async def _tracker_create_lesson(args: dict) -> list[TextContent]:
    """Create a new lesson record with evidence chain validation."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    project_id = args.get("project_id", "")
    if not project_id:
        return _result_text({"error": "project_id is required"})

    payload: Dict[str, Any] = {
        "title": args.get("title", ""),
        "observation": args.get("observation", ""),
        "insight": args.get("insight", ""),
        "evidence_chain": args.get("evidence_chain", []),
        "governance_hash": args.get("governance_hash", ""),
    }
    for key in ("category", "provenance", "confidence", "analysis_reference",
                "pillar_scores", "priority", "description", "related"):
        if args.get(key) is not None:
            payload[key] = args[key]

    resp = _tracker_api_request("POST", f"/{project_id}/lesson", payload=payload)
    return _result_text(resp)


async def _tracker_extend_lesson(args: dict) -> list[TextContent]:
    """Append an extension to a lesson (append-only contextualization)."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    record_id = args.get("record_id", "")
    if not record_id:
        return _result_text({"error": "record_id is required"})

    try:
        project_id, record_type, rid = _parse_record_id(record_id)
    except ValueError as exc:
        return _result_text({"error": str(exc)})

    payload: Dict[str, Any] = {
        "content": args.get("content", ""),
        "author": args.get("author", ""),
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("evidence_ids"):
        payload["evidence_ids"] = args["evidence_ids"]
    if args.get("pillar_scores"):
        payload["pillar_scores"] = args["pillar_scores"]

    resp = _tracker_api_request("POST", f"/{project_id}/lesson/{rid}/extend", payload=payload)
    return _result_text(resp)


async def _component_get(args: dict) -> list[TextContent]:
    """Read a component, or a cprop- proposal's status (ENC-TSK-S82 AC7)."""
    cid = str(args.get("component_id") or "").strip()
    if not cid:
        return _result_text({"error": "Field 'component_id' is required."})
    return _result_text(_coordination_api_request("GET", f"/components/{urllib.parse.quote(cid, safe='')}"))


# ENC-TSK-U25-0E (BRD DOC-1CF837073748 R2.5): the ownership reads. Thin wrappers over coordination_api
# GET /components; the server owns every rule.

async def _component_list(args: dict) -> list[TextContent]:
    """component.list: the components of a project with their claims."""
    project_id = str(args.get("project_id") or "").strip()
    if not project_id:
        return _result_text({"error": "Field 'project_id' is required."})
    resp = _coordination_api_request("GET", "/components", query={"project_id": project_id})
    rows = resp.get("components") if isinstance(resp, dict) else None
    if not isinstance(rows, list):
        return _result_text(resp)
    # The route has no lifecycle_status filter, so it is applied here.
    wanted = str(args.get("lifecycle_status") or "").strip()
    items = [
        {
            "component_id": row.get("component_id"),
            "component_name": row.get("component_name"),
            "lifecycle_status": row.get("lifecycle_status"),
            "required_transition_type": row.get("required_transition_type") or row.get("transition_type"),
            "ownership_claims": row.get("ownership_claims") or [],
        }
        for row in rows
        if not wanted or row.get("lifecycle_status") == wanted
    ]
    return _result_text({"success": True, "project_id": project_id, "components": items, "count": len(items)})


async def _component_owner(args: dict) -> list[TextContent]:
    """component.owner: which component owns each path of a repository."""
    repo = str(args.get("repo") or "").strip()
    if not repo:
        return _result_text({"error": "Field 'repo' is required."})
    paths = args.get("paths") or []
    if not isinstance(paths, list):
        return _result_text({"error": "Field 'paths' must be a list of file paths."})
    path = args.get("path")
    if path and path not in paths:
        paths = [path, *paths]
    if not paths:
        return _result_text({"error": "Give 'path' or 'paths'."})
    query = {"kind": "ownership", "repo": repo, "paths": json.dumps(paths)}
    return _result_text(_coordination_api_request("GET", "/components", query=query))


async def _component_manifest(args: dict) -> list[TextContent]:
    """component.manifest: the claims, companion list and hash of one repository."""
    repo = str(args.get("repo") or "").strip()
    if not repo:
        return _result_text({"error": "Field 'repo' is required."})
    return _result_text(_coordination_api_request("GET", "/components", query={"kind": "ownership", "repo": repo}))


# ============================================================================
# ENC-FTR-154 / ENC-TSK-T49: governed pings. Thin wrappers over coordination_api
# /pings routes; the server owns validation, the condition check and the push.
# ============================================================================

def _ping_path(ping_id: str, verb: str) -> str:
    # One quoted path segment: an id cannot reach another route; the server validates the shape.
    return f"/pings/{urllib.parse.quote(ping_id, safe='')}/{verb}"


async def _ping_arm(args: dict) -> list[TextContent]:
    """ping.arm: arm a one-shot push for io. Never creates a task, escalation or gate card."""
    if not args.get("project_id") or not args.get("trigger") or not args.get("label"):
        return _result_text({"error": "project_id, trigger and label are required."})
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})
    payload: Dict[str, Any] = {
        "project_id": args.get("project_id"),
        "trigger": args.get("trigger"),
        "label": args.get("label"),
        "armed_by": args.get("armed_by") or args.get("provider") or "",
    }
    if args.get("deadline_hours") not in (None, ""):
        payload["deadline_hours"] = args.get("deadline_hours")
    if args.get("deadline_at") not in (None, ""):
        payload["deadline_at"] = args.get("deadline_at")
    return _result_text(_coordination_api_request("POST", "/pings", payload=payload))


async def _ping_fire(args: dict) -> list[TextContent]:
    """ping.fire: fire a judgment ping, citing an existing record or document id."""
    ping_id = str(args.get("ping_id") or "").strip()
    evidence_id = str(args.get("evidence_id") or "").strip()
    if not ping_id or not evidence_id:
        return _result_text({"error": "ping_id and evidence_id are required."})
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})
    payload = {"evidence_id": evidence_id, "provider": args.get("provider", "")}
    return _result_text(_coordination_api_request("POST", _ping_path(ping_id, "fire"), payload=payload))


async def _ping_cancel(args: dict) -> list[TextContent]:
    """ping.cancel: cancel an armed ping."""
    ping_id = str(args.get("ping_id") or "").strip()
    if not ping_id:
        return _result_text({"error": "ping_id is required."})
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})
    payload = {"provider": args.get("provider", "")}
    return _result_text(_coordination_api_request("POST", _ping_path(ping_id, "cancel"), payload=payload))


async def _ping_list(args: dict) -> list[TextContent]:
    """ping.list: newest first, at most 50, plus how many of io's devices have the ping type on."""
    query = {"project_id": args.get("project_id"), "state": args.get("state")}
    return _result_text(_coordination_api_request("GET", "/pings", query=query))


# ============================================================================
# ENC-FTR-155 / ENC-TSK-T64-0E: the code read surface (BRD DOC-DAA271DB76AF 5.3).
# code.repos, code.tree, code.get and code.search under the search tool. The logic is in
# mcp_server/code_read.py; these are the transports: the snapshot route of github_integration
# (internal key), the read function (boto3 invoke) and the registry route of coordination_api.
# ============================================================================

_CODE_READ_FUNCTION_DEFAULT = "enceladus-code-read"
_code_read_lambda_clients: Dict[int, Any] = {}
_code_capabilities_cache: Dict[str, Any] = {}
_code_capabilities_executor = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="code-caps")
_CODE_CAPABILITIES_TTL_SECONDS = 300.0


def _code_read_function_name() -> str:
    configured = os.environ.get("ENCELADUS_CODE_READ_FUNCTION", "").strip()
    return configured or f"{_CODE_READ_FUNCTION_DEFAULT}{'-gamma' if _is_gamma_environment() else ''}"


def _code_snapshot_request(body: Dict[str, str], timeout: float) -> Tuple[int, Dict[str, Any]]:
    """POST /code/snapshot on the github_integration API. Raises SnapshotTimeout when it does not answer in time:
    the fill keeps running in that function, so the caller's next call finds the snapshot."""
    from mcp_server.code_read import SnapshotTimeout

    url = f"{GITHUB_API_BASE.rstrip('/')}/code/snapshot"
    headers = {"Accept": "application/json", "Content-Type": "application/json", "User-Agent": HTTP_USER_AGENT}
    if GITHUB_API_INTERNAL_API_KEY:
        headers["X-Coordination-Internal-Key"] = GITHUB_API_INTERNAL_API_KEY
    req = urllib.request.Request(url=url, method="POST", headers=headers, data=json.dumps(body).encode("utf-8"))
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            text = resp.read().decode("utf-8")
            return resp.status, (json.loads(text) if text else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {}
        if exc.code in (502, 503, 504) and not parsed:
            # An API Gateway or Lambda timeout answers with no body: the fill is still running.
            raise SnapshotTimeout() from None
        return exc.code, parsed if isinstance(parsed, dict) else {}
    except (TimeoutError, urllib.error.URLError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError) or "timed out" in str(reason).lower():
            raise SnapshotTimeout() from None
        return 502, {"success": False, "error": {"code": "UPSTREAM_GITHUB", "message": "the snapshot route was unreachable"}}


def _get_code_read_lambda_client(read_timeout: int):
    client = _code_read_lambda_clients.get(read_timeout)
    if client is None:
        if not _BOTO_AVAILABLE:
            raise RuntimeError("boto3 is not installed")
        client = boto3.client(
            "lambda",
            region_name=AWS_REGION,
            # A read: no SDK retries keep the 30 s budget honest.
            config=Config(retries={"max_attempts": 1, "mode": "standard"}, connect_timeout=3, read_timeout=read_timeout),
        )
        _code_read_lambda_clients[read_timeout] = client
    return client


def _code_read_invoke(payload: Dict[str, Any], remaining: float) -> Dict[str, Any]:
    """RequestResponse invoke of the read function. Returns its parsed answer; raises ReadUnavailable when it
    cannot be reached or is not permitted. A function that ran and failed is reported, never retried."""
    from mcp_server.code_read import ReadUnavailable

    read_timeout = max(3, min(24, int(remaining) - 1))
    kwargs: Dict[str, Any] = {
        "FunctionName": _code_read_function_name(),
        "InvocationType": "RequestResponse",
        "Payload": json.dumps(payload).encode("utf-8"),
    }
    qualifier = os.environ.get("ENCELADUS_CODE_READ_QUALIFIER", "").strip()
    if qualifier:
        kwargs["Qualifier"] = qualifier
    try:
        resp = _get_code_read_lambda_client(read_timeout).invoke(**kwargs)
    except Exception as exc:  # noqa: BLE001
        name = type(exc).__name__
        if _BOTO_AVAILABLE and isinstance(exc, ClientError):
            code = str((exc.response or {}).get("Error", {}).get("Code", ""))
            if code in ("ResourceNotFoundException", "AccessDeniedException", "AccessDenied", "TooManyRequestsException"):
                raise ReadUnavailable(code) from None
        if name in ("ReadTimeoutError", "ReadTimeout"):
            return {"success": False, "error": {"code": "READ_TIMEOUT", "message": "the read function did not answer in time."}}
        if name in ("EndpointConnectionError", "ConnectTimeoutError", "NoCredentialsError", "RuntimeError"):
            raise ReadUnavailable(name) from None
        raise
    stream = resp.get("Payload")
    raw = stream.read() if hasattr(stream, "read") else (stream or b"")
    if resp.get("FunctionError"):
        return {"success": False, "error": {"code": "INTERNAL_ERROR", "message": "the read function failed."}}
    try:
        parsed = json.loads(raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw)
    except (ValueError, UnicodeDecodeError):
        return {"success": False, "error": {"code": "INTERNAL_ERROR", "message": "the read function answered with text that is not JSON."}}
    # A function behind a URL may wrap its answer as {statusCode, body}; accept both shapes.
    if isinstance(parsed, dict) and "statusCode" in parsed and isinstance(parsed.get("body"), str):
        try:
            inner = json.loads(parsed["body"])
        except ValueError:
            inner = {}
        if isinstance(inner, dict):
            inner.setdefault("statusCode", parsed.get("statusCode"))
            return inner
    return parsed if isinstance(parsed, dict) else {}


def _code_registry_call() -> Dict[str, Any]:
    return _coordination_api_request("GET", "/code-repos")


def _code_installation_call() -> Optional[Dict[str, Any]]:
    """The repos the installation covers, by name only. None when the route is not there yet."""
    # A cold call can take several seconds (it walks every page of the installation's repositories);
    # 14 s leaves room for the registry call that runs beside it inside the 24 s deadline of code.repos.
    resp = _github_api_request("GET", "/code/installation-repos", timeout=14)
    if isinstance(resp, dict) and resp.get("success") is not False and isinstance(resp.get("repos"), list):
        return {"repos": [str(r) for r in resp["repos"]]}
    return None


def _code_read_client():
    from mcp_server.code_read import CodeReadClient

    return CodeReadClient(
        snapshot=_code_snapshot_request,
        invoke=_code_read_invoke,
        registry=_code_registry_call,
        installation=_code_installation_call,
    )


async def _code_repos(args: dict) -> list[TextContent]:
    """code.repos: every repo the installation covers with its state (readable, excluded or unclassified)."""
    passed = dict(args)  # code.repos takes no arguments: the client refuses any it is given (ENC-ISS-940)
    return _result_text(await asyncio.to_thread(lambda: _code_read_client().repos(passed)))


async def _code_tree(args: dict) -> list[TextContent]:
    """code.tree: names, types and sizes under a path at a ref's commit."""
    # The whole argument dict goes to the client, which refuses every name the action does not accept
    # (ENC-ISS-940); a handler that picked known names would drop the rest without a word.
    passed = dict(args)
    return _result_text(await asyncio.to_thread(lambda: _code_read_client().read("code.tree", passed)))


async def _code_get(args: dict) -> list[TextContent]:
    """code.get: a line range of one file at a ref's commit (at most 400 lines or 64 KB)."""
    # The whole argument dict goes to the client, which refuses every name the action does not accept
    # (ENC-ISS-940); a handler that picked known names would drop the rest without a word.
    passed = dict(args)
    return _result_text(await asyncio.to_thread(lambda: _code_read_client().read("code.get", passed)))


async def _code_search(args: dict) -> list[TextContent]:
    """code.search: matches for a literal or regex pattern at a ref's commit."""
    # The whole argument dict goes to the client, which refuses every name the action does not accept
    # (ENC-ISS-940); a handler that picked known names would drop the rest without a word.
    passed = dict(args)
    return _result_text(await asyncio.to_thread(lambda: _code_read_client().read("code.search", passed)))


# ============================================================================
# ENC-FTR-156 / ENC-TSK-T65-0B: the pull request desk reads (BRD DOC-DAA271DB76AF 5.4).
# github.pr.status, github.pr.list, github.ci.failure and github.deploy.status under the search tool.
# The logic is in mcp_server/desk_read.py; this is the transport: one GET on the github_integration API
# with the internal key the server already holds. That function mints the one narrowed token; none comes back.
# ============================================================================

def _desk_read_request(path: str, query: Dict[str, str], timeout: float, *, base: str = "", key: str = "") -> Tuple[int, Dict[str, Any]]:
    """GET /api/v1/github<path>?<query>, or the same on another service (``base`` and its ``key``). Raises SnapshotTimeout
    when it does not answer in time."""
    from mcp_server.code_read import SnapshotTimeout

    url = f"{(base or GITHUB_API_BASE).rstrip('/')}{path}?{urllib.parse.urlencode(query)}"
    headers = {"Accept": "application/json", "User-Agent": HTTP_USER_AGENT}
    key = key if base else GITHUB_API_INTERNAL_API_KEY
    if key:
        headers["X-Coordination-Internal-Key"] = key
    req = urllib.request.Request(url=url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            text = resp.read().decode("utf-8")
            return resp.status, (json.loads(text) if text else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {}
        if exc.code in (502, 503, 504) and not parsed:
            raise SnapshotTimeout() from None  # a gateway or function timeout answers with no body
        return exc.code, parsed if isinstance(parsed, dict) else {}
    except (TimeoutError, urllib.error.URLError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError) or "timed out" in str(reason).lower():
            raise SnapshotTimeout() from None
        return 502, {"success": False, "error": {"code": "UPSTREAM_GITHUB", "message": "the desk route was unreachable"}}


def _desk_read_client():
    from mcp_server.desk_read import DeskReadClient

    return DeskReadClient(fetch=_desk_read_request)


async def _github_pr_status(args: dict) -> list[TextContent]:
    """github.pr.status: state, base, head, mergeable and one line per Actions run on the head commit."""
    passed = dict(args)  # the whole dict: the client refuses every name the action does not accept (ENC-ISS-940)
    return _result_text(await asyncio.to_thread(lambda: _desk_read_client().read("github.pr.status", passed)))


async def _github_pr_list(args: dict) -> list[TextContent]:
    """github.pr.list: open pull requests with head, base and linked task."""
    passed = dict(args)
    return _result_text(await asyncio.to_thread(lambda: _desk_read_client().read("github.pr.list", passed)))


async def _github_ci_failure(args: dict) -> list[TextContent]:
    """github.ci.failure: failing job, failing step, the tail of its log (6 KB at most) and annotations."""
    passed = dict(args)
    return _result_text(await asyncio.to_thread(lambda: _desk_read_client().read("github.ci.failure", passed)))


async def _github_deploy_status(args: dict) -> list[TextContent]:
    """github.deploy.status: recent deploy runs for a ref with conclusion and run link."""
    passed = dict(args)
    return _result_text(await asyncio.to_thread(lambda: _desk_read_client().read("github.deploy.status", passed)))


# ============================================================================
# ENC-FTR-156 / ENC-TSK-T66-0C: the pull request desk writes (BRD DOC-DAA271DB76AF 5.5).
# github.pr.open, github.pr.merge and github.pr.update_branch under the execute tool.
# The logic is in mcp_server/desk_write.py; this is the transport: one POST on the checkout-service API with the
# internal key the server already holds. The route checks the caller, the registry, the lease and the checks, and
# mints the one narrowed write token; none comes back, and no title or body.
# ============================================================================

def _desk_write_request(path: str, payload: Dict[str, Any], timeout: float) -> Tuple[int, Dict[str, Any]]:
    """POST /api/v1/checkout<path>, once. Raises WriteOutcomeUnknown when the request was sent and no answer came.

    A merge must never be sent twice by this layer, so there is no retry and no fallback to another route: the only
    second attempt is with the next internal key, and only after an answer that is plainly an authentication refusal
    (a 401 or 403 that is not the desk's own: the desk's answers carry a ``verb``)."""
    from mcp_server.desk_write import WriteOutcomeUnknown

    url = f"{CHECKOUT_SERVICE_API_BASE.rstrip('/')}{path}"
    headers: Dict[str, str] = {"Accept": "application/json", "User-Agent": HTTP_USER_AGENT, "Content-Type": "application/json"}
    payload = _with_correlation(headers, payload, "POST") or payload
    body = json.dumps(payload).encode("utf-8")
    keys = [str(c or "").strip() for c in (
        TRACKER_API_INTERNAL_API_KEY, *TRACKER_API_INTERNAL_API_KEYS, *COMMON_INTERNAL_API_KEYS, "",
    )]
    seen: set = set()
    refusals: List[Tuple[int, Dict[str, Any]]] = []
    for key in keys:
        if key in seen:
            continue
        seen.add(key)
        attempt = dict(headers)
        if key:
            attempt["X-Coordination-Internal-Key"] = key
        req = urllib.request.Request(url=url, method="POST", headers=attempt, data=body)
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
                try:
                    parsed_ok = json.loads(resp.read().decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    parsed_ok = {}  # a 2xx that cannot be read: the client answers WRITE_OUTCOME_UNKNOWN
                return resp.status, (parsed_ok if isinstance(parsed_ok, dict) else {})
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read().decode("utf-8") if hasattr(exc, "read") else ""
                parsed = json.loads(raw) if raw else {}
            except (ValueError, UnicodeDecodeError):
                parsed = {}
            parsed = parsed if isinstance(parsed, dict) else {}
            desk_answer = "verb" in parsed or "verb" in (parsed.get("error_envelope") or {}).get("details", {})
            if not desk_answer and _key_not_accepted(exc.code, parsed):
                refusals.append((exc.code, parsed))  # the key was not accepted and nothing ran
                if key:
                    continue  # the next key may be the right one
                return _best_refusal(refusals)  # the keyless attempt is last: the most informative answer wins
            return exc.code, parsed  # the service's own answer, final
        except (TimeoutError, urllib.error.URLError, ConnectionError, OSError, http.client.HTTPException) as exc:
            # The request left. Whether it ran is not known, so it is never repeated here.
            raise WriteOutcomeUnknown() from exc
        finally:
            _note_invoke((time.perf_counter() - t0) * 1000)
    if refusals:
        return _best_refusal(refusals)
    return 403, {"success": False, "error": {"code": "PERMISSION_DENIED", "message": "the desk write route did not accept the server's credential"}}


def _desk_write_client():
    from mcp_server.desk_write import DeskWriteClient

    return DeskWriteClient(post=_desk_write_request, parse_record_id=_parse_record_id)


async def _desk_write(action: str, args: dict) -> list[TextContent]:
    passed = dict(args)  # the whole dict: the client refuses every name the action does not accept (ENC-ISS-940)
    # Always checked, here as well as at the dispatcher: the route advances the task after it opens the pull request,
    # and a stale or missing hash must stop the call before anything is written.
    governance_error = _require_governance_hash_envelope(passed)
    if governance_error:
        return _result_text(governance_error)
    return _result_text(await asyncio.to_thread(lambda: _desk_write_client().write(action, passed)))


async def _github_pr_open(args: dict) -> list[TextContent]:
    """github.pr.open: open the committed task's pull request with its CCI and advance the task to pr."""
    return await _desk_write("github.pr.open", args)


async def _github_pr_merge(args: dict) -> list[TextContent]:
    """github.pr.merge: merge commit, branch kept; never retried automatically."""
    return await _desk_write("github.pr.merge", args)


async def _github_pr_update_branch(args: dict) -> list[TextContent]:
    """github.pr.update_branch: bring the head up to date with its base when there is no conflict."""
    return await _desk_write("github.pr.update_branch", args)


async def _github_commit_create(args: dict) -> list[TextContent]:
    """github.commit.create (ENC-TSK-T66-0O): commit files, or the inverse of one commit, to an agent/* branch; never forced."""
    return await _desk_write("github.commit.create", args)
async def _github_run_jobs(args: dict) -> list[TextContent]:
    """github.run.jobs: every job of a run (or one job) with the fields deploy-success validates; no log text."""
    passed = dict(args)
    return _result_text(await asyncio.to_thread(lambda: _desk_read_client().read("github.run.jobs", passed)))


async def _github_deploy_lambda(args: dict) -> list[TextContent]:
    """github.deploy.lambda (ENC-TSK-T66-0P): the Lambda deploy evidence of a Gen2 deploy job, read from its log."""
    passed = dict(args)
    return _result_text(await asyncio.to_thread(lambda: _desk_read_client().read("github.deploy.lambda", passed)))


async def _github_run_list(args: dict) -> list[TextContent]:
    """github.run.list: the Actions runs of a branch or a bare commit, optionally one workflow file."""
    passed = dict(args)
    return _result_text(await asyncio.to_thread(lambda: _desk_read_client().read("github.run.list", passed)))


# ENC-TSK-V53 (ENC-PLN-118): trains, several tasks on one pull request. The logic is in mcp_server/desk_train.py; the writes use
# the pull request verbs' transport, the read is one GET on the checkout-service API.
async def _github_train_status(args: dict) -> list[TextContent]:
    """github.train.status: the seat, the queue and the train of one repository."""
    from mcp_server.desk_train import TrainReadClient

    def fetch(path: str, query: Dict[str, str], timeout: float) -> Tuple[int, Dict[str, Any]]:
        key = next((k for k in (TRACKER_API_INTERNAL_API_KEY, *TRACKER_API_INTERNAL_API_KEYS, *COMMON_INTERNAL_API_KEYS) if k), "")
        return _desk_read_request(path, query, timeout, base=CHECKOUT_SERVICE_API_BASE, key=key)

    passed = dict(args)
    return _result_text(await asyncio.to_thread(lambda: TrainReadClient(fetch=fetch).read(passed)))


async def _train_write(action: str, args: dict) -> list[TextContent]:
    from mcp_server.desk_train import TrainWriteClient

    passed = dict(args)  # the whole dict: the client refuses every name the action does not accept (ENC-ISS-940)
    governance_error = _require_governance_hash_envelope(passed)
    if governance_error:
        return _result_text(governance_error)
    client = TrainWriteClient(post=_desk_write_request, parse_record_id=_parse_record_id)
    return _result_text(await asyncio.to_thread(lambda: client.write(action, passed)))


async def _github_train_board(args: dict) -> list[TextContent]:
    """github.train.board: put a committed task in the queue of its repository."""
    return await _train_write("github.train.board", args)


async def _github_train_leave(args: dict) -> list[TextContent]:
    """github.train.leave: take a task out of the queue again."""
    return await _train_write("github.train.leave", args)


async def _github_train_seat(args: dict) -> list[TextContent]:
    """github.train.seat: take, give or give up the conductor's seat."""
    return await _train_write("github.train.seat", args)


async def _github_train_depart(args: dict) -> list[TextContent]:
    """github.train.depart: build the next train and open its pull request."""
    return await _train_write("github.train.depart", args)


async def _github_train_drop(args: dict) -> list[TextContent]:
    """github.train.drop: drop lanes from a train, bisect, rebuild, re-run once or abandon it."""
    return await _train_write("github.train.drop", args)


async def _github_train_merge(args: dict) -> list[TextContent]:
    """github.train.merge: merge the train's pull request on io's word and move each of its tasks."""
    return await _train_write("github.train.merge", args)


# ENC-TSK-T66-0R: the Actions run desk writes (github.run.rerun, github.run.start, github.run.dispatch). The logic is in
# mcp_server/desk_runs.py; the transport is the pull request verbs' own (one POST on the checkout-service API, never retried).
def _run_write_client():
    from mcp_server.desk_runs import RunWriteClient

    return RunWriteClient(post=_desk_write_request, parse_record_id=_parse_record_id)


async def _run_write(action: str, args: dict) -> list[TextContent]:
    passed = dict(args)  # the whole dict: the client refuses every name the action does not accept (ENC-ISS-940)
    governance_error = _require_governance_hash_envelope(passed)
    if governance_error:
        return _result_text(governance_error)
    return _result_text(await asyncio.to_thread(lambda: _run_write_client().write(action, passed)))


async def _github_run_rerun(args: dict) -> list[TextContent]:
    """github.run.rerun: re-run a finished run (its failed jobs by default); never retried automatically."""
    return await _run_write("github.run.rerun", args)


async def _github_run_start(args: dict) -> list[TextContent]:
    """github.run.start: start a run GitHub holds as action_required. Never an Environment approval."""
    return await _run_write("github.run.start", args)


async def _github_run_dispatch(args: dict) -> list[TextContent]:
    """github.run.dispatch: start a workflow_dispatch workflow on a ref; returns the run it started when it can be found."""
    return await _run_write("github.run.dispatch", args)


async def _github_pr_update(args: dict) -> list[TextContent]:
    """github.pr.update: the title and description of the task's own open pull request (ENC-TSK-T66-0Q)."""
    return await _desk_write("github.pr.update", args)


async def _github_pr_close(args: dict) -> list[TextContent]:
    """github.pr.close: close the task's own pull request; its branch is kept (ENC-TSK-T66-0Q)."""
    return await _desk_write("github.pr.close", args)


async def _github_pr_ready(args: dict) -> list[TextContent]:
    """github.pr.ready: take a draft pull request out of draft (ENC-TSK-U07)."""
    return await _desk_write("github.pr.ready", args)


async def _github_pr_label(args: dict) -> list[TextContent]:
    """github.pr.label: add or remove cost-approved or cost-approved-prod, on io's word only (ENC-TSK-U07)."""
    return await _desk_write("github.pr.label", args)


async def _github_pr_reopen(args: dict) -> list[TextContent]:
    """github.pr.reopen: reopen the task's own closed, unmerged pull request (ENC-TSK-T66-0Q)."""
    return await _desk_write("github.pr.reopen", args)


def _code_unclassified_count() -> Optional[int]:
    """Unclassified repos from code.repos' own count, or None when the installation list is not available."""
    summary = _code_read_client().repos()
    counts = summary.get("counts") if isinstance(summary, dict) else None
    value = counts.get("unclassified") if isinstance(counts, dict) else None
    return value if isinstance(value, int) else None


def _code_capabilities() -> Dict[str, Any]:
    """code_capabilities for connection health: the actions present, the unclassified repo count and the
    rule block version. The count is cached per container for 5 minutes. Health waits at most 2.5 s for it;
    a slower answer is reported as None (unknown) and lands in the cache for the next call."""
    import concurrent.futures

    now = time.monotonic()
    try:
        from tool_defer_loading import GITHUB_RULE_BLOCK_VERSION as rule_block_version
    except Exception:  # noqa: BLE001
        rule_block_version = None
    count: Optional[int] = None
    if now < _code_capabilities_cache.get("expires", 0.0):
        count = _code_capabilities_cache.get("count")
    else:
        pending = _code_capabilities_cache.get("future")
        if pending is None or pending.done():
            pending = _code_capabilities_executor.submit(_code_unclassified_count)
            _code_capabilities_cache["future"] = pending

            def _store(fut: Any) -> None:
                try:
                    _code_capabilities_cache["count"] = fut.result()
                except Exception:  # noqa: BLE001
                    _code_capabilities_cache["count"] = None
                _code_capabilities_cache["expires"] = time.monotonic() + _CODE_CAPABILITIES_TTL_SECONDS

            pending.add_done_callback(_store)
        try:
            count = pending.result(timeout=2.5)
        except (concurrent.futures.TimeoutError, Exception):  # noqa: BLE001 - never fail health on this block
            count = None
    return {
        "actions": sorted(a for a in _SEARCH_ACTIONS if a.startswith("code.")),
        "unclassified_repo_count": count,
        "rule_block_version": rule_block_version,
    }


async def _component_propose(args: dict) -> list[TextContent]:
    """Propose a new component record (ENC-FTR-076 / ENC-TSK-E08).

    Forwards to coordination_api POST /api/v1/coordination/components/propose.
    Gated by ENABLE_COMPONENT_PROPOSAL. The coordination_api writes the
    component record with lifecycle_status=proposed and atomically emits a
    COMPONENT_PROPOSED_BY typed relationship edge from the component to the
    proposing_agent_session_id.
    """
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    payload: Dict[str, Any] = {
        "display_name": args.get("display_name", ""),
        "project_id": args.get("project_id", ""),
        "description": args.get("description", ""),
        "governance_hash": args.get("governance_hash", ""),
    }
    # ENC-TSK-U25-0E: a repository manifest proposal (ruling D1) has no paths or floor of its own.
    if args.get("proposal_type") != "manifest":
        payload["source_paths"] = args.get("source_paths", [])
        payload["requested_minimum_transition_type"] = args.get("requested_minimum_transition_type", "")
    # Passed on whenever the caller supplies them, empty values included: the server owns every rule.
    if args.get("ownership_claims") is not None:
        payload["ownership_claims"] = args["ownership_claims"]
    if args.get("planned_claims") is not None:  # ENC-TSK-U28-0T
        payload["planned_claims"] = args["planned_claims"]
    if args.get("required_checks") is not None:  # ENC-TSK-U84
        payload["required_checks"] = args["required_checks"]
    if args.get("proposal_type") is not None:
        payload["proposal_type"] = args["proposal_type"]
    if args.get("repo") is not None:
        payload["repo"] = args["repo"]
    if args.get("changes") is not None:
        payload["changes"] = args["changes"]
    if args.get("proposing_agent_session_id"):
        payload["proposing_agent_session_id"] = args["proposing_agent_session_id"]
    if args.get("category"):
        payload["category"] = args["category"]
    # ENC-TSK-S82: the proposer only suggests an id; the server returns a cprop- proposal ref
    # and the approver mints the real component id. component_id stays a legacy alias.
    suggested = args.get("suggested_component_id") or args.get("component_id")
    if suggested:
        payload["suggested_component_id"] = suggested
        payload["component_id"] = suggested
    for _cap in ("required_iam_actions", "required_env_secrets", "required_apigw_routes",
                 "required_cfn_resources", "required_lambda_env_vars", "deploy_targets"):
        if args.get(_cap):
            payload[_cap] = args[_cap]
    # ENC-TSK-Q24 (ENC-ISS-797): v3 component-address fields were accepted by
    # this tool's args but silently dropped before reaching coordination_api
    # -- forward them (and their rationale) whenever the caller supplies them.
    if args.get("component_address"):
        payload["component_address"] = args["component_address"]
    if args.get("component_repo_dir"):
        payload["component_repo_dir"] = args["component_repo_dir"]
    if args.get("component_address_class"):
        payload["component_address_class"] = args["component_address_class"]
    if args.get("component_class"):
        payload["component_class"] = args["component_class"]
    if args.get("requested_required_transition_type"):
        payload["requested_required_transition_type"] = args["requested_required_transition_type"]
    if args.get("required_transition_type_rationale"):
        payload["required_transition_type_rationale"] = args["required_transition_type_rationale"]

    resp = _coordination_api_request(
        "POST", "/components/propose", payload=payload,
    )
    return _result_text(resp)


# ============================================================================
# ENC-FTR-076 v2 / ENC-TSK-F40: state machine + edge + lifecycle MCP actions.
# Each helper forwards to the coordination_api POST /components/{id}/<action>
# endpoint. Server-side authority / gate validation lives in coordination_api;
# the MCP surface is a thin governed wrapper.
# ============================================================================


def _component_require_component_id(args: dict) -> Tuple[str, Optional[Dict[str, Any]]]:
    component_id = str(args.get("component_id") or "").strip()
    if not component_id:
        return "", {"error": "component_id is required"}
    return component_id, None


async def _component_advance(args: dict) -> list[TextContent]:
    """component.advance — lifecycle_status advance (agent or io).

    Agent-permitted targets: designed, development, production, code-red.
    io-unrestricted within the governance transition_table.
    """
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    component_id, err = _component_require_component_id(args)
    if err:
        return _result_text(err)

    payload: Dict[str, Any] = {
        "target_status": args.get("target_status", ""),
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("reason"):
        payload["reason"] = args["reason"]

    resp = _coordination_api_request(
        "POST", f"/components/{component_id}/advance", payload=payload,
    )
    return _result_text(resp)


async def _component_revert(args: dict) -> list[TextContent]:
    """component.revert — io-only atomic archive.

    Requires reverted_reason (min 10 chars). Writes lifecycle_status=archived,
    reverted_at, reverted_reason, archived_at atomically.
    """
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    component_id, err = _component_require_component_id(args)
    if err:
        return _result_text(err)

    payload: Dict[str, Any] = {
        "reverted_reason": args.get("reverted_reason", ""),
        "governance_hash": args.get("governance_hash", ""),
    }

    resp = _coordination_api_request(
        "POST", f"/components/{component_id}/revert", payload=payload,
    )
    return _result_text(resp)


async def _component_deprecate(args: dict) -> list[TextContent]:
    """component.deprecate — io-only. Source must be in {production, development, code-red}."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    component_id, err = _component_require_component_id(args)
    if err:
        return _result_text(err)

    payload: Dict[str, Any] = {
        "governance_hash": args.get("governance_hash", ""),
    }
    if args.get("reason"):
        payload["reason"] = args["reason"]

    resp = _coordination_api_request(
        "POST", f"/components/{component_id}/deprecate", payload=payload,
    )
    return _result_text(resp)


async def _component_restore(args: dict) -> list[TextContent]:
    """component.restore — io-only. Source must be deprecated; target is production."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    component_id, err = _component_require_component_id(args)
    if err:
        return _result_text(err)

    payload: Dict[str, Any] = {
        "governance_hash": args.get("governance_hash", ""),
    }

    resp = _coordination_api_request(
        "POST", f"/components/{component_id}/restore", payload=payload,
    )
    return _result_text(resp)


async def _component_add_edge(args: dict) -> list[TextContent]:
    """component.add_edge — typed edge (DESIGNS/IMPLEMENTS/DEPLOYS) write."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    component_id, err = _component_require_component_id(args)
    if err:
        return _result_text(err)

    payload: Dict[str, Any] = {
        "edge_type": args.get("edge_type", ""),
        "task_id": args.get("task_id", ""),
        "governance_hash": args.get("governance_hash", ""),
    }

    resp = _coordination_api_request(
        "POST", f"/components/{component_id}/add_edge", payload=payload,
    )
    return _result_text(resp)


async def _component_remove_edge(args: dict) -> list[TextContent]:
    """component.remove_edge — typed edge delete (returns 423 if locked)."""
    governance_error = _require_governance_hash(args)
    if governance_error:
        return _result_text({"error": governance_error})

    component_id, err = _component_require_component_id(args)
    if err:
        return _result_text(err)

    payload: Dict[str, Any] = {
        "edge_type": args.get("edge_type", ""),
        "task_id": args.get("task_id", ""),
        "governance_hash": args.get("governance_hash", ""),
    }

    resp = _coordination_api_request(
        "POST", f"/components/{component_id}/remove_edge", payload=payload,
    )
    return _result_text(resp)


async def _tracker_list_lessons(args: dict) -> list[TextContent]:
    """List lesson records for a project with optional filters."""
    project_id = args.get("project_id", "")
    if not project_id:
        return _result_text({"error": "project_id is required"})

    # ENC-TSK-R35 (A11): the lessons tool returns the raw rows verbatim to the agent
    # (description/insight/observation/evidence_chain...) -> opt out of the compact projection.
    query_params: Dict[str, str] = {"type": "lesson", "fields": "full"}
    for key in ("status", "category", "page_size", "cursor"):
        if args.get(key):
            query_params[key] = str(args[key])

    resp = _tracker_api_request("GET", f"/{project_id}", query=query_params)
    return _result_text(resp)


# -------------------------------------------------------------------
# Handler dispatch map
# -------------------------------------------------------------------

_TOOL_HANDLERS = {
    "search": _search,
    "coordination": _coordination_meta,
    "get_compact_context": _get_compact_context_meta,
    "execute": _execute,
    "projects_list": _projects_list,
    "projects_get": _projects_get,
    # ENC-TSK-P74 / FR-B4-2: read-only prefix -> project_id map (reuses _get_prefix_map())
    "projects_prefix_map": _projects_prefix_map,
    "tracker_get": _tracker_get,
    "tracker_validation_rules": _tracker_validation_rules,
    "tracker_creation_rules": _tracker_creation_rules,
    "tracker_list": _tracker_list,
    "tracker_pending_updates": _tracker_pending_updates,
    "tracker_set": _tracker_set,
    "tracker_relate": _tracker_relate,
    "tracker_log": _tracker_log,
    "tracker_create": _tracker_create,
    "tracker_set_acceptance_evidence": _tracker_set_acceptance_evidence,
    "documents_search": _documents_search,
    "documents_get": _documents_get,
    "documents_list": _documents_list,
    "documents_put": _documents_put,
    "documents_patch": _documents_patch,
    # ENC-TSK-P73 / FR-B3-1..4: patch_section + manifest/history/diff read forwarding
    "documents_patch_section": _documents_patch_section,
    "documents_manifest": _documents_manifest,
    "documents_history": _documents_history,
    "documents_diff": _documents_diff,
    "check_document_policy": _check_document_policy,
    "reference_search": _reference_search,
    "get_code_map": _get_code_map,
    "get_issue_context": _get_issue_context,
    "get_architecture_excerpts": _get_architecture_excerpts,
    "deploy_state_get": _deploy_state_get,
    "deploy_history": _deploy_history,
    "deploy_history_list": _deploy_history_list,
    "deploy_submit": _deploy_submit,
    "deploy_state_set": _deploy_state_set,
    "deploy_status": _deploy_status,
    "deploy_status_get": _deploy_status_get,
    "deploy_trigger": _deploy_trigger,
    "deploy_pending_requests": _deploy_pending_requests,
    "changelog_history": _changelog_history,
    "changelog_history_all": _changelog_history_all,
    "changelog_version": _changelog_version,
    "coordination_capabilities": _coordination_capabilities,
    "coordination_request_get": _coordination_request_get,
    "coordination_cognito_session": _coordination_cognito_session,
    "coordination_classify_intent": _coordination_classify_intent,
    "coordination_intent_centroid_drift": _coordination_intent_centroid_drift,
    # ENC-TSK-I38: Agent identity actions (ported to v4/main by ENC-TSK-J43)
    "agent_register": _agent_register,
    "agent_claim": _agent_claim,
    "agent_list": _agent_list,
    "agent_retire": _agent_retire,
    "agent_checkout_release_backfill": _agent_checkout_release_backfill,
    "agent_type_list": _agent_type_list,
    "agent_type_register": _agent_type_register,
    "governance_update": _governance_update,
    "governance_hash": _governance_hash,
    "governance_get": _governance_get,
    "governance_dictionary": _governance_dictionary,
    "connection_health": _connection_health,
    "dispatch_plan_generate": _dispatch_plan_generate,
    "dispatch_plan_dry_run": _dispatch_plan_dry_run,
    "github_create_issue": _github_create_issue,
    "github_projects_sync": _github_projects_sync,
    "github_projects_list": _github_projects_list,
    # ENC-FTR-121 / ENC-TSK-J68: Escalations request/read surface
    "escalation_request": _escalation_request,
    "recipe_create": _recipe_create,
    "recipe_get": _recipe_get,
    "recipe_list": _recipe_list,
    "recipe_validate": _recipe_validate,
    "recipe_publish_request": _recipe_publish_request,
    "recipe_deprecate": _recipe_deprecate,
    "recipe_run_start": _recipe_run_start,
    "recipe_run_get": _recipe_run_get,
    "recipe_run_list": _recipe_run_list,
    "recipe_run_resume": _recipe_run_resume,
    "recipe_run_cancel": _recipe_run_cancel,
    "escalation_get": _escalation_get,
    "escalation_list": _escalation_list,
    # ENC-FTR-121 / ENC-TSK-J71: session-scoped event polling
    "escalation_watch": _escalation_watch,
    # ENC-FTR-047: Graph search
    "tracker_graphsearch": _tracker_graphsearch,
    # ENC-FTR-089 / ENC-TSK-I89: admin-scoped raw-embedding egress
    "tracker_embeddings_for": _tracker_embeddings_for,
    # ENC-FTR-095 / ENC-TSK-I90: Sheaf Laplacian H1 inconsistency detection
    "tracker_sheaf_cohomology": _tracker_sheaf_cohomology,
    # ENC-FTR-088 / ENC-TSK-I81: graph Laplacian read action
    "tracker_graph_laplacian": _tracker_graph_laplacian,
    # ENC-FTR-097 / ENC-TSK-G27: Manifest Primitive v1 read actions
    "tracker_manifest": _tracker_manifest,
    "tracker_get_acs": _tracker_get_acs,
    "tracker_worklog_timeline": _tracker_worklog_timeline,
    "tracker_worklogs": _tracker_worklogs,
    "tracker_manifest_bulk": _tracker_manifest_bulk,
    # ENC-FTR-086 / ENC-TSK-I83: Convergence Surface frequency-rank read action
    "telemetry_rank": _telemetry_rank,
    # ENC-FTR-049: Typed relationship edges
    "tracker_create_relationship": _tracker_create_relationship,
    "tracker_archive_relationship": _tracker_archive_relationship,
    "tracker_list_relationships": _tracker_list_relationships,
    # ENC-FTR-037: Checkout service tools
    "checkout_task": _checkout_task,
    "release_task": _release_task,
    "checkout_recover": _checkout_recover,
    "web_verify": _web_verify,
    "advance_task_status": _advance_task_status,
    "append_worklog": _append_worklog,
    "validate_commit_complete": _validate_commit_complete,
    # ENC-FTR-052: Governed Lesson Primitive
    "tracker_create_lesson": _tracker_create_lesson,
    "tracker_extend_lesson": _tracker_extend_lesson,
    "tracker_list_lessons": _tracker_list_lessons,
    # ENC-FTR-058 / ENC-TSK-A97 / ENC-TSK-C09: Plan tools
    "plan_objectives_status": _plan_objectives_status,
    "plan_checkout": _plan_checkout,
    "plan_advance": _plan_advance,
    "plan_add_objective": _plan_add_objective,
    "plan_remove_objective": _plan_remove_objective,
    "plan_reorder_objectives": _plan_reorder_objectives,
    "plan_replace_objectives": _plan_replace_objectives,
    # ENC-FTR-061: Governed Handoff Primitive
    "document_create_handoff": _document_create_handoff,
    "document_claim_handoff": _document_claim_handoff,
    "document_complete_handoff": _document_complete_handoff,
    # ENC-FTR-077 / ENC-TSK-E53: COE + Wave docstore subtype tools
    "document_create_coe": _document_create_coe,
    "document_create_wave": _document_create_wave,
    "document_append_handoff_reply": _document_append_handoff_reply,
    "document_append_wave_entry": _document_append_wave_entry,
    # ENC-ISS-259: ad-hoc governed note path (subtype='doc', no source binding)
    "document_create_note": _document_create_note,
    # ENC-FTR-076 / ENC-TSK-E08: Agent-proposable component registry
    "component_propose": _component_propose,
    "ping_arm": _ping_arm,
    "ping_fire": _ping_fire,
    "ping_cancel": _ping_cancel,
    "ping_list": _ping_list,
    "code_repos": _code_repos,
    "code_tree": _code_tree,
    "code_get": _code_get,
    "code_search": _code_search,
    "github_pr_status": _github_pr_status,
    "github_pr_list": _github_pr_list,
    "github_ci_failure": _github_ci_failure,
    "github_deploy_status": _github_deploy_status,
    "github_pr_open": _github_pr_open,
    "github_pr_merge": _github_pr_merge,
    "github_pr_update_branch": _github_pr_update_branch,
    "github_commit_create": _github_commit_create,
    "github_run_jobs": _github_run_jobs,
    "github_run_list": _github_run_list,
    "github_deploy_lambda": _github_deploy_lambda,
    "github_run_rerun": _github_run_rerun,
    "github_run_start": _github_run_start,
    "github_run_dispatch": _github_run_dispatch,
    "github_pr_update": _github_pr_update,
    "github_pr_close": _github_pr_close,
    "github_pr_reopen": _github_pr_reopen,
    "github_pr_ready": _github_pr_ready,
    "github_pr_label": _github_pr_label,
    "github_train_status": _github_train_status,
    "github_train_board": _github_train_board,
    "github_train_leave": _github_train_leave,
    "github_train_seat": _github_train_seat,
    "github_train_depart": _github_train_depart,
    "github_train_drop": _github_train_drop,
    "github_train_merge": _github_train_merge,
    "component_get": _component_get,
    "component_list": _component_list,
    "component_owner": _component_owner,
    "component_manifest": _component_manifest,
    # ENC-FTR-076 v2 / ENC-TSK-F40: state machine + edge + lifecycle actions
    "component_advance": _component_advance,
    "component_revert": _component_revert,
    "component_deprecate": _component_deprecate,
    "component_restore": _component_restore,
    "component_add_edge": _component_add_edge,
    "component_remove_edge": _component_remove_edge,
}


bind_runtime(
    interface_mode=INTERFACE_MODE,
    invoke_raw_tool=_invoke_raw_tool,
    raw_tool_allowed=_raw_tool_allowed,
    result_text=_result_text,
    parse_record_id=_parse_record_id,
    invoke_hybrid_retrieval=_invoke_hybrid_retrieval,
    error_payload=_error_payload,
    enable_context_nodes=ENABLE_CONTEXT_NODES,
    action_catalog=_action_catalog,
    current_governance_hash=_execute_governance_probe,
)



# ===================================================================
# ENTRY POINT
# ===================================================================


async def main():
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    logger.info("[START] Enceladus MCP Server v%s", SERVER_VERSION)

    from mcp.server.stdio import stdio_server  # ENC-TSK-S28-0A: stdio-only entry point; lazy keeps Lambda init lean

    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())


# ---------------------------------------------------------------------------
# HTTP / Lambda transport (ENCELADUS_MCP_TRANSPORT=streamable_http)
# ---------------------------------------------------------------------------

_http_session_manager: Any = None


def _get_http_session_manager() -> Any:
    global _http_session_manager
    if _http_session_manager is None:
        from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
        _http_session_manager = StreamableHTTPSessionManager(
            app=app, json_response=True, stateless=True,
        )
    return _http_session_manager


def _get_server_base_url(event: Dict[str, Any]) -> str:
    """Derive the public base URL, preferring CUSTOM_DOMAIN when set (ENC-TSK-873).

    When behind CloudFront, the Host header is replaced with the origin domain.
    CUSTOM_DOMAIN env var lets the Lambda return the vanity URL in OAuth metadata.
    """
    custom = os.environ.get("CUSTOM_DOMAIN", "").strip().rstrip("/")
    if custom:
        # Ensure scheme prefix
        if not custom.startswith("https://"):
            custom = f"https://{custom}"
        return custom
    headers = event.get("headers") or {}
    host = headers.get("host", headers.get("x-forwarded-host", ""))
    scheme = headers.get("x-forwarded-proto", "https")
    return f"{scheme}://{host}" if host else ""


# ---------------------------------------------------------------------------
# Cognito JWKS + JWT validation (ENC-FTR-045)
# ---------------------------------------------------------------------------

_cognito_jwks_cache: Dict[str, Any] = {}
_cognito_jwks_fetched_at: float = 0.0
_COGNITO_JWKS_TTL: float = 3600.0


def _get_cognito_jwks() -> Dict[str, Any]:
    """Fetch and cache Cognito JWKS keys. Requires PyJWT[crypto]."""
    global _cognito_jwks_cache, _cognito_jwks_fetched_at
    now = time.time()
    if _cognito_jwks_cache and (now - _cognito_jwks_fetched_at) < _COGNITO_JWKS_TTL:
        return _cognito_jwks_cache

    if not COGNITO_USER_POOL_ID:
        raise ValueError("COGNITO_USER_POOL_ID not set")

    region = COGNITO_REGION or COGNITO_USER_POOL_ID.split("_")[0]
    url = (
        f"https://cognito-idp.{region}.amazonaws.com/"
        f"{COGNITO_USER_POOL_ID}/.well-known/jwks.json"
    )

    try:
        import jwt as _jwt_mod
        from jwt.algorithms import RSAAlgorithm as _RSA
    except ImportError:
        raise ValueError("PyJWT[crypto] is required for Cognito JWT validation")

    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(certifi.where())
    except Exception:
        pass
    with urllib.request.urlopen(url, timeout=5, context=ctx) as resp:
        data = json.loads(resp.read())

    new_cache: Dict[str, Any] = {}
    for key_data in data.get("keys", []):
        kid = key_data.get("kid")
        if kid:
            new_cache[kid] = _RSA.from_jwk(json.dumps(key_data))

    _cognito_jwks_cache = new_cache
    _cognito_jwks_fetched_at = now
    return _cognito_jwks_cache


def _verify_cognito_jwt(token: str) -> Dict[str, Any]:
    """Validate a Cognito-issued JWT (access or id token). Returns claims dict."""
    try:
        import jwt as _jwt_mod
    except ImportError:
        raise ValueError("PyJWT[crypto] is required for Cognito JWT validation")

    try:
        header = _jwt_mod.get_unverified_header(token)
    except Exception as exc:
        raise ValueError(f"Invalid token header: {exc}") from exc

    kid = header.get("kid")
    alg = header.get("alg", "RS256")
    if alg != "RS256":
        raise ValueError(f"Unexpected token algorithm: {alg}")

    key = _get_cognito_jwks().get(kid)
    if key is None:
        raise ValueError("Token key ID not found in JWKS")

    region = COGNITO_REGION or COGNITO_USER_POOL_ID.split("_", 1)[0]
    expected_issuer = f"https://cognito-idp.{region}.amazonaws.com/{COGNITO_USER_POOL_ID}"

    try:
        claims = _jwt_mod.decode(
            token,
            key,
            algorithms=["RS256"],
            issuer=expected_issuer,
            options={"verify_exp": True, "verify_aud": False},
        )
    except _jwt_mod.ExpiredSignatureError:
        raise ValueError("Token has expired")
    except _jwt_mod.InvalidIssuerError:
        raise ValueError("Token issuer mismatch")
    except _jwt_mod.PyJWTError as exc:
        raise ValueError(f"Token validation failed: {exc}") from exc

    # Validate client_id for access tokens or aud for id tokens
    if COGNITO_CLIENT_ID_CODE:
        accepted_clients = [COGNITO_CLIENT_ID_CODE, *_kit030_extra_client_ids()]  # extras only in 0.3.0 mode (S57-C)
        token_use = str(claims.get("token_use") or "").strip().lower()
        if token_use == "access":
            cid = str(claims.get("client_id") or "")
            if not any(hmac.compare_digest(cid, ok) for ok in accepted_clients):
                raise ValueError("Token client_id mismatch")
        elif token_use == "id":
            aud = str(claims.get("aud") or "")
            if not any(hmac.compare_digest(aud, ok) for ok in accepted_clients):
                raise ValueError("Token audience mismatch")

    return claims


# ---------------------------------------------------------------------------
# Cognito-direct OAuth endpoints (ENC-FTR-045)
# ---------------------------------------------------------------------------


def _handle_cognito_oauth_server_metadata(event: Dict[str, Any]) -> Dict[str, Any]:
    """RFC 8414: Authorization Server Metadata pointing directly to Cognito Hosted UI."""
    base = _get_server_base_url(event)
    cognito_domain = COGNITO_DOMAIN.rstrip("/")
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json", "cache-control": "public, max-age=3600"},
        "body": json.dumps({
            "issuer": base,
            "authorization_endpoint": f"{base}/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "registration_endpoint": f"{base}/oauth/register",
            "token_endpoint_auth_methods_supported": ["none"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "response_types_supported": ["code"],
            "scopes_supported": ["openid", "email", "profile"],
            "code_challenge_methods_supported": ["S256"],
            "service_documentation": f"{base}/.well-known/oauth-protected-resource",
        }),
        "isBase64Encoded": False,
    }


def _get_client_ip(event: Dict[str, Any]) -> str:
    """Extract client IP from Lambda event for observability logging."""
    rc = (event.get("requestContext") or {}).get("http") or {}
    return (
        rc.get("sourceIp")
        or (event.get("headers") or {}).get("x-forwarded-for", "").split(",")[0].strip()
        or "unknown"
    )


def _log_auth_failure(endpoint: str, error_type: str, event: Dict[str, Any], **extra: Any) -> None:
    """Emit structured auth failure log without leaking tokens or secrets."""
    payload: Dict[str, Any] = {
        "event": "auth_failure",
        "endpoint": endpoint,
        "error_type": error_type,
        "client_ip": _get_client_ip(event),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    payload.update(extra)
    logger.warning("[AUTH_FAILURE] %s", json.dumps(payload, sort_keys=True))


def _handle_cognito_authorize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Proxy /authorize — redirect to Cognito Hosted UI, using a fixed server-side
    callback URL so that dynamic localhost ports from CLI clients don't need to be
    registered in Cognito's CallbackURLs.  The client's original redirect_uri and
    state are encoded into the Cognito state parameter and recovered in /callback.
    Unsupported params like ``resource`` (RFC 8707) are stripped (ENC-ISS-124)."""
    import base64 as b64

    qs = event.get("queryStringParameters") or {}
    base = _get_server_base_url(event)
    cognito_domain = COGNITO_DOMAIN.rstrip("/")

    # Validate required OAuth params (ENC-TSK-930 AC3)
    missing = [p for p in ("response_type", "client_id") if not qs.get(p)]
    if missing:
        _log_auth_failure("/authorize", "missing_params", event, missing_params=missing)
        return {
            "statusCode": 400,
            "headers": {"content-type": "application/json", "cache-control": "no-store"},
            "body": json.dumps({
                "error": "invalid_request",
                "error_description": f"Missing required parameter(s): {', '.join(missing)}",
            }),
            "isBase64Encoded": False,
        }

    client_redirect_uri = qs.get("redirect_uri", "")
    client_state = qs.get("state", "")

    # Encode client redirect_uri + state into an opaque Cognito state blob
    relay = json.dumps({"ru": client_redirect_uri, "st": client_state}, separators=(",", ":"))
    cognito_state = b64.urlsafe_b64encode(relay.encode()).decode().rstrip("=")

    # Build Cognito authorize URL with server-side callback
    params = {}
    for key in ("response_type", "client_id",
                "code_challenge", "code_challenge_method", "scope"):
        val = qs.get(key, "")
        if val:
            params[key] = val
    params["redirect_uri"] = f"{base}/callback"
    params["state"] = cognito_state

    if "scope" not in params:
        params["scope"] = "openid email profile"

    location = f"{cognito_domain}/oauth2/authorize?{urllib.parse.urlencode(params)}"
    return {
        "statusCode": 302,
        "headers": {"location": location, "cache-control": "no-store"},
        "body": "",
        "isBase64Encoded": False,
    }


def _callback_error_html(title: str, detail: str) -> Dict[str, Any]:
    """Return a user-facing HTML error page for /callback failures (ENC-TSK-930 AC3)."""
    html = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<title>Authentication Error</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:480px;margin:60px auto;"
        "text-align:center;color:#333}h1{font-size:1.4em;color:#c00}"
        "p{margin:1em 0;line-height:1.5}</style></head><body>"
        f"<h1>{title}</h1><p>{detail}</p>"
        "<p>Please close this window and try again.</p>"
        "</body></html>"
    )
    return {
        "statusCode": 400,
        "headers": {"content-type": "text/html; charset=utf-8", "cache-control": "no-store"},
        "body": html,
        "isBase64Encoded": False,
    }


def _handle_cognito_callback(event: Dict[str, Any]) -> Dict[str, Any]:
    """Server-side OAuth callback — receives the auth code from Cognito and relays
    it to the client's original redirect_uri (typically http://localhost:{port}/callback)."""
    import base64 as b64

    qs = event.get("queryStringParameters") or {}
    code = qs.get("code", "")
    cognito_state = qs.get("state", "")
    error = qs.get("error", "")
    error_description = qs.get("error_description", "")

    # Decode the original client redirect_uri and state
    client_redirect_uri = ""
    client_state = ""
    if cognito_state:
        try:
            padded = cognito_state + "=" * (-len(cognito_state) % 4)
            relay = json.loads(b64.urlsafe_b64decode(padded).decode())
            client_redirect_uri = relay.get("ru", "")
            client_state = relay.get("st", "")
        except Exception:
            _log_auth_failure("/callback", "invalid_state", event)

    if error:
        _log_auth_failure("/callback", "cognito_error", event,
                          cognito_error_code=error,
                          has_redirect=bool(client_redirect_uri))
        if client_redirect_uri:
            sep = "&" if "?" in client_redirect_uri else "?"
            location = f"{client_redirect_uri}{sep}error={urllib.parse.quote(error, safe='')}"
            if client_state:
                location += f"&state={urllib.parse.quote(client_state, safe='')}"
            return {"statusCode": 302, "headers": {"location": location, "cache-control": "no-store"},
                    "body": "", "isBase64Encoded": False}
        detail = error_description or error
        return _callback_error_html("Authentication Failed", detail)

    if not client_redirect_uri:
        _log_auth_failure("/callback", "missing_redirect_uri", event)
        return _callback_error_html(
            "Invalid Request",
            "Could not determine where to send you back. The relay state was missing or corrupted.",
        )

    if not code:
        _log_auth_failure("/callback", "missing_code", event)
        return _callback_error_html(
            "Authorization Failed",
            "No authorization code was received from the identity provider.",
        )

    # Relay auth code to client's original redirect_uri
    sep = "&" if "?" in client_redirect_uri else "?"
    location = f"{client_redirect_uri}{sep}code={urllib.parse.quote(code, safe='')}"
    if client_state:
        location += f"&state={urllib.parse.quote(client_state, safe='')}"

    return {
        "statusCode": 302,
        "headers": {"location": location, "cache-control": "no-store"},
        "body": "",
        "isBase64Encoded": False,
    }


def _handle_cognito_token(event: Dict[str, Any]) -> Dict[str, Any]:
    """Proxy /oauth/token — forward to Cognito, replacing the client's redirect_uri
    with the server-side callback URL that was actually used with Cognito."""
    cognito_domain = COGNITO_DOMAIN.rstrip("/")
    token_url = f"{cognito_domain}/oauth2/token"
    base = _get_server_base_url(event)

    body_raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        import base64 as b64
        body_raw = b64.b64decode(body_raw).decode()

    # Validate grant_type is present (ENC-TSK-930 AC3)
    params = urllib.parse.parse_qs(body_raw, keep_blank_values=True)
    grant_type = (params.get("grant_type") or [""])[0]
    if not grant_type:
        _log_auth_failure("/oauth/token", "missing_grant_type", event)
        return {
            "statusCode": 400,
            "headers": {"content-type": "application/json", "cache-control": "no-store"},
            "body": json.dumps({
                "error": "invalid_request",
                "error_description": "Missing required parameter: grant_type",
            }),
            "isBase64Encoded": False,
        }

    # Replace client's redirect_uri with the server-side callback used in /authorize
    if "redirect_uri" in params:
        params["redirect_uri"] = [f"{base}/callback"]

    # Public clients (post-DCR-desecretization, ENC-TSK-P29) no longer receive a
    # client_secret, so they cannot supply one. Cognito's app client is confidential,
    # so we inject the real credential server-side, overwriting whatever the caller
    # sent (existing connectors on the old secret keep working; new ones with none
    # or a stale value are corrected transparently). If no secret is configured,
    # forward none — the correct shape for a true public client.
    params.pop("client_secret", None)
    if COGNITO_CLIENT_SECRET_CODE:
        params["client_secret"] = [COGNITO_CLIENT_SECRET_CODE]
    if COGNITO_CLIENT_ID_CODE:
        params["client_id"] = [COGNITO_CLIENT_ID_CODE]
    body_raw = urllib.parse.urlencode({k: v[0] for k, v in params.items()})

    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(certifi.where())
    except Exception:
        pass

    req = urllib.request.Request(
        token_url,
        data=body_raw.encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            resp_body = resp.read().decode("utf-8")
            return {
                "statusCode": resp.status,
                "headers": {"content-type": "application/json", "cache-control": "no-store"},
                "body": resp_body,
                "isBase64Encoded": False,
            }
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else "{}"
        _log_auth_failure("/oauth/token", "cognito_rejected", event,
                          cognito_error_code=exc.code,
                          grant_type=grant_type)
        # Return Cognito's error as-is (RFC 6749 format)
        return {
            "statusCode": exc.code,
            "headers": {"content-type": "application/json"},
            "body": err_body,
            "isBase64Encoded": False,
        }
    except Exception as exc:
        _log_auth_failure("/oauth/token", "proxy_error", event,
                          error_class=type(exc).__name__)
        return {
            "statusCode": 502,
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"error": "server_error", "error_description": str(exc)}),
            "isBase64Encoded": False,
        }


def _handle_cognito_register(event: Dict[str, Any]) -> Dict[str, Any]:
    """RFC 7591: Dynamic Client Registration — returns pre-configured Cognito app client."""
    body_raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        import base64 as b64
        body_raw = b64.b64decode(body_raw).decode()
    try:
        reg = json.loads(body_raw) if body_raw else {}
    except Exception:
        reg = {}
    redirect_uris = reg.get("redirect_uris", [])
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps({
            "client_id": COGNITO_CLIENT_ID_CODE,
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "openid email profile",
            "token_endpoint_auth_method": "none",
        }),
        "isBase64Encoded": False,
    }


def _legacy_oauth_refused() -> Dict[str, Any]:
    """ENC-TSK-U16: the answer of a pre-Cognito sign-in route while it is switched off."""
    logger.warning("[WARNING] pre-Cognito sign-in route refused: ENCELADUS_LEGACY_OAUTH_ENABLED is off")
    return {
        "statusCode": 404,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps({"error": "not_found"}),
        "isBase64Encoded": False,
    }


def _handle_oauth_protected_resource(event: Dict[str, Any]) -> Dict[str, Any]:
    """RFC 9728: OAuth 2.0 Protected Resource Metadata."""
    base = _get_server_base_url(event)
    document: Dict[str, Any] = {
        "resource": base,
        "authorization_servers": [base],
        "scopes_supported": ["openid", "email", "profile"],
        "bearer_methods_supported": ["header"],
    }
    if not _cognito_mode_active() and not LEGACY_OAUTH_ENABLED:
        del document["authorization_servers"]  # this server is not one while those routes are off
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json", "cache-control": "public, max-age=3600"},
        "body": json.dumps(document),
        "isBase64Encoded": False,
    }


def _handle_oauth_server_metadata(event: Dict[str, Any]) -> Dict[str, Any]:
    """RFC 8414: OAuth 2.0 Authorization Server Metadata."""
    if not LEGACY_OAUTH_ENABLED:
        return _legacy_oauth_refused()
    base = _get_server_base_url(event)
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json", "cache-control": "public, max-age=3600"},
        "body": json.dumps({
            "issuer": base,
            "authorization_endpoint": f"{base}/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "registration_endpoint": f"{base}/oauth/register",
            "token_endpoint_auth_methods_supported": ["none"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "service_documentation": f"{base}/.well-known/oauth-protected-resource",
        }),
        "isBase64Encoded": False,
    }


def _mint_auth_code(payload: dict) -> str:
    """Create a self-contained, HMAC-signed authorization code (no server state needed)."""
    import base64 as b64
    raw = json.dumps(payload, separators=(",", ":")).encode()
    sig = hmac.new(OAUTH_CLIENT_SECRET.encode(), raw, hashlib.sha256).hexdigest()
    return b64.urlsafe_b64encode(raw).decode().rstrip("=") + "." + sig


def _verify_auth_code(code: str) -> Optional[dict]:
    """Verify and decode a self-contained authorization code. Returns None if invalid."""
    import base64 as b64
    parts = code.rsplit(".", 1)
    if len(parts) != 2:
        return None
    encoded, sig = parts
    # Restore base64 padding
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        raw = b64.urlsafe_b64decode(padded)
    except Exception:
        return None
    expected_sig = hmac.new(OAUTH_CLIENT_SECRET.encode(), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        payload = json.loads(raw)
    except Exception:
        return None
    if payload.get("exp", 0) < time.time():
        return None
    return payload


def _mint_refresh_token() -> str:
    """Create a self-contained, HMAC-signed refresh token (stateless — no server storage needed).

    The token payload is: {"typ": "rt", "iat": <unix>, "exp": <unix+30d>}
    Signed with OAUTH_CLIENT_SECRET so it survives Lambda cold starts and can be
    validated on any invocation without shared state.
    """
    import base64 as b64
    now = int(time.time())
    payload = {"typ": "rt", "iat": now, "exp": now + _REFRESH_TOKEN_TTL}
    raw = json.dumps(payload, separators=(",", ":")).encode()
    sig = hmac.new(OAUTH_CLIENT_SECRET.encode(), raw, hashlib.sha256).hexdigest()
    return b64.urlsafe_b64encode(raw).decode().rstrip("=") + "." + sig


def _verify_refresh_token(token: str) -> Optional[dict]:
    """Verify and decode a refresh token. Returns None if signature is invalid or token is expired."""
    import base64 as b64
    parts = token.rsplit(".", 1)
    if len(parts) != 2:
        return None
    encoded, sig = parts
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        raw = b64.urlsafe_b64decode(padded)
    except Exception:
        return None
    expected_sig = hmac.new(OAUTH_CLIENT_SECRET.encode(), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        payload = json.loads(raw)
    except Exception:
        return None
    if payload.get("typ") != "rt":
        return None
    if payload.get("exp", 0) < time.time():
        return None
    return payload


def _handle_oauth_authorize(event: Dict[str, Any]) -> Dict[str, Any]:
    """OAuth 2.0 Authorization endpoint — Authorization Code flow with PKCE."""
    if not LEGACY_OAUTH_ENABLED:
        return _legacy_oauth_refused()
    qs = event.get("queryStringParameters") or {}
    response_type = qs.get("response_type", "")
    client_id = qs.get("client_id", "")
    redirect_uri = qs.get("redirect_uri", "")
    state = qs.get("state", "")
    code_challenge = qs.get("code_challenge", "")
    code_challenge_method = qs.get("code_challenge_method", "")

    if not OAUTH_CLIENT_ID or not OAUTH_CLIENT_SECRET:
        return {
            "statusCode": 500,
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"error": "server_error", "error_description": "OAuth not configured"}),
            "isBase64Encoded": False,
        }

    if response_type != "code":
        return _oauth_error_redirect(redirect_uri, state, "unsupported_response_type")

    if not hmac.compare_digest(client_id, OAUTH_CLIENT_ID):
        return _oauth_error_redirect(redirect_uri, state, "invalid_client")

    if code_challenge_method and code_challenge_method != "S256":
        return _oauth_error_redirect(redirect_uri, state, "invalid_request",
                                     "Only S256 code_challenge_method is supported")

    # Mint a self-contained authorization code (60s TTL)
    code = _mint_auth_code({
        "cc": code_challenge,
        "ccm": code_challenge_method or "S256",
        "ru": redirect_uri,
        "cid": client_id,
        "exp": int(time.time()) + 60,
    })

    sep = "&" if "?" in redirect_uri else "?"
    location = f"{redirect_uri}{sep}code={urllib.parse.quote(code, safe='')}"
    if state:
        location += f"&state={urllib.parse.quote(state, safe='')}"
    return {
        "statusCode": 302,
        "headers": {"location": location, "cache-control": "no-store"},
        "body": "",
        "isBase64Encoded": False,
    }


def _oauth_error_redirect(redirect_uri: str, state: str, error: str,
                           description: str = "") -> Dict[str, Any]:
    """Build an OAuth error redirect or JSON response if no redirect_uri."""
    if not redirect_uri:
        body: dict = {"error": error}
        if description:
            body["error_description"] = description
        return {
            "statusCode": 400,
            "headers": {"content-type": "application/json"},
            "body": json.dumps(body),
            "isBase64Encoded": False,
        }
    sep = "&" if "?" in redirect_uri else "?"
    location = f"{redirect_uri}{sep}error={urllib.parse.quote(error, safe='')}"
    if description:
        location += f"&error_description={urllib.parse.quote(description, safe='')}"
    if state:
        location += f"&state={urllib.parse.quote(state, safe='')}"
    return {
        "statusCode": 302,
        "headers": {"location": location, "cache-control": "no-store"},
        "body": "",
        "isBase64Encoded": False,
    }


def _handle_oauth_register(event: Dict[str, Any]) -> Dict[str, Any]:
    """OAuth 2.0 Dynamic Client Registration (RFC 7591) — returns static client metadata."""
    if not LEGACY_OAUTH_ENABLED:
        return _legacy_oauth_refused()
    base = _get_server_base_url(event)
    body_raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        import base64 as b64
        body_raw = b64.b64decode(body_raw).decode()
    try:
        reg = json.loads(body_raw) if body_raw else {}
    except Exception:
        reg = {}
    redirect_uris = reg.get("redirect_uris", [])
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps({
            "client_id": OAUTH_CLIENT_ID,
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }),
        "isBase64Encoded": False,
    }


def _touch_oauth_client_usage() -> None:
    """Fire-and-forget call to update last_used_at for this OAuth client on the coordination API."""
    if not OAUTH_CLIENT_ID or not COORDINATION_API_BASE or not COORDINATION_API_INTERNAL_API_KEY:
        return
    try:
        base = COORDINATION_API_BASE.rstrip("/")
        url = f"{base}/auth/oauth-clients/{urllib.parse.quote(OAUTH_CLIENT_ID, safe='')}/usage"
        req = urllib.request.Request(url, method="PATCH", data=b"{}")
        req.add_header("Content-Type", "application/json")
        req.add_header("X-Coordination-Internal-Key", COORDINATION_API_INTERNAL_API_KEY)
        ctx = ssl.create_default_context()
        urllib.request.urlopen(req, timeout=5, context=ctx)
    except Exception:
        logger.debug("Failed to update OAuth client usage (non-critical)", exc_info=True)


def _handle_oauth_token(event: Dict[str, Any]) -> Dict[str, Any]:
    """OAuth 2.0 token endpoint — authorization_code with PKCE."""
    if not LEGACY_OAUTH_ENABLED:
        return _legacy_oauth_refused()
    if not OAUTH_CLIENT_ID or not OAUTH_CLIENT_SECRET:
        return {
            "statusCode": 500,
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"error": "server_error", "error_description": "OAuth not configured"}),
            "isBase64Encoded": False,
        }

    body_raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        import base64 as b64
        body_raw = b64.b64decode(body_raw).decode()
    params = urllib.parse.parse_qs(body_raw)

    grant_type = (params.get("grant_type") or [""])[0]
    client_id = (params.get("client_id") or [""])[0]
    client_secret = (params.get("client_secret") or [""])[0]

    # Validate client credentials if provided
    if client_id and not hmac.compare_digest(client_id, OAUTH_CLIENT_ID):
        return {
            "statusCode": 401,
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"error": "invalid_client"}),
            "isBase64Encoded": False,
        }
    if client_secret and not hmac.compare_digest(client_secret, OAUTH_CLIENT_SECRET):
        return {
            "statusCode": 401,
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"error": "invalid_client"}),
            "isBase64Encoded": False,
        }

    if grant_type == "authorization_code":
        code = (params.get("code") or [""])[0]
        code_verifier = (params.get("code_verifier") or [""])[0]

        payload = _verify_auth_code(code)
        if payload is None:
            return {
                "statusCode": 400,
                "headers": {"content-type": "application/json"},
                "body": json.dumps({"error": "invalid_grant", "error_description": "Invalid or expired authorization code"}),
                "isBase64Encoded": False,
            }

        # Verify PKCE: S256 = BASE64URL(SHA256(code_verifier)) must match code_challenge
        stored_challenge = payload.get("cc", "")
        if stored_challenge and code_verifier:
            import base64 as b64
            computed = b64.urlsafe_b64encode(
                hashlib.sha256(code_verifier.encode()).digest()
            ).decode().rstrip("=")
            if not hmac.compare_digest(computed, stored_challenge):
                return {
                    "statusCode": 400,
                    "headers": {"content-type": "application/json"},
                    "body": json.dumps({"error": "invalid_grant", "error_description": "PKCE verification failed"}),
                    "isBase64Encoded": False,
                }

        _touch_oauth_client_usage()
        return {
            "statusCode": 200,
            "headers": {"content-type": "application/json", "cache-control": "no-store"},
            "body": json.dumps({
                "access_token": MCP_API_KEY,
                "token_type": "bearer",
                "expires_in": MCP_TOKEN_TTL,
                # Refresh token lets Claude.ai silently renew without prompting
                # the user to reconnect. Stateless HMAC-signed, 30-day TTL.
                "refresh_token": _mint_refresh_token(),
            }),
            "isBase64Encoded": False,
        }

    elif grant_type == "client_credentials":
        if not client_id or not client_secret:
            return {
                "statusCode": 401,
                "headers": {"content-type": "application/json"},
                "body": json.dumps({"error": "invalid_client"}),
                "isBase64Encoded": False,
            }
        _touch_oauth_client_usage()
        # RFC 6749 §4.4.3: refresh tokens SHOULD NOT be issued for client_credentials.
        return {
            "statusCode": 200,
            "headers": {"content-type": "application/json", "cache-control": "no-store"},
            "body": json.dumps({
                "access_token": MCP_API_KEY,
                "token_type": "bearer",
                "expires_in": MCP_TOKEN_TTL,
            }),
            "isBase64Encoded": False,
        }

    elif grant_type == "refresh_token":
        refresh_token = (params.get("refresh_token") or [""])[0]
        if not refresh_token:
            return {
                "statusCode": 400,
                "headers": {"content-type": "application/json"},
                "body": json.dumps({"error": "invalid_request", "error_description": "refresh_token is required"}),
                "isBase64Encoded": False,
            }
        payload = _verify_refresh_token(refresh_token)
        if payload is None:
            return {
                "statusCode": 400,
                "headers": {"content-type": "application/json"},
                "body": json.dumps({"error": "invalid_grant", "error_description": "Invalid or expired refresh token"}),
                "isBase64Encoded": False,
            }
        _touch_oauth_client_usage()
        return {
            "statusCode": 200,
            "headers": {"content-type": "application/json", "cache-control": "no-store"},
            "body": json.dumps({
                "access_token": MCP_API_KEY,
                "token_type": "bearer",
                "expires_in": MCP_TOKEN_TTL,
                # Rotate the refresh token on every use (RFC 6749 §10.4 best practice)
                "refresh_token": _mint_refresh_token(),
            }),
            "isBase64Encoded": False,
        }

    return {
        "statusCode": 400,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"error": "unsupported_grant_type"}),
        "isBase64Encoded": False,
    }


def _handle_oauth_route(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Route OAuth / well-known requests. Returns None if path is not an OAuth route.

    When Cognito mode is active (ENC-FTR-045), dispatches to Cognito-direct
    handlers; otherwise the self-contained HMAC-based flow, which answers 404
    unless ENCELADUS_LEGACY_OAUTH_ENABLED is on (ENC-TSK-U16).
    """
    req_ctx = (event.get("requestContext") or {}).get("http", {})
    path = req_ctx.get("path", "")
    method = req_ctx.get("method", "GET").upper()

    if path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp") and method == "GET":
        return _handle_oauth_protected_resource(event)

    cognito = _cognito_mode_active()

    if not cognito and not LEGACY_OAUTH_ENABLED and (method, path) in (
        ("GET", "/.well-known/oauth-authorization-server"),
        ("GET", "/.well-known/oauth-authorization-server/mcp"),
        ("GET", "/authorize"),
        ("POST", "/oauth/token"),
        ("POST", "/oauth/register"),
    ):
        return _legacy_oauth_refused()

    if path in ("/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/mcp") and method == "GET":
        return _handle_cognito_oauth_server_metadata(event) if cognito else _handle_oauth_server_metadata(event)
    if path == "/authorize" and method == "GET":
        return _handle_cognito_authorize(event) if cognito else _handle_oauth_authorize(event)
    if path == "/callback" and method == "GET" and cognito:
        return _handle_cognito_callback(event)
    if path == "/oauth/token" and method == "POST":
        return _handle_cognito_token(event) if cognito else _handle_oauth_token(event)
    if path == "/oauth/register" and method == "POST":
        return _handle_cognito_register(event) if cognito else _handle_oauth_register(event)
    return None


# ---------------------------------------------------------------------------
# io_kit_mcp_edge adoption (ENC-TSK-Q70, DVP-PLN-016 W4, E16-R14)
#
# In Cognito mode the kit edge serves RFC 9728 PRM, RFC 8414 ASM, POST /register,
# OPTIONS, the 401 challenge and the bearer gate. The host keeps the four legs the
# kit does not own: /authorize (strips RFC 8707 resource, wraps the client redirect
# in state), /callback, /oauth/token (injects the server-side secret) and
# /oauth/register (legacy DCR alias). server.py is packaged into four Lambdas; the kit
# is a dependency of mcp_code (mcp.jreese.net and mcp-gamma.jreese.net via their
# Function URLs) and mcp_streamable only, so the import is lazy and any failure falls
# back to the original gate (host PRM/ASM + _verify_cognito_jwt) -- never a 500.
# ---------------------------------------------------------------------------

_KIT_API: Any = None  # (EdgeConfig, wrap) once imported
_KIT_IMPORT_FAILED = False
_KIT_EDGES: Dict[str, Tuple[Any, Any]] = {}  # base URL -> (EdgeConfig, wrapped handler)
_ASM_PATH = "/.well-known/oauth-authorization-server"


def _get_kit_edge_api() -> Optional[Tuple[Any, Any]]:
    """Lazily import io_kit_mcp_edge; None (logged once per process) when unavailable."""
    global _KIT_API, _KIT_IMPORT_FAILED
    if _KIT_API is not None:
        return _KIT_API
    if _KIT_IMPORT_FAILED:
        return None
    _ensure_kit030_path()  # S57-C: no-op unless this base is allow-listed for the 0.3.0 edge
    try:
        from io_kit_mcp_edge import EdgeConfig, wrap
    except Exception as exc:  # ImportError, or a broken transitive dependency
        _KIT_IMPORT_FAILED = True
        logger.error(
            "io_kit_mcp_edge unavailable (%s: %s); Cognito mode keeps the legacy bearer gate",
            type(exc).__name__, exc,
        )
        return None
    _KIT_API = (EdgeConfig, wrap)
    return _KIT_API


def _kit_edge_config(edge_config_cls: Any, base: str) -> Any:
    """EdgeConfig for the Cognito pool. mount_path "/" keeps the PRM resource equal to the
    base URL clients registered; /authorize is a host route, so no authorize_redirect."""
    cognito_domain = COGNITO_DOMAIN.rstrip("/")
    region = COGNITO_REGION or COGNITO_USER_POOL_ID.split("_", 1)[0]
    issuer = f"https://cognito-idp.{region}.amazonaws.com/{COGNITO_USER_POOL_ID}"
    return edge_config_cls(
        base_url=base,
        mount_path="/",
        issuer=issuer,
        client_id=COGNITO_CLIENT_ID_CODE,
        authorization_server={
            "authorization_endpoint": f"{base}/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "revocation_endpoint": f"{cognito_domain}/oauth2/revoke",
            "userinfo_endpoint": f"{cognito_domain}/oauth2/userInfo",
        },
        jwks_uri=f"{issuer}/.well-known/jwks.json",
        registration_facade={"client_id": COGNITO_CLIENT_ID_CODE},  # echoes redirect_uris; never a secret
        scopes=["openid", "email", "profile"],
        logger=logger,
    )


def _kit030_edge_config(edge_config_cls: Any, base: str) -> Any:
    """EdgeConfig for the 0.3.0 edge (ENC-TSK-S57-C): explicit form, the sign-in service is the authorization
    server. 0.3.0 rejects registration_facade / authorization_server / authorize_redirect, so none are passed."""
    sign_in_client = _KIT030_SIGNIN_CLIENT_IDS.get(base)
    if not sign_in_client:
        raise ValueError(f"no sign-in client id configured for base {base}")
    region = COGNITO_REGION or COGNITO_USER_POOL_ID.split("_", 1)[0]
    issuer = f"https://cognito-idp.{region}.amazonaws.com/{COGNITO_USER_POOL_ID}"
    client_ids = [sign_in_client]
    if COGNITO_CLIENT_ID_CODE and COGNITO_CLIENT_ID_CODE != sign_in_client:
        client_ids.append(COGNITO_CLIENT_ID_CODE)
    return edge_config_cls(
        base_url=base,
        mount_path="/",
        issuer=issuer,
        client_id=sign_in_client,
        client_ids=client_ids,
        sign_in_service=base,
        jwks_uri=f"{issuer}/.well-known/jwks.json",
        scopes=["openid", "email", "profile"],
        logger=logger,
    )


def _get_kit_edge(base: str) -> Optional[Tuple[Any, Any]]:
    """(EdgeConfig, wrapped handler) for this base URL, built once and cached; None on failure."""
    cached = _KIT_EDGES.get(base)
    if cached is not None:
        return cached
    api = _get_kit_edge_api()
    if api is None:
        return None
    edge_config_cls, wrap = api
    try:
        config = (_kit030_edge_config if _kit030_selected() else _kit_edge_config)(edge_config_cls, base)
        edge = wrap(lambda event, context=None: asyncio.run(_handle_mcp_request(event)), config)
    except Exception as exc:
        logger.error("io_kit_mcp_edge config rejected for base=%s (%s: %s); using legacy gate",
                     base, type(exc).__name__, exc)
        return None
    _KIT_EDGES[base] = (config, edge)
    return _KIT_EDGES[base]


def _handle_cognito_host_route(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The Cognito-mode legs the host owns (not the kit): /authorize, /callback,
    /oauth/token, /oauth/register. Behaviour is unchanged from _handle_oauth_route."""
    req_ctx = (event.get("requestContext") or {}).get("http", {})
    path = req_ctx.get("path", "")
    method = req_ctx.get("method", "GET").upper()
    if not _kit030_selected():  # 0.3.0 mode (S57-C): the sign-in service owns /authorize and /callback
        if path == "/authorize" and method == "GET":
            return _handle_cognito_authorize(event)
        if path == "/callback" and method == "GET":
            return _handle_cognito_callback(event)
    if path == "/oauth/token" and method == "POST":
        return _handle_cognito_token(event)
    if path == "/oauth/register" and method == "POST":
        return _handle_cognito_register(event)
    return None


def _alias_discovery_suffix(event: Dict[str, Any]) -> Dict[str, Any]:
    """The path-suffixed ASM (/.well-known/oauth-authorization-server/mcp) is the bare document;
    the host has always answered it and the kit only serves the bare path. The kit already
    serves both PRM paths."""
    http = (event.get("requestContext") or {}).get("http") or {}
    path = str(event.get("rawPath") or http.get("path") or "")
    if path != f"{_ASM_PATH}/mcp":
        return event
    return {**event, "rawPath": _ASM_PATH,
            "requestContext": {**(event.get("requestContext") or {}), "http": {**http, "path": _ASM_PATH}}}


def _serve_via_kit_edge(event: Dict[str, Any], context: Any) -> Optional[Dict[str, Any]]:
    """Cognito mode: host routes first, then the kit edge. None means the kit is unavailable
    and the caller must use the legacy path (which serves the same host routes itself)."""
    host_response = _handle_cognito_host_route(event)
    if host_response is not None:
        return host_response
    base = _get_server_base_url(event)
    if not base:
        return None
    entry = _get_kit_edge(base)
    if entry is None:
        return None
    return entry[1](_alias_discovery_suffix(event), context)


async def _handle_lambda_event(event: Dict[str, Any]) -> Dict[str, Any]:
    # 0. Handle OAuth routes (unauthenticated — they ARE the auth endpoints)
    oauth_response = _handle_oauth_route(event)
    if oauth_response is not None:
        return oauth_response

    # 1. Bearer auth check
    base = _get_server_base_url(event)
    auth_header = (event.get("headers") or {}).get("authorization", "")

    if _cognito_mode_active():
        # Cognito JWT validation (ENC-FTR-045)
        token = ""
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
        if not token:
            return {
                "statusCode": 401,
                "headers": {
                    "content-type": "application/json",
                    "www-authenticate": f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"',
                },
                "body": json.dumps({"error": "Unauthorized", "error_description": "Bearer token required"}),
                "isBase64Encoded": False,
            }
        try:
            _verify_cognito_jwt(token)
        except ValueError as exc:
            _log_auth_failure("/mcp", "jwt_validation_failed", event,
                              error_detail=str(exc))
            return {
                "statusCode": 401,
                "headers": {
                    "content-type": "application/json",
                    "www-authenticate": f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"',
                },
                "body": json.dumps({"error": "invalid_token", "error_description": str(exc)}),
                "isBase64Encoded": False,
            }
    elif MCP_API_KEY:
        # Self-contained static key validation (original flow)
        if auth_header != f"Bearer {MCP_API_KEY}":
            return {
                "statusCode": 401,
                "headers": {
                    "content-type": "application/json",
                    "www-authenticate": f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"',
                },
                "body": json.dumps({"error": "Unauthorized"}),
                "isBase64Encoded": False,
            }

    return await _handle_mcp_request(event)


# ENC-TSK-S28-0B (BRD DOC-E32D0ED08473 W1.2): tools/list is a pure function of
# the code in the container (server version, interface mode, flag-resolved
# action registry). The serialized JSON-RPC result is therefore memoized per
# warm container, byte-exact from the SDK's own first response, so every later
# tools/list is a memory read. Invalidated only by process restart (a new
# deploy is a new container) or a registry-key change.
_TOOLS_LIST_CACHE: Dict[str, Any] = {"key": None, "result_json": None, "hits": 0, "stores": 0}


def _tools_list_registry_key() -> str:
    names = "|".join(
        ",".join(sorted(registry)) for registry in (_SEARCH_ACTIONS, _COORDINATION_ACTIONS, _EXECUTE_ACTIONS)
    )
    material = f"{SERVER_VERSION}\n{INTERFACE_MODE}\n{int(bool(DYNAMIC_TOOLSETS_ENABLED))}\n{names}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _tools_list_request_id(body_bytes: bytes) -> Tuple[bool, Any]:
    """(True, id) iff the body is exactly one JSON-RPC tools/list request with
    no pagination cursor; anything else takes the normal SDK path."""
    if b"tools/list" not in body_bytes:
        return False, None
    try:
        msg = json.loads(body_bytes)
    except (ValueError, TypeError):
        return False, None
    if not isinstance(msg, dict) or msg.get("method") != "tools/list" or "id" not in msg:
        return False, None
    params = msg.get("params")
    if isinstance(params, dict) and params.get("cursor"):
        return False, None
    return True, msg["id"]


def _tools_list_headers_cacheable(headers: Dict[str, Any]) -> bool:
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    accept = lowered.get("accept", "")
    if accept and "application/json" not in accept and "*/*" not in accept:
        return False  # the SDK answers 406 -- keep that behaviour
    version = lowered.get("mcp-protocol-version")
    if version:
        try:
            from mcp.shared.version import SUPPORTED_PROTOCOL_VERSIONS
        except Exception:  # noqa: BLE001
            return False
        if version not in SUPPORTED_PROTOCOL_VERSIONS:
            return False
    return True


def _tools_list_filter_active() -> bool:
    return bool(DYNAMIC_TOOLSETS_ENABLED and any(
        isinstance(ctx, dict) and ctx.get("tool_filter_active") for ctx in _SESSION_TOOLSET_CONTEXTS.values()
    ))


def _tools_list_cached_response(body_bytes: bytes, headers: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Lambda response for a tools/list request straight from the cache, or None."""
    ok, req_id = _tools_list_request_id(body_bytes)
    if not ok or not _tools_list_headers_cacheable(headers) or _tools_list_filter_active():
        return None
    if _TOOLS_LIST_CACHE["key"] != _tools_list_registry_key() or _TOOLS_LIST_CACHE["result_json"] is None:
        return None
    _TOOLS_LIST_CACHE["hits"] += 1
    body = '{"jsonrpc":"2.0","id":' + json.dumps(req_id) + ',"result":' + _TOOLS_LIST_CACHE["result_json"] + "}"
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json", "content-length": str(len(body.encode("utf-8")))},
        "body": body,
        "isBase64Encoded": False,
    }


def _tools_list_cache_store(body_bytes: bytes, headers: Dict[str, Any], status: int, resp_body: str) -> None:
    """Remember the SDK's own serialized tools/list result (byte-exact)."""
    ok, req_id = _tools_list_request_id(body_bytes)
    if not ok or status != 200 or not _tools_list_headers_cacheable(headers) or _tools_list_filter_active():
        return
    prefix = '{"jsonrpc":"2.0","id":' + json.dumps(req_id) + ',"result":'
    if not (resp_body.startswith(prefix) and resp_body.endswith("}")):
        return
    result_json = resp_body[len(prefix):-1]
    if not result_json.startswith('{"tools":['):
        return
    _TOOLS_LIST_CACHE.update(key=_tools_list_registry_key(), result_json=result_json)
    _TOOLS_LIST_CACHE["stores"] += 1


async def _handle_mcp_request(event: Dict[str, Any]) -> Dict[str, Any]:
    """The post-auth MCP path: the bearer gate (legacy or kit edge) has already run."""
    import base64
    import anyio

    # 2. Decode body
    body_raw = event.get("body") or ""
    body_bytes = (
        base64.b64decode(body_raw) if event.get("isBase64Encoded") else body_raw.encode()
    )

    # 3. Build ASGI scope from Lambda Function URL event
    headers_raw = event.get("headers", {}) or {}
    _absorb_request_headers(headers_raw)  # ENC-TSK-S26-0A: correlation_id + client passthrough
    # ENC-TSK-S28-0B: tools/list from the per-container cache (memory read).
    cached_tools_list = _tools_list_cached_response(body_bytes, headers_raw)
    if cached_tools_list is not None:
        return cached_tools_list
    asgi_headers = [(k.encode(), v.encode()) for k, v in headers_raw.items()]
    req_ctx = (event.get("requestContext") or {}).get("http", {})
    path = req_ctx.get("path", "/mcp")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": req_ctx.get("method", "POST").upper(),
        "path": path,
        "raw_path": event.get("rawPath", path).encode(),
        "query_string": event.get("rawQueryString", "").encode(),
        "root_path": "",
        "scheme": "https",
        "server": ("lambda", 443),
        "headers": asgi_headers,
    }

    # 4. ASGI receive/send callables
    body_consumed = False

    async def receive():
        nonlocal body_consumed
        if not body_consumed:
            body_consumed = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        await anyio.sleep_forever()

    resp_status = 200
    resp_headers: Dict[str, str] = {}
    resp_body = b""

    async def send(message):
        nonlocal resp_status, resp_headers, resp_body
        if message["type"] == "http.response.start":
            resp_status = int(message["status"])  # coerce HTTPStatus enum → int
            for k, v in message.get("headers", []):
                resp_headers[k.decode()] = v.decode()
        elif message["type"] == "http.response.body":
            resp_body += message.get("body", b"")

    # 5. Run per-invocation task group (stateless)
    manager = _get_http_session_manager()
    async with anyio.create_task_group() as tg:
        manager._task_group = tg
        manager._has_started = True
        await manager.handle_request(scope, receive, send)
        tg.cancel_scope.cancel()

    resp_text = resp_body.decode("utf-8", errors="replace")
    _tools_list_cache_store(body_bytes, headers_raw, resp_status, resp_text)
    return {
        "statusCode": resp_status,
        "headers": resp_headers,
        "body": resp_text,
        "isBase64Encoded": False,
    }


# ENC-TSK-S28-0A (BRD DOC-E32D0ED08473 W1.1): construct the write-path boto3 clients at module import so a cold start
# pays the client/service-model load during init (inside the SnapStart snapshot when enabled) instead of on the first
# request. The lazy getters stay the single accessors (same singletons, same config); each warm-up is failure-isolated
# and Lambda-only, so unit tests and local stdio runs see no behavior change.
def _warm_clients() -> None:
    if not os.environ.get("AWS_LAMBDA_FUNCTION_NAME") or not _BOTO_AVAILABLE:
        return
    if os.environ.get("AWS_LAMBDA_INITIALIZATION_TYPE") == "snap-start":
        # A client built during the SnapStart init phase would freeze the snapshot-time credentials; leave the lazy
        # memoized getters to build it after restore so it resolves fresh ones.
        logger.info("[INFO] boto3 client warm-up skipped (SnapStart init: lazy post-restore build)")
        return
    logger.info("[INFO] boto3 client warm-up: eager init-time build")
    for getter in (_get_ddb, _get_s3):
        try:
            getter()
        except Exception:  # noqa: BLE001 - warm-up is best-effort; the lazy getter retries on first use
            pass


_warm_clients()


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    _begin_request_context(context)  # ENC-TSK-S26-0A: aws_request_id + cold-start flag
    if MCP_TRANSPORT != "streamable_http":
        return {
            "statusCode": 400,
            "headers": {"content-type": "application/json"},
            "body": json.dumps(
                {"error": "lambda_handler requires ENCELADUS_MCP_TRANSPORT=streamable_http"}
            ),
            "isBase64Encoded": False,
        }
    if _cognito_mode_active():
        edge_response = _serve_via_kit_edge(event, context)
        if edge_response is not None:
            return edge_response
    return asyncio.run(_handle_lambda_event(event))
